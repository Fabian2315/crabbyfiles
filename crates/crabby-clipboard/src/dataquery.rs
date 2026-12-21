//! Leap-13 structured-data depth: a queryable value model
//! with parsers and emitters for JSON, a YAML subset and a
//! TOML subset, conversion between the three, and a
//! JSONPath-lite query language (`$.a.b[0]`, `[*]`,
//! recursive `..name`, slices, and `[?(@.price < 10)]`
//! filters) that returns values with their concrete paths.
//!
//! Subset honesty: YAML covers block/flow mappings and
//! sequences, quoted and plain scalars, comments, literal
//! and folded block scalars (chomping and indentation
//! indicators), anchors/aliases with merge keys, and core
//! `!!str`/`!!int`/`!!float`/`!!bool`/`!!null`/`!!seq`/
//! `!!map` tags. Alias expansion is charged against the
//! node budget, so anchor-expansion ("billion laughs")
//! documents are refused instead of allocating. Custom
//! tags, directives and multi-document streams are refused
//! with a clear error rather than misparsed. TOML covers
//! key/value pairs, tables, array-of-tables, dotted keys,
//! multiline basic/literal strings,
//! inline tables, arrays and the scalar types (datetimes
//! are preserved as strings). Object key order is preserved
//! as written; duplicate keys are counted (JSON/YAML keep
//! the last, TOML refuses, matching each format's culture).
//!
//! Privacy: entry wrappers refuse sensitive entries and
//! refuse to emit output that looks sensitive, so a config
//! blob containing a secret cannot be laundered into
//! another format through this module.
//!
//! Hostile-input stance: input size, nesting depth, node
//! count, query result count and output size are capped;
//! parsers are iterative-or-bounded-recursive and never
//! panic on malformed input.

use std::collections::HashMap;

use crate::model::{looks_sensitive, secret_key_parts, secret_key_strength, Entry};

pub const MAX_DATA_INPUT_BYTES: usize = 262_144;
pub const MAX_DATA_OUTPUT_BYTES: usize = 524_288;
pub const MAX_DATA_DEPTH: usize = 64;
pub const MAX_DATA_NODES: usize = 50_000;
pub const MAX_QUERY_RESULTS: usize = 1_000;
/// Total bytes YAML anchor/alias/merge cloning may
/// allocate across one document.
const MAX_YAML_CLONE_BYTES: usize = 1_048_576;
const MAX_QUERY_VISITS: usize = 100_000;

/// Hand-written `Debug`: values are clipboard content and
/// must never ride a `{:?}` into logs; also non-recursive,
/// so a forged deeply-nested value cannot overflow the
/// stack through formatting. Shape and counts only.
impl std::fmt::Debug for DataValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DataValue::Null => f.write_str("Null"),
            DataValue::Bool(b) => write!(f, "Bool({b})"),
            DataValue::Int(n) => write!(f, "Int({n})"),
            DataValue::Float(n) => write!(f, "Float({n})"),
            DataValue::Str(text) => f.debug_struct("Str").field("bytes", &text.len()).finish(),
            DataValue::Arr(items) => f.debug_struct("Arr").field("items", &items.len()).finish(),
            DataValue::Obj(pairs) => f.debug_struct("Obj").field("pairs", &pairs.len()).finish(),
        }
    }
}

#[derive(Clone, PartialEq)]
pub enum DataValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<DataValue>),
    Obj(Vec<(String, DataValue)>),
}

impl DataValue {
    pub fn type_name(&self) -> &'static str {
        match self {
            DataValue::Null => "null",
            DataValue::Bool(_) => "bool",
            DataValue::Int(_) => "int",
            DataValue::Float(_) => "float",
            DataValue::Str(_) => "string",
            DataValue::Arr(_) => "array",
            DataValue::Obj(_) => "object",
        }
    }
    pub fn get(&self, key: &str) -> Option<&DataValue> {
        match self {
            DataValue::Obj(pairs) => pairs.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    /// Iterative: a hand-built deeply nested value must
    /// not overflow the stack just by being measured
    /// (parsed values are depth-capped, public ones are
    /// not).
    pub fn node_count(&self) -> usize {
        let mut total = 0usize;
        let mut stack: Vec<&DataValue> = vec![self];
        while let Some(value) = stack.pop() {
            total = total.saturating_add(1);
            match value {
                DataValue::Arr(items) => stack.extend(items.iter()),
                DataValue::Obj(pairs) => stack.extend(pairs.iter().map(|(_, v)| v)),
                _ => {}
            }
        }
        total
    }
    pub fn depth(&self) -> usize {
        let mut deepest = 0usize;
        let mut stack: Vec<(&DataValue, usize)> = vec![(self, 1)];
        while let Some((value, depth)) = stack.pop() {
            deepest = deepest.max(depth);
            match value {
                DataValue::Arr(items) => {
                    stack.extend(items.iter().map(|v| (v, depth + 1)));
                }
                DataValue::Obj(pairs) => {
                    stack.extend(pairs.iter().map(|(_, v)| (v, depth + 1)));
                }
                _ => {}
            }
        }
        deepest
    }
    /// Approximate heap size in bytes (string/key payloads
    /// plus per-node overhead), computed iteratively so a
    /// deeply aliased value cannot overflow the stack.
    /// Used to charge YAML alias/merge clones by bytes,
    /// not just nodes: one huge anchored string aliased
    /// many times is few nodes but unbounded allocation.
    fn byte_size(&self) -> usize {
        let mut total = 0usize;
        let mut stack: Vec<&DataValue> = vec![self];
        while let Some(value) = stack.pop() {
            total = total.saturating_add(32);
            match value {
                DataValue::Str(text) => total = total.saturating_add(text.len()),
                DataValue::Arr(items) => stack.extend(items.iter()),
                DataValue::Obj(pairs) => {
                    for (key, val) in pairs {
                        total = total.saturating_add(key.len());
                        stack.push(val);
                    }
                }
                _ => {}
            }
        }
        total
    }
    fn as_f64(&self) -> Option<f64> {
        match self {
            DataValue::Int(i) => Some(*i as f64),
            DataValue::Float(f) => Some(*f),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataFormat {
    Json,
    Yaml,
    Toml,
}

impl DataFormat {
    pub fn from_token(token: &str) -> Option<DataFormat> {
        match token {
            "json" => Some(DataFormat::Json),
            "yaml" | "yml" => Some(DataFormat::Yaml),
            "toml" => Some(DataFormat::Toml),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            DataFormat::Json => "json",
            DataFormat::Yaml => "yaml",
            DataFormat::Toml => "toml",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ParseOutcome {
    pub value: DataValue,
    pub duplicate_keys: usize,
    pub nodes: usize,
    pub depth: usize,
}

fn check_input(text: &str) -> Result<(), String> {
    if text.len() > MAX_DATA_INPUT_BYTES {
        return Err("data input exceeds cap".into());
    }
    Ok(())
}

fn outcome(value: DataValue, duplicate_keys: usize) -> Result<ParseOutcome, String> {
    let nodes = value.node_count();
    if nodes > MAX_DATA_NODES {
        return Err("data value has too many nodes".into());
    }
    let depth = value.depth();
    if depth > MAX_DATA_DEPTH + 1 {
        return Err("data value nested too deeply".into());
    }
    Ok(ParseOutcome {
        value,
        duplicate_keys,
        nodes,
        depth,
    })
}

// ------------------------------------------------------------------- JSON

struct JsonParser<'a> {
    bytes: &'a [u8],
    at: usize,
    duplicates: usize,
    nodes: usize,
}

impl<'a> JsonParser<'a> {
    fn ws(&mut self) {
        while self.at < self.bytes.len()
            && matches!(self.bytes[self.at], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.at += 1;
        }
    }
    fn peek(&self) -> Result<u8, String> {
        self.bytes
            .get(self.at)
            .copied()
            .ok_or_else(|| "unexpected end of JSON".to_string())
    }
    fn expect(&mut self, byte: u8) -> Result<(), String> {
        self.ws();
        if self.peek()? == byte {
            self.at += 1;
            Ok(())
        } else {
            Err(format!("expected '{}' in JSON", byte as char))
        }
    }
    fn value(&mut self, depth: usize) -> Result<DataValue, String> {
        if depth > MAX_DATA_DEPTH {
            return Err("JSON nested too deeply".into());
        }
        self.nodes += 1;
        if self.nodes > MAX_DATA_NODES {
            return Err("JSON has too many nodes".into());
        }
        self.ws();
        match self.peek()? {
            b'{' => {
                self.at += 1;
                self.ws();
                if self.peek()? == b'}' {
                    self.at += 1;
                    return Ok(DataValue::Obj(Vec::new()));
                }
                // Index map + tombstones keep duplicate-key
                // handling O(1) per key instead of rescanning
                // (and retaining over) all prior pairs.
                let mut pairs: Vec<Option<(String, DataValue)>> = Vec::new();
                let mut seen: HashMap<String, usize> = HashMap::new();
                loop {
                    self.ws();
                    let key = self.string()?;
                    self.expect(b':')?;
                    let val = self.value(depth + 1)?;
                    if let Some(&old) = seen.get(&key) {
                        self.duplicates += 1;
                        pairs[old] = None;
                    }
                    seen.insert(key.clone(), pairs.len());
                    pairs.push(Some((key, val)));
                    self.ws();
                    match self.peek()? {
                        b',' => self.at += 1,
                        b'}' => {
                            self.at += 1;
                            return Ok(DataValue::Obj(pairs.into_iter().flatten().collect()));
                        }
                        _ => return Err("expected ',' or '}' in JSON object".into()),
                    }
                }
            }
            b'[' => {
                self.at += 1;
                let mut items = Vec::new();
                self.ws();
                if self.peek()? == b']' {
                    self.at += 1;
                    return Ok(DataValue::Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    match self.peek()? {
                        b',' => self.at += 1,
                        b']' => {
                            self.at += 1;
                            return Ok(DataValue::Arr(items));
                        }
                        _ => return Err("expected ',' or ']' in JSON array".into()),
                    }
                }
            }
            b'"' => Ok(DataValue::Str(self.string()?)),
            b't' => self.literal("true", DataValue::Bool(true)),
            b'f' => self.literal("false", DataValue::Bool(false)),
            b'n' => self.literal("null", DataValue::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err("unexpected character in JSON".into()),
        }
    }
    fn literal(&mut self, word: &str, value: DataValue) -> Result<DataValue, String> {
        if self.bytes[self.at..].starts_with(word.as_bytes()) {
            self.at += word.len();
            Ok(value)
        } else {
            Err("invalid JSON literal".into())
        }
    }
    fn number(&mut self) -> Result<DataValue, String> {
        // Strict JSON number grammar: -?(0|[1-9][0-9]*)
        // (.[0-9]+)?([eE][+-]?[0-9]+)? — a permissive
        // scan used to accept 01, 1. and friends.
        let start = self.at;
        if self.peek()? == b'-' {
            self.at += 1;
        }
        match self.peek()? {
            b'0' => self.at += 1,
            b'1'..=b'9' => {
                while matches!(self.bytes.get(self.at), Some(b'0'..=b'9')) {
                    self.at += 1;
                }
            }
            _ => return Err("invalid JSON number".into()),
        }
        let mut is_float = false;
        if self.bytes.get(self.at) == Some(&b'.') {
            is_float = true;
            self.at += 1;
            if !matches!(self.bytes.get(self.at), Some(b'0'..=b'9')) {
                return Err("invalid JSON number".into());
            }
            while matches!(self.bytes.get(self.at), Some(b'0'..=b'9')) {
                self.at += 1;
            }
        }
        if matches!(self.bytes.get(self.at), Some(b'e' | b'E')) {
            is_float = true;
            self.at += 1;
            if matches!(self.bytes.get(self.at), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if !matches!(self.bytes.get(self.at), Some(b'0'..=b'9')) {
                return Err("invalid JSON number".into());
            }
            while matches!(self.bytes.get(self.at), Some(b'0'..=b'9')) {
                self.at += 1;
            }
        }
        let text =
            std::str::from_utf8(&self.bytes[start..self.at]).map_err(|_| "invalid JSON number")?;
        if !is_float {
            if let Ok(i) = text.parse::<i64>() {
                return Ok(DataValue::Int(i));
            }
        }
        let f: f64 = text.parse().map_err(|_| "invalid JSON number")?;
        if !f.is_finite() {
            return Err("JSON number out of range".into());
        }
        Ok(DataValue::Float(f))
    }
    fn string(&mut self) -> Result<String, String> {
        if self.peek()? != b'"' {
            return Err("expected JSON string".into());
        }
        self.at += 1;
        let mut out = String::new();
        loop {
            let byte = self.peek()?;
            self.at += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.peek()?;
                    self.at += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            if (0xD800..0xDC00).contains(&hi) {
                                // Surrogate pair.
                                if self.bytes.get(self.at) == Some(&b'\\')
                                    && self.bytes.get(self.at + 1) == Some(&b'u')
                                {
                                    self.at += 2;
                                    let lo = self.hex4()?;
                                    if !(0xDC00..0xE000).contains(&lo) {
                                        return Err("invalid JSON surrogate pair".into());
                                    }
                                    let cp = 0x1_0000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                    out.push(char::from_u32(cp).ok_or("invalid JSON code point")?);
                                } else {
                                    return Err("unpaired JSON surrogate".into());
                                }
                            } else {
                                out.push(char::from_u32(hi).ok_or("invalid JSON code point")?);
                            }
                        }
                        _ => return Err("invalid JSON escape".into()),
                    }
                }
                0x00..=0x1F => return Err("control character in JSON string".into()),
                _ => {
                    // Copy the full UTF-8 sequence.
                    let start = self.at - 1;
                    let len = utf8_len(byte);
                    let end = start + len;
                    let slice = self.bytes.get(start..end).ok_or("truncated JSON string")?;
                    out.push_str(std::str::from_utf8(slice).map_err(|_| "invalid UTF-8 in JSON")?);
                    self.at = end;
                }
            }
            if out.len() > MAX_DATA_INPUT_BYTES {
                return Err("JSON string too long".into());
            }
        }
    }
    fn hex4(&mut self) -> Result<u32, String> {
        let slice = self
            .bytes
            .get(self.at..self.at + 4)
            .ok_or("truncated JSON unicode escape")?;
        let text = std::str::from_utf8(slice).map_err(|_| "invalid unicode escape")?;
        let value = u32::from_str_radix(text, 16).map_err(|_| "invalid unicode escape")?;
        self.at += 4;
        Ok(value)
    }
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

pub fn parse_json(text: &str) -> Result<ParseOutcome, String> {
    check_input(text)?;
    let mut parser = JsonParser {
        bytes: text.as_bytes(),
        at: 0,
        duplicates: 0,
        nodes: 0,
    };
    let value = parser.value(0)?;
    parser.ws();
    if parser.at != text.len() {
        return Err("trailing characters after JSON value".into());
    }
    outcome(value, parser.duplicates)
}

// ---------------------------------------------------------------- scalars

/// Type a plain (unquoted) scalar the YAML-1.2-core way;
/// also used for TOML datetime detection by the caller.
fn plain_scalar(text: &str) -> DataValue {
    let trimmed = text.trim();
    match trimmed {
        "null" | "Null" | "NULL" | "~" | "" => return DataValue::Null,
        "true" | "True" | "TRUE" => return DataValue::Bool(true),
        "false" | "False" | "FALSE" => return DataValue::Bool(false),
        _ => {}
    }
    if let Some(i) = parse_yaml_int(trimmed) {
        return DataValue::Int(i);
    }
    if let Some(f) = parse_yaml_float(trimmed) {
        return DataValue::Float(f);
    }
    DataValue::Str(trimmed.to_string())
}

/// YAML 1.2 core-schema integer: decimal (no leading
/// zeros, so "0123" stays an identifier string), 0x hex,
/// 0o octal, 0b binary, underscores between digits.
fn parse_yaml_int(text: &str) -> Option<i64> {
    let (negative, rest) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    for (prefix, radix) in [("0x", 16), ("0o", 8), ("0b", 2)] {
        if let Some(digits) = rest.strip_prefix(prefix) {
            if !digits_with_underscores(digits, radix) {
                return None;
            }
            // Magnitude as u64 so -0x8000...0 (i64::MIN)
            // parses; anything beyond still refuses.
            let magnitude = u64::from_str_radix(&digits.replace('_', ""), radix).ok()?;
            return apply_sign(magnitude, negative);
        }
    }
    if !digits_with_underscores(rest, 10) {
        return None;
    }
    // Leading zeros are identifiers (zip codes), not ints.
    if rest.len() > 1 && rest.starts_with('0') {
        return None;
    }
    // Magnitude as u64 so -9223372036854775808 (i64::MIN)
    // parses instead of demoting to a string.
    let magnitude: u64 = rest.replace('_', "").parse().ok()?;
    apply_sign(magnitude, negative)
}

/// Signed value from a parsed magnitude, admitting
/// i64::MIN exactly and refusing anything beyond range
/// on either side.
fn apply_sign(magnitude: u64, negative: bool) -> Option<i64> {
    if negative {
        if magnitude == i64::MAX as u64 + 1 {
            Some(i64::MIN)
        } else {
            i64::try_from(magnitude).ok()?.checked_neg()
        }
    } else {
        i64::try_from(magnitude).ok()
    }
}

/// YAML 1.2 core-schema float, including .inf/.nan.
fn parse_yaml_float(text: &str) -> Option<f64> {
    match text {
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => return Some(f64::INFINITY),
        "-.inf" | "-.Inf" | "-.INF" => return Some(f64::NEG_INFINITY),
        ".nan" | ".NaN" | ".NAN" => return Some(f64::NAN),
        _ => {}
    }
    // Grammar: sign? (digits (. digits*)? | . digits)
    // ([eE] sign? digits)? with a dot or exponent present,
    // underscores only between digits.
    let body = text
        .strip_prefix('-')
        .or_else(|| text.strip_prefix('+'))
        .unwrap_or(text);
    let (mantissa, exponent) = match body.find(['e', 'E']) {
        Some(at) => (&body[..at], Some(&body[at + 1..])),
        None => (body, None),
    };
    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (mantissa, None),
    };
    if frac_part.is_none() && exponent.is_none() {
        return None;
    }
    let int_ok = int_part.is_empty()
        || (digits_with_underscores(int_part, 10)
            && !(int_part.len() > 1 && int_part.starts_with('0')));
    let frac_ok = match frac_part {
        None => true,
        Some(f) => f.is_empty() || digits_with_underscores(f, 10),
    };
    if !int_ok || !frac_ok || (int_part.is_empty() && frac_part.is_none_or(|f| f.is_empty())) {
        return None;
    }
    if let Some(exp) = exponent {
        let exp = exp
            .strip_prefix('-')
            .or_else(|| exp.strip_prefix('+'))
            .unwrap_or(exp);
        if !digits_with_underscores(exp, 10) {
            return None;
        }
    }
    text.replace('_', "").parse::<f64>().ok()
}

/// True when `digits` is a non-empty digit run in `radix`
/// with underscores only between digits (never leading,
/// trailing or doubled).
fn digits_with_underscores(digits: &str, radix: u32) -> bool {
    !digits.is_empty()
        && !digits.starts_with('_')
        && !digits.ends_with('_')
        && !digits.contains("__")
        && digits.chars().all(|c| c == '_' || c.is_digit(radix))
}

fn parse_quoted(text: &str) -> Result<String, String> {
    let trimmed = text.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        return Ok(trimmed[1..trimmed.len() - 1].replace("''", "'"));
    }
    if trimmed.starts_with('"') {
        // Reuse the JSON string parser for double quotes.
        let mut parser = JsonParser {
            bytes: trimmed.as_bytes(),
            at: 0,
            duplicates: 0,
            nodes: 0,
        };
        let value = parser.string()?;
        if parser.at != trimmed.len() {
            return Err("trailing characters after quoted string".into());
        }
        return Ok(value);
    }
    Err("not a quoted string".into())
}

/// Does a quote at byte `at` open a quoted scalar, or is
/// it punctuation inside a plain scalar (`don't`, `say
/// "hi`)? A quote opens only at the start of a value:
/// after `:`/`=`/`,`/`-`/`[`/`{`/`(` or an anchor/tag
/// token. Treating every apostrophe as a quote opener
/// used to swallow trailing comments (and, in reverse,
/// an escaped quote used to end a string early and turn
/// its `#` content into a comment).
fn quote_opens(line: &str, at: usize) -> bool {
    let before = line[..at].trim_end();
    let Some(prev) = before.chars().next_back() else {
        return true;
    };
    if matches!(prev, ':' | '=' | ',' | '-' | '[' | '{' | '(' | '?') {
        return true;
    }
    // Anchor/tag token immediately before the quote:
    // `&anchor "x # y"`, `!!str 'x # y'`.
    // Whitespace may be multibyte (NBSP, U+2003, ...):
    // advance past the whole char, never one byte into it.
    let word_start = before
        .char_indices()
        .rev()
        .find(|(_, c)| c.is_whitespace())
        .map(|(i, c)| i + c.len_utf8())
        .unwrap_or(0);
    let word = &before[word_start..];
    word.starts_with('&') || word.starts_with('!')
}

fn strip_comment(line: &str) -> &str {
    // A # starts a comment when preceded by whitespace (or
    // at line start, or right after a closing quote/bracket)
    // and not inside quotes. Escaped quotes inside double
    // quotes and doubled quotes inside single quotes do
    // not end the string.
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_double => i += 1, // skip escaped char below
            b'\'' if in_single => {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 1; // doubled quote: escaped, stay inside
                } else {
                    in_single = false;
                }
            }
            b'"' if in_double => in_double = false,
            b'\'' if !in_double && quote_opens(line, i) => in_single = true,
            b'"' if !in_single && quote_opens(line, i) => in_double = true,
            b'#' if !in_single
                && !in_double
                && (i == 0
                    || bytes[i - 1].is_ascii_whitespace()
                    || matches!(bytes[i - 1], b'"' | b'\'' | b']' | b'}')) =>
            {
                return &line[..i];
            }
            _ => {}
        }
        i += 1;
    }
    line
}

// ------------------------------------------------------------------- YAML

struct YamlLine {
    indent: usize,
    content: String,
}

fn yaml_lines(text: &str) -> Result<Vec<YamlLine>, String> {
    let mut lines = Vec::new();
    let mut ended = false;
    let mut seen_marker = false;
    for raw in text.lines() {
        if raw.contains('\t') {
            return Err("tabs are not supported in YAML indentation".into());
        }
        let without = strip_comment(raw);
        let trimmed = without.trim();
        if trimmed.is_empty() {
            continue;
        }
        let marker_indent = without.len() - without.trim_start().len();
        if marker_indent == 0
            && (trimmed == "---" || trimmed.starts_with("--- ") || trimmed.starts_with("---\t"))
        {
            // A document marker is only a marker before any
            // content. After content (or after an earlier
            // marker) it starts a second document, which
            // this single-value parser must refuse rather
            // than silently merge.
            if !lines.is_empty() || ended || seen_marker {
                return Err("multiple YAML documents are not supported".into());
            }
            seen_marker = true;
            let rest = trimmed[3..].trim();
            if rest.is_empty() {
                continue;
            }
            // `--- value`: the document content starts on
            // the marker line, at the document's base
            // indent, so following lines align with it.
            lines.push(YamlLine {
                indent: 0,
                content: rest.to_string(),
            });
            continue;
        }
        if trimmed == "..." {
            ended = true;
            continue;
        }
        if ended {
            return Err("content after YAML document end".into());
        }
        if trimmed.starts_with('%') {
            return Err("YAML directives are not supported".into());
        }
        let indent = without.len() - without.trim_start().len();
        lines.push(YamlLine {
            indent,
            content: trimmed.to_string(),
        });
        if lines.len() > MAX_DATA_NODES {
            return Err("YAML has too many lines".into());
        }
    }
    Ok(lines)
}

/// Is `text` a block-scalar header (`|`, `>`, with optional
/// chomping `+`/`-` and indentation indicator `1`-`9`, in
/// either order)? Returns (folded, chomping, indicator).
fn block_scalar_header(text: &str) -> Option<(bool, char, Option<usize>)> {
    let mut chars = text.chars();
    let folded = match chars.next()? {
        '|' => false,
        '>' => true,
        _ => return None,
    };
    let mut chomping = ' ';
    let mut indicator = None;
    for c in chars {
        match c {
            '+' | '-' if chomping == ' ' => chomping = c,
            '1'..='9' if indicator.is_none() => {
                indicator = Some(c as usize - '0' as usize);
            }
            _ => return None,
        }
    }
    Some((folded, chomping, indicator))
}

/// Rewrite YAML block scalars into double-quoted strings on
/// the header line, consuming the indented raw lines that
/// follow. Doing this before comment-stripping/trimming is
/// what preserves `#`, tabs and blank lines inside literal
/// content. A header is recognised only as the whole value
/// of a mapping entry, a sequence item, or a bare document,
/// optionally preceded by one anchor and/or one tag; a `|`
/// inside a quoted or flow value is never a header because
/// the value must match the header exactly.
fn expand_yaml_block_scalars(text: &str) -> Result<String, String> {
    let raw_lines: Vec<&str> = text.lines().collect();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < raw_lines.len() {
        let raw = raw_lines[i];
        let without_comment = strip_comment(raw);
        let indent = without_comment.len() - without_comment.trim_start().len();
        let content = without_comment.trim();
        // Split "prefix value" where prefix is `key:`,
        // `-`, `- key:`, or empty, and value may carry an
        // anchor/tag before the header.
        let (prefix, value) = if let Some(rest) = content.strip_prefix("--- ") {
            match split_key_value(rest) {
                Some((k, v)) => (format!("--- {k}:"), v),
                None => ("---".to_string(), rest.trim().to_string()),
            }
        } else if let Some(rest) = content.strip_prefix("- ") {
            match split_key_value(rest) {
                Some((k, v)) => (format!("- {k}:"), v),
                None => ("-".to_string(), rest.trim().to_string()),
            }
        } else if content == "-" {
            ("-".to_string(), String::new())
        } else {
            match split_key_value(content) {
                Some((k, v)) => (format!("{k}:"), v),
                None => (String::new(), content.to_string()),
            }
        };
        let mut tokens: Vec<&str> = value.split_whitespace().collect();
        let header = tokens.pop().unwrap_or("");
        let decorations_ok = tokens.len() <= 2
            && tokens
                .iter()
                .all(|t| t.starts_with('&') || t.starts_with('!'));
        let Some((folded, chomping, indicator)) =
            block_scalar_header(header).filter(|_| decorations_ok)
        else {
            out.push(raw.to_string());
            i += 1;
            continue;
        };
        // The scalar node's indent is the key column: for
        // `- key: |` that is the dash column + 2, so a
        // sibling key at that column ends the scalar
        // instead of being swallowed or under-indented.
        let effective_indent = if prefix.starts_with("- ") && prefix.contains(':') {
            indent + 2
        } else {
            indent
        };
        // Collect following blank or more-indented lines.
        let mut collected: Vec<&str> = Vec::new();
        let mut j = i + 1;
        while j < raw_lines.len() {
            let line = raw_lines[j];
            if line.trim().is_empty() {
                collected.push(line);
                j += 1;
                continue;
            }
            let line_indent = line.len() - line.trim_start_matches(' ').len();
            if line.trim_start().starts_with('#') && line_indent <= effective_indent {
                // A less-indented comment is outside the
                // scalar, not body text.
                break;
            }
            if line_indent > effective_indent {
                collected.push(line);
                j += 1;
            } else {
                break;
            }
        }
        // Trailing blank lines belong to chomping, not body.
        let trailing_blanks = collected
            .iter()
            .rev()
            .take_while(|l| l.trim().is_empty())
            .count();
        let body_lines = &collected[..collected.len() - trailing_blanks];
        let content_indent = match indicator {
            Some(d) => effective_indent + d,
            None => body_lines
                .iter()
                .filter(|l| !l.trim().is_empty())
                .map(|l| l.len() - l.trim_start_matches(' ').len())
                .next()
                .unwrap_or(effective_indent + 1),
        };
        if content_indent <= effective_indent {
            return Err("YAML block scalar indentation indicator too small".into());
        }
        let mut dedented: Vec<String> = Vec::new();
        for line in body_lines {
            if line.trim().is_empty() {
                // Blank body lines keep whitespace beyond
                // the content indent.
                if line.len() > content_indent {
                    dedented.push(line[content_indent..].to_string());
                } else {
                    dedented.push(String::new());
                }
                continue;
            }
            let line_indent = line.len() - line.trim_start_matches(' ').len();
            if line_indent < content_indent {
                return Err("YAML block scalar line is under-indented".into());
            }
            dedented.push(line[content_indent..].to_string());
        }
        let mut scalar = if dedented.is_empty() {
            String::new()
        } else if folded {
            // Leading blank lines are content: one leading
            // newline each, before folding starts.
            let leading_blanks = dedented.iter().take_while(|l| l.is_empty()).count();
            let mut folded_text = "\n".repeat(leading_blanks);
            for (idx, line) in dedented[leading_blanks..].iter().enumerate() {
                if idx == 0 {
                    folded_text.push_str(line);
                    continue;
                }
                let prev = &dedented[leading_blanks + idx - 1];
                let more_indented = line.starts_with(' ') || prev.starts_with(' ');
                if prev.is_empty() && !line.is_empty() {
                    // The blank line already emitted its
                    // newline; a paragraph break is one
                    // newline, not two.
                } else if line.is_empty() || more_indented {
                    folded_text.push('\n');
                } else {
                    folded_text.push(' ');
                }
                folded_text.push_str(line);
            }
            folded_text
        } else {
            dedented.join("\n")
        };
        match chomping {
            '-' => {}
            '+' => {
                if !dedented.is_empty() {
                    scalar.push('\n');
                }
                for _ in 0..trailing_blanks {
                    scalar.push('\n');
                }
            }
            _ => {
                // Clip: one trailing newline, unless the
                // document ends inside the scalar without
                // a final line break.
                let at_eof_without_newline = j >= raw_lines.len() && !text.ends_with('\n');
                if !dedented.is_empty() && !at_eof_without_newline {
                    scalar.push('\n');
                }
            }
        }
        if scalar.len() > MAX_DATA_INPUT_BYTES {
            return Err("YAML block scalar too large".into());
        }
        let mut quoted = String::new();
        json_escape(&scalar, &mut quoted);
        let mut rewritten = " ".repeat(indent);
        if !prefix.is_empty() {
            rewritten.push_str(&prefix);
            rewritten.push(' ');
        }
        for token in &tokens {
            rewritten.push_str(token);
            rewritten.push(' ');
        }
        rewritten.push_str(&quoted);
        out.push(rewritten);
        i = j;
    }
    Ok(out.join("\n"))
}

fn yaml_anchor_name(token: &str) -> Option<&str> {
    let name = token.strip_prefix('&')?;
    if !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        Some(name)
    } else {
        None
    }
}

fn yaml_alias_name(token: &str) -> Option<&str> {
    let name = token.strip_prefix('*')?;
    if !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        Some(name)
    } else {
        None
    }
}

/// Apply a YAML core tag to an already-parsed value.
/// Unknown and custom tags are refused: silently dropping
/// a tag would misrepresent the document's meaning.
fn yaml_apply_tag(tag: &str, value: DataValue) -> Result<DataValue, String> {
    let scalar_text = |value: &DataValue| -> Option<String> {
        match value {
            DataValue::Str(s) => Some(s.clone()),
            DataValue::Int(i) => Some(i.to_string()),
            DataValue::Float(f) => Some(float_text(*f)),
            DataValue::Bool(b) => Some(b.to_string()),
            DataValue::Null => Some("null".to_string()),
            _ => None,
        }
    };
    match tag {
        "!!str" => scalar_text(&value)
            .map(DataValue::Str)
            .ok_or_else(|| "YAML !!str on a collection".to_string()),
        "!!int" => match &value {
            DataValue::Int(_) => Ok(value),
            DataValue::Str(s) => parse_yaml_int(s.trim())
                .map(DataValue::Int)
                .ok_or_else(|| "YAML !!int value is not an integer".to_string()),
            _ => Err("YAML !!int on a non-scalar".into()),
        },
        "!!float" => match &value {
            DataValue::Float(_) => Ok(value),
            DataValue::Int(i) => Ok(DataValue::Float(*i as f64)),
            DataValue::Str(s) => parse_yaml_float(s.trim())
                .map(DataValue::Float)
                .ok_or_else(|| "YAML !!float value is not a number".to_string()),
            _ => Err("YAML !!float on a non-scalar".into()),
        },
        "!!bool" => match &value {
            DataValue::Bool(_) => Ok(value),
            DataValue::Str(s) => match s.trim() {
                "true" | "True" | "TRUE" => Ok(DataValue::Bool(true)),
                "false" | "False" | "FALSE" => Ok(DataValue::Bool(false)),
                _ => Err("YAML !!bool value is not a boolean".into()),
            },
            _ => Err("YAML !!bool on a non-scalar".into()),
        },
        "!!null" => match &value {
            DataValue::Null => Ok(value),
            DataValue::Str(s) if matches!(s.trim(), "" | "~" | "null" | "Null" | "NULL") => {
                Ok(DataValue::Null)
            }
            _ => Err("YAML !!null on a non-null value".into()),
        },
        "!!seq" => match value {
            DataValue::Arr(_) => Ok(value),
            _ => Err("YAML !!seq on a non-sequence".into()),
        },
        "!!map" => match value {
            DataValue::Obj(_) => Ok(value),
            _ => Err("YAML !!map on a non-mapping".into()),
        },
        // The tag text is input; never echo it into an
        // error that may be logged.
        _ => Err("unsupported YAML tag".into()),
    }
}

impl YamlParser {
    /// Charge a clone (anchor store or alias expansion)
    /// against the node budget. This is the billion-laughs
    /// guard: nested anchors cannot expand past the same
    /// node cap a plain document obeys.
    fn charge_clone(&mut self, value: &DataValue) -> Result<(), String> {
        // Alias wrapping must not bypass the depth cap:
        // each wrap adds a level, and an uncapped chain
        // recurses in node_count/depth/clone/drop/emit.
        if value.depth() > MAX_DATA_DEPTH {
            return Err("YAML alias expansion exceeds the depth budget".into());
        }
        self.clone_nodes = self
            .clone_nodes
            .checked_add(value.node_count())
            .ok_or("YAML alias expansion too large")?;
        if self.clone_nodes > MAX_DATA_NODES {
            return Err("YAML alias expansion exceeds the node budget".into());
        }
        // Bytes as well as nodes: a single huge anchored
        // string is one node, so a node-only budget lets
        // aliasing it allocate without bound relative to
        // the input size.
        self.clone_bytes = self
            .clone_bytes
            .checked_add(value.byte_size())
            .ok_or("YAML alias expansion too large")?;
        if self.clone_bytes > MAX_YAML_CLONE_BYTES {
            return Err("YAML alias expansion exceeds the byte budget".into());
        }
        Ok(())
    }

    fn store_anchor(&mut self, name: &str, value: &DataValue) -> Result<(), String> {
        if !self.anchors.contains_key(name) && self.anchors.len() >= 1_024 {
            return Err("too many YAML anchors".into());
        }
        self.charge_clone(value)?;
        self.anchors.insert(name.to_string(), value.clone());
        Ok(())
    }

    /// Split leading `&anchor` / `!!tag` decorations from a
    /// value. Returns (anchor, tag, rest); rest may be
    /// empty when the value is a nested block.
    fn decorations<'a>(
        text: &'a str,
    ) -> Result<(Option<&'a str>, Option<&'a str>, &'a str), String> {
        let mut anchor = None;
        let mut tag = None;
        let mut rest = text.trim();
        loop {
            let first = rest.split_whitespace().next().unwrap_or("");
            if let Some(name) = yaml_anchor_name(first) {
                if anchor.is_some() {
                    return Err("YAML value has two anchors".into());
                }
                anchor = Some(name);
                rest = rest[first.len()..].trim_start();
            } else if first.starts_with('!') && first.len() > 1 {
                if tag.is_some() {
                    return Err("YAML value has two tags".into());
                }
                tag = Some(first);
                rest = rest[first.len()..].trim_start();
            } else {
                break;
            }
            if rest.is_empty() {
                break;
            }
        }
        Ok((anchor, tag, rest))
    }

    fn finish_decorated(
        &mut self,
        anchor: Option<&str>,
        tag: Option<&str>,
        value: DataValue,
    ) -> Result<DataValue, String> {
        let value = match tag {
            Some(tag) => yaml_apply_tag(tag, value)?,
            None => value,
        };
        if let Some(name) = anchor {
            self.store_anchor(name, &value)?;
        }
        Ok(value)
    }

    fn flow(&mut self, text: &str, depth: usize) -> Result<DataValue, String> {
        if depth > MAX_DATA_DEPTH {
            return Err("YAML nested too deeply".into());
        }
        let (anchor, tag, trimmed) = Self::decorations(text)?;
        if trimmed.is_empty() && (anchor.is_some() || tag.is_some()) {
            // Empty node: anchors as null, `!!str` as "".
            let value = if tag == Some("!!str") {
                DataValue::Str(String::new())
            } else {
                DataValue::Null
            };
            return self.finish_decorated(
                anchor,
                if tag == Some("!!str") { None } else { tag },
                value,
            );
        }
        if let Some(name) = yaml_alias_name(trimmed) {
            if anchor.is_some() || tag.is_some() {
                return Err("YAML alias cannot carry an anchor or tag".into());
            }
            let value = self
                .anchors
                .get(name)
                .cloned()
                .ok_or_else(|| "unknown YAML alias".to_string())?;
            self.charge_clone(&value)?;
            return self.finish_decorated(None, tag, value);
        }
        if trimmed.len() >= 2 && trimmed.starts_with('[') && trimmed.ends_with(']') {
            let inner = &trimmed[1..trimmed.len() - 1];
            let mut items = Vec::new();
            for part in flow_parts(inner)? {
                items.push(self.flow(&part, depth + 1)?);
            }
            return self.finish_decorated(anchor, tag, DataValue::Arr(items));
        }
        if trimmed.len() >= 2 && trimmed.starts_with('{') && trimmed.ends_with('}') {
            let inner = &trimmed[1..trimmed.len() - 1];
            let mut pairs: Vec<Option<(String, DataValue)>> = Vec::new();
            let mut seen: HashMap<String, usize> = HashMap::new();
            let mut merged = std::collections::HashSet::new();
            for part in flow_parts(inner)? {
                let (raw_key, value) = split_key_value(&part)
                    .ok_or_else(|| "invalid YAML flow mapping entry".to_string())?;
                let is_merge_key = raw_key.trim() == "<<";
                let key = yaml_key(&raw_key)?;
                let value = self.flow(&value, depth + 1)?;
                if is_merge_key {
                    let sources = match value {
                        DataValue::Obj(pairs) => vec![pairs],
                        DataValue::Arr(items) => {
                            let mut sources = Vec::new();
                            for item in items {
                                match item {
                                    DataValue::Obj(pairs) => sources.push(pairs),
                                    _ => return Err("YAML merge source is not a mapping".into()),
                                }
                            }
                            sources
                        }
                        _ => return Err("YAML merge value is not a mapping".into()),
                    };
                    for source in sources {
                        for (merged_key, merged_value) in source {
                            if !seen.contains_key(&merged_key) {
                                seen.insert(merged_key.clone(), pairs.len());
                                merged.insert(merged_key.clone());
                                pairs.push(Some((merged_key, merged_value)));
                            }
                        }
                    }
                    continue;
                }
                if let Some(&old) = seen.get(&key) {
                    if !merged.remove(&key) {
                        self.duplicates += 1;
                    }
                    pairs[old] = None;
                }
                seen.insert(key.clone(), pairs.len());
                pairs.push(Some((key, value)));
            }
            return self.finish_decorated(
                anchor,
                tag,
                DataValue::Obj(pairs.into_iter().flatten().collect()),
            );
        }
        let value = if tag == Some("!!str") && !trimmed.starts_with(['[', '{']) {
            // !!str preserves the original scalar text
            // (`True`, `1.50`, `~`), it does not re-render
            // the typed value.
            let text = if trimmed.starts_with('"') || trimmed.starts_with('\'') {
                parse_quoted(trimmed)?
            } else {
                trimmed.to_string()
            };
            return self.finish_decorated(anchor, None, DataValue::Str(text));
        } else if trimmed.starts_with('"') || trimmed.starts_with('\'') {
            DataValue::Str(parse_quoted(trimmed)?)
        } else if trimmed.starts_with(['&', '*', '!', '|', '>', '%']) {
            return Err(
                "unsupported YAML value (bad anchor/alias/tag or block scalar header)".into(),
            );
        } else {
            plain_scalar(trimmed)
        };
        self.finish_decorated(anchor, tag, value)
    }
}

fn split_flow(inner: &str) -> Result<Vec<String>, String> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut in_single = false;
    let mut in_double = false;
    let mut current = String::new();
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if in_double => {
                current.push(c);
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            '\'' if in_single => {
                current.push(c);
                if chars.peek() == Some(&'\'') {
                    // Doubled quote inside a single-quoted
                    // scalar: content, not the closer.
                    current.push(chars.next().unwrap_or('\''));
                } else {
                    in_single = false;
                }
            }
            '\'' if !in_double => {
                in_single = true;
                current.push(c);
            }
            '"' if !in_single => {
                in_double = !in_double;
                current.push(c);
            }
            '[' | '{' if !in_single && !in_double => {
                depth += 1;
                current.push(c);
            }
            ']' | '}' if !in_single && !in_double => {
                depth -= 1;
                if depth < 0 {
                    return Err("unbalanced flow collection".into());
                }
                current.push(c);
            }
            ',' if depth == 0 && !in_single && !in_double => {
                parts.push(std::mem::take(&mut current));
            }
            _ => current.push(c),
        }
    }
    if depth != 0 || in_single || in_double {
        return Err("unbalanced flow collection".into());
    }
    parts.push(current);
    Ok(parts)
}

/// Flow-collection entries with empty slots rejected: a
/// trailing comma is legal, `[1,,2]` / `[,]` / `{,}` are
/// not, and silently skipping the empty slot used to
/// reinterpret them as shorter collections.
fn flow_parts(inner: &str) -> Result<Vec<String>, String> {
    if inner.trim().is_empty() {
        return Ok(Vec::new());
    }
    let parts = split_flow(inner)?;
    let mut out = Vec::new();
    for (idx, part) in parts.iter().enumerate() {
        if part.trim().is_empty() {
            if idx + 1 == parts.len() && parts.len() > 1 {
                continue; // trailing comma
            }
            return Err("empty entry in flow collection".into());
        }
        out.push(part.clone());
    }
    Ok(out)
}

/// Split `key: value` at the first colon that is followed
/// by a space or end-of-line and outside quotes/flow.
fn split_key_value(text: &str) -> Option<(String, String)> {
    let bytes = text.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut depth = 0i32;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_double => i += 1,
            b'\'' if in_single => {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 1;
                } else {
                    in_single = false;
                }
            }
            b'"' if in_double => in_double = false,
            b'\'' if !in_double && quote_opens(text, i) => in_single = true,
            b'"' if !in_single && quote_opens(text, i) => in_double = true,
            b'[' | b'{' if !in_single && !in_double => depth += 1,
            b']' | b'}' if !in_single && !in_double => depth -= 1,
            b':' if depth == 0
                && !in_single
                && !in_double
                && (i + 1 == bytes.len() || bytes[i + 1] == b' ') =>
            {
                return Some((
                    text[..i].trim().to_string(),
                    text[i + 1..].trim().to_string(),
                ));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn yaml_key(text: &str) -> Result<String, String> {
    let trimmed = text.trim();
    if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        parse_quoted(trimmed)
    } else if trimmed.is_empty() {
        Err("empty YAML key".into())
    } else {
        Ok(trimmed.to_string())
    }
}

struct YamlParser {
    lines: Vec<YamlLine>,
    at: usize,
    duplicates: usize,
    anchors: HashMap<String, DataValue>,
    clone_nodes: usize,
    clone_bytes: usize,
}

impl YamlParser {
    fn block(&mut self, indent: usize, depth: usize) -> Result<DataValue, String> {
        if depth > MAX_DATA_DEPTH {
            return Err("YAML nested too deeply".into());
        }
        let Some(line) = self.lines.get(self.at) else {
            return Ok(DataValue::Null);
        };
        if line.indent < indent {
            return Ok(DataValue::Null);
        }
        if line.content == "-" || line.content.starts_with("- ") {
            self.sequence(line.indent, depth)
        } else if split_key_value(&line.content).is_none()
            && Self::decorations(&line.content)
                .is_ok_and(|(a, t, rest)| (a.is_some() || t.is_some()) && rest.is_empty())
            && self.lines.get(self.at + 1).is_some()
        {
            // Anchor/tag alone over a nested block
            // (`&a` then a sequence/mapping).
            let content = line.content.clone();
            let (anchor, tag, _) = Self::decorations(&content)?;
            self.at += 1;
            let next_indent = self.lines[self.at].indent;
            let value = self.block(next_indent, depth + 1)?;
            self.finish_decorated(anchor, tag, value)
        } else if split_key_value(&line.content).is_some() {
            self.mapping(line.indent, depth)
        } else {
            let content = line.content.clone();
            let value = self.flow(&content, depth)?;
            self.at += 1;
            Ok(value)
        }
    }

    fn sequence(&mut self, indent: usize, depth: usize) -> Result<DataValue, String> {
        let mut items = Vec::new();
        while let Some(line) = self.lines.get(self.at) {
            if line.indent != indent || !(line.content == "-" || line.content.starts_with("- ")) {
                break;
            }
            let rest = line.content[1..].trim().to_string();
            self.at += 1;
            if rest.is_empty() {
                let next_indent = self
                    .lines
                    .get(self.at)
                    .map(|l| l.indent)
                    .unwrap_or(indent + 1);
                items.push(self.block(next_indent.max(indent + 1), depth + 1)?);
            } else if split_key_value(&rest).is_some() {
                // Inline first key of a mapping whose remaining
                // keys sit at indent + 2.
                let virtual_indent = indent + 2;
                let mut pairs: Vec<Option<(String, DataValue)>> = Vec::new();
                let mut seen: HashMap<String, usize> = HashMap::new();
                let mut merged = std::collections::HashSet::new();
                self.mapping_entry(
                    &rest,
                    virtual_indent,
                    depth + 1,
                    &mut pairs,
                    &mut seen,
                    &mut merged,
                )?;
                while let Some(next) = self.lines.get(self.at) {
                    if next.indent != virtual_indent || split_key_value(&next.content).is_none() {
                        break;
                    }
                    let content = next.content.clone();
                    self.at += 1;
                    self.mapping_entry(
                        &content,
                        virtual_indent,
                        depth + 1,
                        &mut pairs,
                        &mut seen,
                        &mut merged,
                    )?;
                }
                items.push(DataValue::Obj(pairs.into_iter().flatten().collect()));
            } else {
                items.push(self.sequence_item_value(&rest, indent, depth)?);
            }
            if items.len() > MAX_DATA_NODES {
                return Err("YAML sequence too large".into());
            }
        }
        Ok(DataValue::Arr(items))
    }

    fn mapping(&mut self, indent: usize, depth: usize) -> Result<DataValue, String> {
        let mut pairs: Vec<Option<(String, DataValue)>> = Vec::new();
        let mut seen: HashMap<String, usize> = HashMap::new();
        let mut merged = std::collections::HashSet::new();
        while let Some(line) = self.lines.get(self.at) {
            if line.indent != indent || split_key_value(&line.content).is_none() {
                break;
            }
            let content = line.content.clone();
            self.at += 1;
            self.mapping_entry(&content, indent, depth, &mut pairs, &mut seen, &mut merged)?;
        }
        Ok(DataValue::Obj(pairs.into_iter().flatten().collect()))
    }

    /// A sequence item that is not an inline mapping: a
    /// flow/scalar value, an alias, or decorations alone
    /// (`- &anchor`) over a nested block.
    fn sequence_item_value(
        &mut self,
        rest: &str,
        indent: usize,
        depth: usize,
    ) -> Result<DataValue, String> {
        let (anchor, tag, value_text) = Self::decorations(rest)?;
        if value_text.is_empty() && (anchor.is_some() || tag.is_some()) {
            let next_indent = self
                .lines
                .get(self.at)
                .map(|l| l.indent)
                .unwrap_or(indent + 1);
            if next_indent <= indent {
                // Empty node (`- &a` before the next item).
                let value = if tag == Some("!!str") {
                    DataValue::Str(String::new())
                } else {
                    DataValue::Null
                };
                return self.finish_decorated(
                    anchor,
                    if tag == Some("!!str") { None } else { tag },
                    value,
                );
            }
            let value = self.block(next_indent, depth + 1)?;
            return self.finish_decorated(anchor, tag, value);
        }
        self.flow(rest, depth + 1)
    }

    /// Mapping key with optional anchor/alias/tag:
    /// `&a key: 1` anchors the key scalar, `*a : 1` uses
    /// the anchored string as the key.
    fn yaml_key_decorated(&mut self, raw_key: &str) -> Result<String, String> {
        let trimmed = raw_key.trim();
        if let Some(name) = yaml_alias_name(trimmed) {
            // Charge the key clone like any alias expansion:
            // a huge anchored key string reused on many
            // lines must not allocate unbounded vs input.
            let value = self
                .anchors
                .get(name)
                .cloned()
                .ok_or_else(|| "unknown YAML alias".to_string())?;
            self.charge_clone(&value)?;
            return match value {
                DataValue::Str(text) => Ok(text),
                _ => Err("YAML alias key is not a string".into()),
            };
        }
        let (anchor, tag, rest) = Self::decorations(trimmed)?;
        if anchor.is_none() && tag.is_none() {
            return yaml_key(trimmed);
        }
        if rest.is_empty() {
            return Err("YAML anchor/tag without a key".into());
        }
        let key = yaml_key(rest)?;
        let value = self.finish_decorated(anchor, tag, DataValue::Str(key))?;
        match value {
            DataValue::Str(text) => Ok(text),
            _ => Err("YAML key tag did not produce a string".into()),
        }
    }

    fn mapping_entry(
        &mut self,
        content: &str,
        indent: usize,
        depth: usize,
        pairs: &mut Vec<Option<(String, DataValue)>>,
        seen: &mut HashMap<String, usize>,
        merged: &mut std::collections::HashSet<String>,
    ) -> Result<(), String> {
        let (raw_key, value_text) = split_key_value(content).ok_or("invalid YAML mapping entry")?;
        // Only an unquoted `<<` is the merge key; a quoted
        // "<<" is an ordinary string key.
        let is_merge_key = raw_key.trim() == "<<";
        let key = self.yaml_key_decorated(&raw_key)?;
        let (anchor, tag, bare_value) = Self::decorations(&value_text)?;
        let value = if bare_value.is_empty() {
            // Empty value, or decorations alone over a nested
            // block (`key: &anchor` then indented mapping).
            let nested = match self.lines.get(self.at) {
                Some(next) if next.indent > indent => self.block(next.indent, depth + 1)?,
                Some(next)
                    if next.indent == indent
                        && (next.content == "-" || next.content.starts_with("- ")) =>
                {
                    // Sequences may sit at the key's indent.
                    self.sequence(indent, depth + 1)?
                }
                _ => DataValue::Null,
            };
            if anchor.is_some() || tag.is_some() {
                if nested == DataValue::Null && tag == Some("!!str") {
                    // `key: !!str` with nothing under it is
                    // the empty string, not "null".
                    self.finish_decorated(anchor, None, DataValue::Str(String::new()))?
                } else {
                    self.finish_decorated(anchor, tag, nested)?
                }
            } else {
                nested
            }
        } else {
            self.flow(&value_text, depth + 1)?
        };
        if is_merge_key {
            // Merge key: earlier sources win, explicit keys
            // (before or after) win over merged ones, and a
            // merged key later overridden explicitly is not a
            // duplicate.
            let sources = match value {
                DataValue::Obj(pairs) => vec![pairs],
                DataValue::Arr(items) => {
                    let mut sources = Vec::new();
                    for item in items {
                        match item {
                            DataValue::Obj(pairs) => sources.push(pairs),
                            _ => return Err("YAML merge source is not a mapping".into()),
                        }
                    }
                    sources
                }
                _ => return Err("YAML merge value is not a mapping".into()),
            };
            for source in sources {
                for (merged_key, merged_value) in source {
                    if !seen.contains_key(&merged_key) {
                        seen.insert(merged_key.clone(), pairs.len());
                        merged.insert(merged_key.clone());
                        pairs.push(Some((merged_key, merged_value)));
                    }
                }
            }
            return Ok(());
        }
        // Index map + tombstone: O(1) duplicate handling
        // instead of rescanning all prior pairs per key.
        if let Some(&old) = seen.get(&key) {
            if !merged.remove(&key) {
                self.duplicates += 1;
            }
            pairs[old] = None;
        }
        seen.insert(key.clone(), pairs.len());
        pairs.push(Some((key, value)));
        Ok(())
    }
}

pub fn parse_yaml(text: &str) -> Result<ParseOutcome, String> {
    check_input(text)?;
    let expanded = expand_yaml_block_scalars(text)?;
    let lines = yaml_lines(&expanded)?;
    if lines.is_empty() {
        return outcome(DataValue::Null, 0);
    }
    let mut parser = YamlParser {
        lines,
        at: 0,
        duplicates: 0,
        anchors: HashMap::new(),
        clone_nodes: 0,
        clone_bytes: 0,
    };
    let base = parser.lines[0].indent;
    let value = parser.block(base, 0)?;
    if parser.at != parser.lines.len() {
        return Err("inconsistent YAML indentation".into());
    }
    outcome(value, parser.duplicates)
}

// ------------------------------------------------------------------- TOML

/// Parse the body of a TOML multiline basic string
/// (between the triple-quote delimiters): a newline right
/// after the opening delimiter is trimmed, escapes work as
/// in a basic string, and a backslash at end of line trims
/// all following whitespace including newlines.
fn toml_multiline_basic(body: &str) -> Result<String, String> {
    // Newlines normalize to LF; control characters other
    // than tab/newline (and DEL) are illegal in TOML
    // strings.
    if body
        .chars()
        .any(|c| (c.is_control() && !matches!(c, '\t' | '\n' | '\r')) || c == '\u{7f}')
    {
        return Err("control character in TOML string".into());
    }
    let normalized = body.replace("\r\n", "\n").replace('\r', "\n");
    let body = normalized.strip_prefix('\n').unwrap_or(&normalized);
    let mut out = String::new();
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        // Line-ending backslash: only whitespace may follow
        // it on the line, then all whitespace is skipped.
        let mut lookahead = chars.clone();
        while matches!(lookahead.peek(), Some(' ' | '\t')) {
            lookahead.next();
        }
        if matches!(lookahead.peek(), Some('\n' | '\r')) {
            while matches!(lookahead.peek(), Some(' ' | '\t' | '\n' | '\r')) {
                lookahead.next();
            }
            chars = lookahead;
            continue;
        }
        let esc = chars.next().ok_or("unterminated TOML escape")?;
        match esc {
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            'b' => out.push('\u{0008}'),
            't' => out.push('\t'),
            'n' => out.push('\n'),
            'f' => out.push('\u{000C}'),
            'r' => out.push('\r'),
            'e' => out.push('\u{001B}'),
            'u' | 'U' => {
                let digits = if esc == 'u' { 4 } else { 8 };
                let mut value = 0u32;
                for _ in 0..digits {
                    let d = chars
                        .next()
                        .and_then(|c| c.to_digit(16))
                        .ok_or("invalid TOML unicode escape")?;
                    value = value * 16 + d;
                }
                out.push(char::from_u32(value).ok_or("invalid TOML unicode escape")?);
            }
            _ => return Err("invalid TOML escape".into()),
        }
        if out.len() > MAX_DATA_INPUT_BYTES {
            return Err("TOML string too long".into());
        }
    }
    Ok(out)
}

/// Rewrite TOML multiline strings (triple-double-quote
/// basic and triple-single-quote literal) into single-line
/// basic strings, so the line-oriented parser below never
/// has to join lines inside a string (which would corrupt
/// its whitespace and `#` characters). The scan respects
/// single-line strings and comments, so delimiters inside
/// them are untouched.
fn expand_toml_multiline(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &text[i..];
        if rest.starts_with("\"\"\"") || rest.starts_with("'''") {
            // Multiline strings are values only: as a key
            // or table header they must refuse, not expand
            // into a quoted key the parser then accepts.
            let before = text[..i].trim_end();
            let prev = before.chars().next_back();
            let header_bracket = prev == Some('[') && {
                let line_start = before.rfind('\n').map(|at| at + 1).unwrap_or(0);
                !before[line_start..].contains('=')
            };
            if !matches!(prev, Some('=' | '[' | '{' | ',')) || header_bracket {
                return Err("TOML multiline string is only allowed as a value".into());
            }
            let basic = rest.starts_with("\"\"\"");
            let delim = if basic { "\"\"\"" } else { "'''" };
            // Content may contain one or two quote chars;
            // the first run of three closes.
            let after = &rest[3..];
            let mut close = None;
            let mut scan = 0usize;
            while scan < after.len() {
                if basic && after[scan..].starts_with('\\') {
                    // An escaped quote cannot start the closer.
                    scan += 1 + after[scan + 1..].chars().next().map_or(0, char::len_utf8);
                    continue;
                }
                if after[scan..].starts_with(delim) {
                    close = Some(scan);
                    break;
                }
                scan += after[scan..].chars().next().map_or(1, char::len_utf8);
            }
            let Some(close) = close else {
                return Err("unterminated TOML multiline string".into());
            };
            let body = &after[..close];
            // Quotes right after the closer (up to two) are
            // content quotes, per TOML's quoting rules.
            let mut extra = 0usize;
            while extra < 2
                && after[close + 3 + extra..].starts_with(if basic { '"' } else { '\'' })
            {
                extra += 1;
            }
            let value = if basic {
                let mut body_owned = body.to_string();
                for _ in 0..extra {
                    body_owned.push('"');
                }
                toml_multiline_basic(&body_owned)?
            } else {
                if body
                    .chars()
                    .any(|c| (c.is_control() && !matches!(c, '\t' | '\n' | '\r')) || c == '\u{7f}')
                {
                    return Err("control character in TOML string".into());
                }
                let normalized = body.replace("\r\n", "\n").replace('\r', "\n");
                let body = normalized.strip_prefix('\n').unwrap_or(&normalized);
                let mut value = body.to_string();
                for _ in 0..extra {
                    value.push('\'');
                }
                value
            };
            json_escape(&value, &mut out);
            i += 3 + close + 3 + extra;
            continue;
        }
        let c = rest.chars().next().expect("non-empty rest");
        match c {
            '"' | '\'' => {
                // Copy a single-line string verbatim.
                let quote = c;
                out.push(c);
                i += c.len_utf8();
                let mut closed = false;
                while i < bytes.len() {
                    let ch = text[i..].chars().next().expect("in bounds");
                    out.push(ch);
                    i += ch.len_utf8();
                    if quote == '"' && ch == '\\' {
                        if let Some(next) = text[i..].chars().next() {
                            out.push(next);
                            i += next.len_utf8();
                        }
                    } else if ch == quote {
                        closed = true;
                        break;
                    } else if ch == '\n' {
                        break;
                    }
                }
                if !closed {
                    return Err("unterminated TOML string".into());
                }
            }
            '#' => {
                // Comment: copy to end of line untouched.
                while i < bytes.len() && bytes[i] != b'\n' {
                    let ch = text[i..].chars().next().expect("in bounds");
                    out.push(ch);
                    i += ch.len_utf8();
                }
            }
            _ => {
                out.push(c);
                i += c.len_utf8();
            }
        }
    }
    Ok(out)
}

fn toml_value(text: &str, depth: usize) -> Result<DataValue, String> {
    if depth > MAX_DATA_DEPTH {
        return Err("TOML nested too deeply".into());
    }
    let trimmed = text.trim();
    if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        // Multiline strings normally arrive already rewritten
        // by expand_toml_multiline; handle a closed one here
        // too so toml_value is correct standalone.
        if (trimmed.starts_with("\"\"\"") && trimmed.ends_with("\"\"\"") && trimmed.len() >= 6)
            || (trimmed.starts_with("'''") && trimmed.ends_with("'''") && trimmed.len() >= 6)
        {
            let basic = trimmed.starts_with("\"\"\"");
            let body = &trimmed[3..trimmed.len() - 3];
            return Ok(DataValue::Str(if basic {
                toml_multiline_basic(body)?
            } else {
                if body
                    .chars()
                    .any(|c| (c.is_control() && !matches!(c, '\t' | '\n' | '\r')) || c == '\u{7f}')
                {
                    return Err("control character in TOML string".into());
                }
                let normalized = body.replace("\r\n", "\n").replace('\r', "\n");
                normalized
                    .strip_prefix('\n')
                    .unwrap_or(&normalized)
                    .to_string()
            }));
        }
        // Literal strings have no escapes and cannot contain
        // a quote: `'a'b'` is two strings, not one.
        if trimmed.starts_with('\'') {
            if trimmed.len() >= 2
                && trimmed.ends_with('\'')
                && !trimmed[1..trimmed.len() - 1].contains('\'')
            {
                return Ok(DataValue::Str(trimmed[1..trimmed.len() - 1].to_string()));
            }
            return Err("unterminated TOML literal string".into());
        }
        return Ok(DataValue::Str(parse_quoted(trimmed)?));
    }
    if trimmed.len() >= 2 && trimmed.starts_with('[') && trimmed.ends_with(']') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut items = Vec::new();
        for part in flow_parts(inner)? {
            items.push(toml_value(&part, depth + 1)?);
        }
        return Ok(DataValue::Arr(items));
    }
    if trimmed.len() >= 2 && trimmed.starts_with('{') && trimmed.ends_with('}') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut table = TomlTable::new(TableKind::Inline);
        for part in flow_parts(inner)? {
            let (key, value) =
                split_toml_assignment(&part).ok_or("invalid TOML inline table entry")?;
            table.insert_dotted(&toml_key_path(&key)?, toml_value(&value, depth + 1)?)?;
        }
        return Ok(table.into_value());
    }
    match trimmed {
        "true" => return Ok(DataValue::Bool(true)),
        "false" => return Ok(DataValue::Bool(false)),
        "inf" | "+inf" => return Ok(DataValue::Float(f64::INFINITY)),
        "-inf" => return Ok(DataValue::Float(f64::NEG_INFINITY)),
        "nan" | "+nan" | "-nan" => return Ok(DataValue::Float(f64::NAN)),
        _ => {}
    }
    // Datetimes are preserved verbatim as strings, but
    // only when they are real calendar/clock values.
    // Checked before numbers: a date's dashes are not a
    // malformed integer.
    if is_toml_datetime_shaped(trimmed) {
        if is_toml_datetime(trimmed) {
            return Ok(DataValue::Str(trimmed.to_string()));
        }
        return Err("invalid TOML datetime".into());
    }
    if let Some(value) = parse_toml_number(trimmed)? {
        return Ok(value);
    }
    Err("unsupported TOML value".into())
}

/// Strict TOML number grammar. Returns Ok(None) when the
/// text is not number-shaped at all; a number-shaped but
/// malformed token (leading zeros, misplaced underscores,
/// `1.`, `.5`) is an error rather than a reinterpretation.
fn parse_toml_number(text: &str) -> Result<Option<DataValue>, String> {
    let (negative, rest) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    for (prefix, radix) in [("0x", 16), ("0o", 8), ("0b", 2)] {
        if let Some(digits) = rest.strip_prefix(prefix) {
            if negative || text.starts_with('+') {
                return Err("invalid TOML integer".into());
            }
            if !digits_with_underscores(digits, radix) {
                return Err("invalid TOML integer".into());
            }
            let value = i64::from_str_radix(&digits.replace('_', ""), radix)
                .map_err(|_| "TOML integer out of range")?;
            return Ok(Some(DataValue::Int(value)));
        }
    }
    if rest.is_empty() || !rest.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        // `.5` and friends are number-shaped enough to refuse.
        if rest.starts_with('.') && rest[1..].chars().next().is_some_and(|c| c.is_ascii_digit()) {
            return Err("invalid TOML float".into());
        }
        return Ok(None);
    }
    // Split mantissa/exponent.
    let (mantissa, exponent) = match rest.find(['e', 'E']) {
        Some(at) => (&rest[..at], Some(&rest[at + 1..])),
        None => (rest, None),
    };
    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (mantissa, None),
    };
    if !digits_with_underscores(int_part, 10) || (int_part.len() > 1 && int_part.starts_with('0')) {
        return Err("invalid TOML number".into());
    }
    if frac_part.is_none() && exponent.is_none() {
        // Magnitude as u64 so -9223372036854775808
        // (i64::MIN) parses; beyond-range still refuses.
        let magnitude: u64 = int_part
            .replace('_', "")
            .parse()
            .map_err(|_| "TOML integer out of range")?;
        let value = apply_sign(magnitude, negative).ok_or("TOML integer out of range")?;
        return Ok(Some(DataValue::Int(value)));
    }
    if let Some(frac) = frac_part {
        if !digits_with_underscores(frac, 10) {
            return Err("invalid TOML float".into());
        }
    }
    if let Some(exp) = exponent {
        let exp = exp
            .strip_prefix('-')
            .or_else(|| exp.strip_prefix('+'))
            .unwrap_or(exp);
        if !digits_with_underscores(exp, 10) {
            return Err("invalid TOML float".into());
        }
    }
    let f: f64 = text
        .replace('_', "")
        .parse()
        .map_err(|_| "invalid TOML float")?;
    if !f.is_finite() {
        return Err("TOML float out of range".into());
    }
    Ok(Some(DataValue::Float(f)))
}

/// Shape check only: does this look like it is trying to
/// be a date/time (so a malformed one errors instead of
/// falling through to "unsupported value")?
fn is_toml_datetime_shaped(text: &str) -> bool {
    let bytes = text.as_bytes();
    let digit = |i: usize| bytes.get(i).is_some_and(|b| b.is_ascii_digit());
    (bytes.len() >= 8
        && digit(0)
        && digit(1)
        && digit(2)
        && digit(3)
        && bytes.get(4) == Some(&b'-'))
        || (bytes.len() >= 5
            && digit(0)
            && digit(1)
            && bytes.get(2) == Some(&b':')
            && digit(3)
            && digit(4))
}

/// Full RFC 3339 / TOML datetime validation: real
/// calendar dates (leap years included), clock ranges,
/// fractional seconds and offsets, consuming the whole
/// token. The previous shape-only check accepted
/// `2026-13-45`, `2026-01-ab` and `25:99:99`.
fn is_toml_datetime(text: &str) -> bool {
    fn digits(bytes: &[u8], range: std::ops::Range<usize>) -> Option<u32> {
        let slice = bytes.get(range)?;
        if slice.iter().all(|b| b.is_ascii_digit()) {
            slice.iter().fold(Some(0u32), |acc, b| {
                acc.map(|a| a * 10 + u32::from(b - b'0'))
            })
        } else {
            None
        }
    }
    fn valid_date(bytes: &[u8]) -> bool {
        if bytes.len() < 10 || bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
            return false;
        }
        let (Some(year), Some(month), Some(day)) = (
            digits(bytes, 0..4),
            digits(bytes, 5..7),
            digits(bytes, 8..10),
        ) else {
            return false;
        };
        if !(1..=12).contains(&month) {
            return false;
        }
        let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        let days = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            _ if leap => 29,
            _ => 28,
        };
        (1..=days).contains(&day)
    }
    fn valid_time(bytes: &[u8]) -> Option<usize> {
        // HH:MM:SS(.fraction)? — returns bytes consumed.
        if bytes.len() < 8 || bytes.get(2) != Some(&b':') || bytes.get(5) != Some(&b':') {
            return None;
        }
        let (hour, minute, second) = (
            digits(bytes, 0..2)?,
            digits(bytes, 3..5)?,
            digits(bytes, 6..8)?,
        );
        if hour > 23 || minute > 59 || second > 59 {
            return None;
        }
        let mut at = 8;
        if bytes.get(at) == Some(&b'.') {
            at += 1;
            let start = at;
            while bytes.get(at).is_some_and(|b| b.is_ascii_digit()) {
                at += 1;
            }
            if at == start {
                return None;
            }
        }
        Some(at)
    }
    let bytes = text.as_bytes();
    if bytes.len() >= 10 && bytes.get(4) == Some(&b'-') {
        if !valid_date(bytes) {
            return false;
        }
        if bytes.len() == 10 {
            return true;
        }
        // Date-time: T/t/space separator, time, offset.
        if !matches!(bytes.get(10), Some(b'T' | b't' | b' ')) {
            return false;
        }
        let rest = &bytes[11..];
        let Some(consumed) = valid_time(rest) else {
            return false;
        };
        let offset = &rest[consumed..];
        match offset {
            [] => true,
            [b'Z'] | [b'z'] => true,
            [sign, h1, h2, b':', m1, m2]
                if matches!(sign, b'+' | b'-')
                    && h1.is_ascii_digit()
                    && h2.is_ascii_digit()
                    && m1.is_ascii_digit()
                    && m2.is_ascii_digit() =>
            {
                let hour = u32::from(h1 - b'0') * 10 + u32::from(h2 - b'0');
                let minute = u32::from(m1 - b'0') * 10 + u32::from(m2 - b'0');
                hour <= 23 && minute <= 59
            }
            _ => false,
        }
    } else {
        valid_time(bytes).is_some_and(|consumed| consumed == bytes.len())
    }
}

fn toml_key_path(text: &str) -> Result<Vec<String>, String> {
    let mut keys = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = text.trim().chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if in_double => {
                current.push(c);
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            '\'' if !in_double => {
                in_single = !in_single;
                current.push(c);
            }
            '"' if !in_single => {
                in_double = !in_double;
                current.push(c);
            }
            '.' if !in_single && !in_double => {
                keys.push(toml_key(&current)?);
                current.clear();
            }
            _ => current.push(c),
        }
    }
    if in_single || in_double {
        return Err("unterminated TOML key".into());
    }
    keys.push(toml_key(&current)?);
    if keys.len() > 16 {
        return Err("TOML key path too deep".into());
    }
    Ok(keys)
}

fn toml_key(text: &str) -> Result<String, String> {
    let trimmed = text.trim();
    if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        if trimmed.starts_with('\'') {
            if trimmed.len() >= 2
                && trimmed.ends_with('\'')
                && !trimmed[1..trimmed.len() - 1].contains('\'')
            {
                return Ok(trimmed[1..trimmed.len() - 1].to_string());
            }
            return Err("invalid TOML key".into());
        }
        return parse_quoted(trimmed);
    }
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err("invalid TOML key".into());
    }
    Ok(trimmed.to_string())
}

/// Split `key = value` at the first `=` outside quotes,
/// so quoted keys may contain `=` (`"a=b" = 1`).
fn split_toml_assignment(text: &str) -> Option<(String, String)> {
    let bytes = text.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_double => i += 1,
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'=' if !in_single && !in_double => {
                return Some((
                    text[..i].trim().to_string(),
                    text[i + 1..].trim().to_string(),
                ));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// How a TOML table came to exist; redefinition rules
/// depend on it. A header may only claim an implicit
/// (parent-of-header) table, dotted-key tables cannot be
/// claimed by a later header, and inline tables are
/// immutable.
#[derive(Clone, Copy, PartialEq, Eq)]
enum TableKind {
    Implicit,
    Header,
    Dotted,
    Inline,
    ArrayElement,
}

enum TomlNode {
    Table(TomlTable),
    /// Array of tables created by `[[...]]` headers.
    Tables(Vec<TomlTable>),
    /// Any other value (including arrays and inline
    /// tables, already converted to DataValue).
    Value(DataValue),
}

/// Insertion-ordered table with a hash index, so building
/// a document with tens of thousands of keys stays linear
/// instead of rescanning every prior key per insertion.
struct TomlTable {
    pairs: Vec<(String, TomlNode)>,
    index: HashMap<String, usize>,
    kind: TableKind,
}

impl TomlTable {
    fn new(kind: TableKind) -> Self {
        TomlTable {
            pairs: Vec::new(),
            index: HashMap::new(),
            kind,
        }
    }

    fn child_mut(&mut self, key: &str) -> Option<&mut TomlNode> {
        let at = *self.index.get(key)?;
        self.pairs.get_mut(at).map(|(_, node)| node)
    }

    fn insert_node(&mut self, key: String, node: TomlNode) {
        self.index.insert(key.clone(), self.pairs.len());
        self.pairs.push((key, node));
    }

    /// Insert a leaf value at a dotted path, creating
    /// dotted intermediate tables. Duplicate keys and
    /// mutation of inline tables / values are refused.
    fn insert_dotted(&mut self, path: &[String], value: DataValue) -> Result<(), String> {
        let (first, rest) = path.split_first().ok_or("empty TOML key path")?;
        if rest.is_empty() {
            if self.index.contains_key(first) {
                return Err("duplicate TOML key".into());
            }
            self.insert_node(first.clone(), TomlNode::Value(value));
            return Ok(());
        }
        if !self.index.contains_key(first) {
            self.insert_node(
                first.clone(),
                TomlNode::Table(TomlTable::new(TableKind::Dotted)),
            );
        }
        match self.child_mut(first) {
            Some(TomlNode::Table(table)) => {
                if table.kind == TableKind::Inline {
                    return Err("TOML inline table cannot be extended".into());
                }
                table.insert_dotted(rest, value)
            }
            _ => Err("TOML key conflicts with existing value".into()),
        }
    }

    /// Navigate to the table at `path` for a `[header]`
    /// (claiming it), a `[[header]]` (appending an
    /// element), or plain navigation to the current table
    /// (`claim == None`, no redefinition check).
    fn navigate(
        &mut self,
        path: &[String],
        claim: Option<bool>, // Some(true) = array header
    ) -> Result<&mut TomlTable, String> {
        let (first, rest) = path.split_first().ok_or("empty TOML table path")?;
        if rest.is_empty() {
            match claim {
                Some(true) => {
                    if !self.index.contains_key(first) {
                        self.insert_node(first.clone(), TomlNode::Tables(Vec::new()));
                    }
                    match self.child_mut(first) {
                        Some(TomlNode::Tables(items)) => {
                            items.push(TomlTable::new(TableKind::ArrayElement));
                            Ok(items.last_mut().expect("just pushed"))
                        }
                        _ => Err("TOML key is not an array of tables".into()),
                    }
                }
                Some(false) => {
                    if !self.index.contains_key(first) {
                        self.insert_node(
                            first.clone(),
                            TomlNode::Table(TomlTable::new(TableKind::Implicit)),
                        );
                    }
                    match self.child_mut(first) {
                        Some(TomlNode::Table(table)) => {
                            if table.kind == TableKind::Implicit {
                                table.kind = TableKind::Header;
                                Ok(table)
                            } else {
                                Err("duplicate TOML table".into())
                            }
                        }
                        _ => Err("TOML key conflicts with existing value".into()),
                    }
                }
                None => match self.child_mut(first) {
                    Some(TomlNode::Table(table)) => Ok(table),
                    Some(TomlNode::Tables(items)) => items
                        .last_mut()
                        .ok_or_else(|| "TOML array of tables is empty".to_string()),
                    _ => Err("TOML key conflicts with existing value".into()),
                },
            }
        } else {
            if !self.index.contains_key(first) {
                self.insert_node(
                    first.clone(),
                    TomlNode::Table(TomlTable::new(TableKind::Implicit)),
                );
            }
            match self.child_mut(first) {
                Some(TomlNode::Table(table)) => {
                    if table.kind == TableKind::Inline {
                        return Err("TOML inline table cannot be extended".into());
                    }
                    table.navigate(rest, claim)
                }
                Some(TomlNode::Tables(items)) => items
                    .last_mut()
                    .ok_or_else(|| "TOML array of tables is empty".to_string())?
                    .navigate(rest, claim),
                _ => Err("TOML key conflicts with existing value".into()),
            }
        }
    }

    fn into_value(self) -> DataValue {
        DataValue::Obj(
            self.pairs
                .into_iter()
                .map(|(key, node)| (key, node.into_value()))
                .collect(),
        )
    }
}

impl TomlNode {
    fn into_value(self) -> DataValue {
        match self {
            TomlNode::Table(table) => table.into_value(),
            TomlNode::Tables(items) => {
                DataValue::Arr(items.into_iter().map(TomlTable::into_value).collect())
            }
            TomlNode::Value(value) => value,
        }
    }
}

pub fn parse_toml(text: &str) -> Result<ParseOutcome, String> {
    check_input(text)?;
    let expanded = expand_toml_multiline(text)?;
    let text = expanded.as_str();
    let mut root = TomlTable::new(TableKind::Header);
    let mut current_path: Vec<String> = Vec::new();
    // Multi-line arrays/inline tables are joined until
    // brackets balance. Bracket depth is tracked with
    // string awareness: a "[" inside a string value must
    // not swallow following lines, and a "]" inside a
    // string must not close an array early. Only each new
    // line is scanned, keeping joining linear.
    let mut pending = String::new();
    let mut depth = 0i32;
    for raw in text.lines() {
        let line = strip_comment(raw).trim();
        if pending.is_empty() && line.is_empty() {
            continue;
        }
        if !pending.is_empty() {
            pending.push(' ');
        }
        pending.push_str(line);
        depth += bracket_depth_delta(line);
        if depth > 0 {
            if pending.len() > MAX_DATA_INPUT_BYTES {
                return Err("TOML value too large".into());
            }
            continue;
        }
        depth = 0;
        let statement = std::mem::take(&mut pending);
        if let Some(inner) = statement
            .strip_prefix("[[")
            .and_then(|s| s.strip_suffix("]]"))
        {
            current_path = toml_key_path(inner)?;
            root.navigate(&current_path, Some(true))?;
        } else if let Some(inner) = statement
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
        {
            if split_toml_assignment(&statement).is_some() {
                return Err("invalid TOML statement".into());
            }
            current_path = toml_key_path(inner)?;
            root.navigate(&current_path, Some(false))?;
        } else {
            let (key, value_text) =
                split_toml_assignment(&statement).ok_or("invalid TOML statement")?;
            let path = toml_key_path(&key)?;
            let value = toml_value(&value_text, 0)?;
            if current_path.is_empty() {
                root.insert_dotted(&path, value)?;
            } else {
                let table = root.navigate(&current_path, None)?;
                table.insert_dotted(&path, value)?;
            }
        }
    }
    if !pending.is_empty() {
        return Err("unterminated TOML value".into());
    }
    outcome(root.into_value(), 0)
}

/// Net bracket-depth change of one line, ignoring
/// brackets inside single-line strings (multiline strings
/// were already rewritten to single-line basic strings).
fn bracket_depth_delta(line: &str) -> i32 {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut delta = 0i32;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_double => i += 1,
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'[' | b'{' if !in_single && !in_double => delta += 1,
            b']' | b'}' if !in_single && !in_double => delta -= 1,
            _ => {}
        }
        i += 1;
    }
    delta
}

pub fn parse_data(text: &str, format: DataFormat) -> Result<ParseOutcome, String> {
    match format {
        DataFormat::Json => parse_json(text),
        DataFormat::Yaml => parse_yaml(text),
        DataFormat::Toml => parse_toml(text),
    }
}

/// Sniff a format: JSON braces/brackets, TOML `key =` or
/// `[table]` lines, otherwise YAML.
pub fn detect_format(text: &str) -> DataFormat {
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') {
        return DataFormat::Json;
    }
    if trimmed.starts_with('[') {
        // "[table]" / "[[items]]" are TOML headers; anything
        // else bracket-led (numbers, strings, nested arrays)
        // is JSON.
        let first_line = trimmed.lines().next().unwrap_or("").trim();
        let inner = first_line
            .strip_prefix("[[")
            .and_then(|s| s.strip_suffix("]]"))
            .or_else(|| {
                first_line
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
            });
        let is_toml_header = inner
            .map(|name| {
                !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ' '))
                    && name
                        .chars()
                        .next()
                        .map(|c| !c.is_ascii_digit())
                        .unwrap_or(false)
            })
            .unwrap_or(false);
        return if is_toml_header {
            DataFormat::Toml
        } else {
            DataFormat::Json
        };
    }
    for line in text.lines().take(20) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, _)) = line.split_once('=') {
            let key = key.trim();
            if !key.is_empty()
                && key
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ' '))
            {
                return DataFormat::Toml;
            }
        }
        break;
    }
    DataFormat::Yaml
}

// ---------------------------------------------------------------- emitters

fn json_escape(text: &str, out: &mut String) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn float_text(f: f64) -> String {
    if f.is_nan() {
        return ".nan".into();
    }
    if f.is_infinite() {
        return if f > 0.0 {
            ".inf".into()
        } else {
            "-.inf".into()
        };
    }
    if f != 0.0 && !(1e-4..1e15).contains(&f.abs()) {
        // Exponent form: Display would render 1e21 as a
        // bare integer token (re-parsing as a string) and
        // 1e-7 as 0.0000001.
        return format!("{f:e}");
    }
    if f == f.trunc() {
        format!("{f:.1}")
    } else {
        format!("{f}")
    }
}

fn emit_json(value: &DataValue, indent: usize, out: &mut String) {
    match value {
        DataValue::Null => out.push_str("null"),
        DataValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        DataValue::Int(i) => out.push_str(&i.to_string()),
        DataValue::Float(f) => out.push_str(&float_text(*f)),
        DataValue::Str(s) => json_escape(s, out),
        DataValue::Arr(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            for (i, item) in items.iter().enumerate() {
                out.push_str(&"  ".repeat(indent + 1));
                emit_json(item, indent + 1, out);
                if i + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&"  ".repeat(indent));
            out.push(']');
        }
        DataValue::Obj(pairs) => {
            if pairs.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            for (i, (key, val)) in pairs.iter().enumerate() {
                out.push_str(&"  ".repeat(indent + 1));
                json_escape(key, out);
                out.push_str(": ");
                emit_json(val, indent + 1, out);
                if i + 1 < pairs.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&"  ".repeat(indent));
            out.push('}');
        }
    }
}

fn yaml_scalar(value: &DataValue) -> Option<String> {
    Some(match value {
        DataValue::Null => "null".into(),
        DataValue::Bool(b) => b.to_string(),
        DataValue::Int(i) => i.to_string(),
        DataValue::Float(f) => float_text(*f),
        DataValue::Str(s) => {
            // Quote when the plain form would re-parse as a
            // different type or break the structure.
            let needs_quote = s.is_empty()
                || s.trim() != s
                || matches!(s.as_str(), "---" | "..." | "<<" | "=")
                || s.chars().any(|c| c.is_control())
                || !matches!(plain_scalar(s), DataValue::Str(ref t) if t == s)
                || s.contains([':', '#', '[', ']', '{', '}', ',', '\n', '\'', '"'])
                || s.starts_with(['-', '?', '!', '&', '*', '|', '>', '%', '@', '`']);
            if needs_quote {
                let mut out = String::new();
                json_escape(s, &mut out);
                out
            } else {
                s.clone()
            }
        }
        _ => return None,
    })
}

fn emit_yaml(value: &DataValue, indent: usize, out: &mut String) {
    let pad = "  ".repeat(indent);
    match value {
        DataValue::Obj(pairs) => {
            if pairs.is_empty() {
                out.push_str(&format!("{pad}{{}}"));
                return;
            }
            for (i, (key, val)) in pairs.iter().enumerate() {
                if i > 0 {
                    out.push('\n');
                }
                let key_text = yaml_scalar(&DataValue::Str(key.clone())).unwrap_or_default();
                match yaml_scalar(val) {
                    Some(scalar) => out.push_str(&format!("{pad}{key_text}: {scalar}")),
                    None => {
                        out.push_str(&format!("{pad}{key_text}:"));
                        if matches!(val, DataValue::Arr(items) if !items.is_empty()) {
                            out.push('\n');
                            emit_yaml(val, indent, out);
                        } else if matches!(val, DataValue::Obj(p) if p.is_empty())
                            || matches!(val, DataValue::Arr(a) if a.is_empty())
                        {
                            out.push_str(if matches!(val, DataValue::Obj(_)) {
                                " {}"
                            } else {
                                " []"
                            });
                        } else {
                            out.push('\n');
                            emit_yaml(val, indent + 1, out);
                        }
                    }
                }
            }
        }
        DataValue::Arr(items) => {
            if items.is_empty() {
                out.push_str(&format!("{pad}[]"));
                return;
            }
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push('\n');
                }
                match yaml_scalar(item) {
                    Some(scalar) => out.push_str(&format!("{pad}- {scalar}")),
                    None => {
                        // Render nested block, then splice the
                        // "- " marker over its first line pad.
                        let mut nested = String::new();
                        emit_yaml(item, indent + 1, &mut nested);
                        let nested_pad = "  ".repeat(indent + 1);
                        if let Some(rest) = nested.strip_prefix(&nested_pad) {
                            out.push_str(&format!("{pad}- {rest}"));
                        } else {
                            out.push_str(&format!("{pad}-\n{nested}"));
                        }
                    }
                }
            }
        }
        scalar => {
            out.push_str(&pad);
            out.push_str(&yaml_scalar(scalar).unwrap_or_default());
        }
    }
}

fn toml_key_text(key: &str) -> String {
    if !key.is_empty()
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        key.to_string()
    } else {
        let mut out = String::new();
        json_escape(key, &mut out);
        out
    }
}

fn toml_scalar(value: &DataValue) -> Option<String> {
    Some(match value {
        DataValue::Bool(b) => b.to_string(),
        DataValue::Int(i) => i.to_string(),
        DataValue::Float(f) => {
            if f.is_nan() {
                "nan".into()
            } else if f.is_infinite() {
                if *f > 0.0 {
                    "inf".into()
                } else {
                    "-inf".into()
                }
            } else {
                float_text(*f)
            }
        }
        DataValue::Str(s) => {
            let mut out = String::new();
            json_escape(s, &mut out);
            out
        }
        DataValue::Arr(items) => {
            let mut parts = Vec::new();
            for item in items {
                parts.push(toml_scalar(item)?);
            }
            format!("[{}]", parts.join(", "))
        }
        // TOML has no null; caller must refuse.
        _ => return None,
    })
}

fn is_array_of_tables(value: &DataValue) -> bool {
    matches!(value, DataValue::Arr(items) if !items.is_empty()
        && items.iter().all(|i| matches!(i, DataValue::Obj(_))))
}

fn emit_toml_table(
    pairs: &[(String, DataValue)],
    path: &[String],
    out: &mut String,
) -> Result<(), String> {
    // Scalars and plain arrays first, then sub-tables.
    for (key, value) in pairs {
        if matches!(value, DataValue::Obj(_)) || is_array_of_tables(value) {
            continue;
        }
        if matches!(value, DataValue::Null) {
            return Err("TOML cannot represent null".into());
        }
        let scalar = toml_scalar(value).ok_or("value cannot be emitted as TOML")?;
        out.push_str(&format!("{} = {scalar}\n", toml_key_text(key)));
    }
    for (key, value) in pairs {
        let mut child_path = path.to_vec();
        child_path.push(key.clone());
        let header = child_path
            .iter()
            .map(|k| toml_key_text(k))
            .collect::<Vec<_>>()
            .join(".");
        match value {
            DataValue::Obj(inner) => {
                out.push_str(&format!("\n[{header}]\n"));
                emit_toml_table(inner, &child_path, out)?;
            }
            DataValue::Arr(items) if is_array_of_tables(value) => {
                for item in items {
                    if let DataValue::Obj(inner) = item {
                        out.push_str(&format!("\n[[{header}]]\n"));
                        emit_toml_table(inner, &child_path, out)?;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Validate a (possibly hand-built) value before emitting:
/// bounded depth, no duplicate object keys (emitting them
/// would silently lose data on reparse), and no
/// non-finite floats for JSON (which has no such literal;
/// emitting `inf`/`NaN` produced invalid JSON).
fn validate_emit(value: &DataValue, format: DataFormat, _depth: usize) -> Result<(), String> {
    // Iterative with node/byte budgets: a hand-built
    // value is not depth/node capped by a parser, and
    // emitting first and checking the output cap after
    // allocated unboundedly (and recursed to stack
    // overflow on deep nesting).
    let mut nodes = 0usize;
    let mut bytes = 0usize;
    let mut stack: Vec<(&DataValue, usize)> = vec![(value, 0)];
    while let Some((value, depth)) = stack.pop() {
        if depth > MAX_DATA_DEPTH {
            return Err("data value nested too deeply to emit".into());
        }
        nodes += 1;
        if nodes > MAX_DATA_NODES {
            return Err("data value has too many nodes to emit".into());
        }
        bytes = bytes.saturating_add(32);
        match value {
            DataValue::Float(f) if !f.is_finite() && format == DataFormat::Json => {
                return Err("JSON cannot represent non-finite floats".into());
            }
            DataValue::Str(text) => bytes = bytes.saturating_add(text.len()),
            DataValue::Arr(items) => {
                stack.extend(items.iter().map(|item| (item, depth + 1)));
            }
            DataValue::Obj(pairs) => {
                let mut seen = std::collections::HashSet::new();
                for (key, val) in pairs {
                    if !seen.insert(key) {
                        return Err("duplicate object key cannot be emitted".into());
                    }
                    bytes = bytes.saturating_add(key.len());
                    stack.push((val, depth + 1));
                }
            }
            _ => {}
        }
        if bytes > MAX_DATA_OUTPUT_BYTES {
            return Err("data output exceeds cap".into());
        }
    }
    Ok(())
}

pub fn emit_data(value: &DataValue, format: DataFormat) -> Result<String, String> {
    validate_emit(value, format, 0)?;
    let mut out = String::new();
    match format {
        DataFormat::Json => {
            emit_json(value, 0, &mut out);
            out.push('\n');
        }
        DataFormat::Yaml => {
            emit_yaml(value, 0, &mut out);
            out.push('\n');
        }
        DataFormat::Toml => {
            let DataValue::Obj(pairs) = value else {
                return Err("TOML documents must be tables at the root".into());
            };
            emit_toml_table(pairs, &[], &mut out)?;
        }
    }
    if out.len() > MAX_DATA_OUTPUT_BYTES {
        return Err("data output exceeds cap".into());
    }
    Ok(out)
}

/// Convert between formats. `from` may be `None` to sniff.
pub fn convert_data(
    text: &str,
    from: Option<DataFormat>,
    to: DataFormat,
) -> Result<String, String> {
    let format = from.unwrap_or_else(|| detect_format(text));
    let parsed = parse_data(text, format)?;
    emit_data(&parsed.value, to)
}

// --------------------------------------------------------------- JSONPath

#[derive(Clone, Debug, PartialEq)]
enum Segment {
    Child(String),
    Index(i64),
    Wildcard,
    RecursiveChild(String),
    RecursiveWildcard,
    Slice(Option<i64>, Option<i64>, Option<i64>),
    Filter(Filter),
}

#[derive(Clone, Debug, PartialEq)]
struct Filter {
    /// Field path under `@`; empty means `@` itself.
    field: Vec<String>,
    op: &'static str,
    literal: DataValue,
}

fn parse_path(path: &str) -> Result<Vec<Segment>, String> {
    let chars: Vec<char> = path.chars().collect();
    if chars.first() != Some(&'$') {
        return Err("query path must start with $".into());
    }
    if path.len() > 1024 {
        return Err("query path too long".into());
    }
    let mut segments = Vec::new();
    let mut i = 1usize;
    while i < chars.len() {
        if chars[i] == '.' && chars.get(i + 1) == Some(&'.') {
            i += 2;
            if chars.get(i) == Some(&'*') {
                segments.push(Segment::RecursiveWildcard);
                i += 1;
            } else {
                let name = read_name(&chars, &mut i)?;
                segments.push(Segment::RecursiveChild(name));
            }
        } else if chars[i] == '.' {
            i += 1;
            if chars.get(i) == Some(&'*') {
                segments.push(Segment::Wildcard);
                i += 1;
            } else {
                let name = read_name(&chars, &mut i)?;
                segments.push(Segment::Child(name));
            }
        } else if chars[i] == '[' {
            let close = find_bracket_close(&chars, i)?;
            let inner: String = chars[i + 1..close].iter().collect();
            segments.push(parse_bracket(&inner)?);
            i = close + 1;
        } else {
            return Err("invalid query path".into());
        }
        if segments.len() > 64 {
            return Err("query path has too many segments".into());
        }
    }
    Ok(segments)
}

fn read_name(chars: &[char], i: &mut usize) -> Result<String, String> {
    let start = *i;
    while *i < chars.len() && (chars[*i].is_ascii_alphanumeric() || matches!(chars[*i], '_' | '-'))
    {
        *i += 1;
    }
    if *i == start {
        return Err("expected name in query path".into());
    }
    Ok(chars[start..*i].iter().collect())
}

fn find_bracket_close(chars: &[char], open: usize) -> Result<usize, String> {
    let mut depth = 0i32;
    let mut in_single = false;
    let mut in_double = false;
    for i in open..chars.len() {
        match chars[i] {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '[' if !in_single && !in_double => depth += 1,
            ']' if !in_single && !in_double => {
                depth -= 1;
                if depth == 0 {
                    return Ok(i);
                }
            }
            _ => {}
        }
    }
    Err("unclosed [ in query path".into())
}

fn parse_bracket(inner: &str) -> Result<Segment, String> {
    let inner = inner.trim();
    if inner == "*" {
        return Ok(Segment::Wildcard);
    }
    if let Some(filter) = inner.strip_prefix("?(").and_then(|s| s.strip_suffix(')')) {
        return Ok(Segment::Filter(parse_filter(filter)?));
    }
    if inner.contains(':') {
        let parts: Vec<&str> = inner.split(':').collect();
        if parts.len() > 3 {
            return Err("invalid slice in query path".into());
        }
        let mut nums = [None, None, None];
        for (slot, part) in nums.iter_mut().zip(parts.iter()) {
            let part = part.trim();
            if !part.is_empty() {
                *slot = Some(
                    part.parse::<i64>()
                        .map_err(|_| "invalid slice bound".to_string())?,
                );
            }
        }
        if nums[2] == Some(0) {
            return Err("slice step cannot be zero".into());
        }
        return Ok(Segment::Slice(nums[0], nums[1], nums[2]));
    }
    if inner.len() >= 2
        && ((inner.starts_with('\'') && inner.ends_with('\''))
            || (inner.starts_with('"') && inner.ends_with('"')))
    {
        let key = if inner.starts_with('\'') {
            inner[1..inner.len() - 1].replace("\\'", "'")
        } else {
            parse_quoted(inner)?
        };
        return Ok(Segment::Child(key));
    }
    let index: i64 = inner
        .parse()
        .map_err(|_| "invalid bracket segment in query path".to_string())?;
    Ok(Segment::Index(index))
}

fn parse_filter(text: &str) -> Result<Filter, String> {
    let text = text.trim();
    let rest = text.strip_prefix('@').ok_or("filter must start with @")?;
    // Find the operator outside quotes.
    let ops = ["==", "!=", "<=", ">=", "<", ">", "=~"];
    let mut found: Option<(usize, &'static str)> = None;
    let mut in_single = false;
    let mut in_double = false;
    // Iterate char boundaries only: bytewise slicing at
    // `rest[i..]` panics inside multibyte characters.
    for (i, c) in rest.char_indices() {
        match c {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            _ if !in_single && !in_double => {
                for op in ops {
                    if rest[i..].starts_with(op) {
                        found = Some((i, op));
                        break;
                    }
                }
                if found.is_some() {
                    break;
                }
            }
            _ => {}
        }
    }
    let (at, op) = found.ok_or("filter needs a comparison operator")?;
    let field_text = rest[..at].trim();
    let mut field = Vec::new();
    if !field_text.is_empty() {
        for part in field_text.split('.') {
            if part.is_empty() {
                continue;
            }
            if !part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            {
                return Err("invalid filter field".into());
            }
            field.push(part.to_string());
        }
    }
    let literal_text = rest[at + op.len()..].trim();
    if literal_text.is_empty() || literal_text.starts_with(['=', '<', '>', '!']) {
        return Err("invalid filter literal".into());
    }
    let literal = if literal_text.len() >= 2
        && literal_text.starts_with('\'')
        && literal_text.ends_with('\'')
    {
        DataValue::Str(literal_text[1..literal_text.len() - 1].to_string())
    } else if literal_text.starts_with('"') {
        DataValue::Str(parse_quoted(literal_text)?)
    } else {
        plain_scalar(literal_text)
    };
    Ok(Filter { field, op, literal })
}

fn filter_matches(value: &DataValue, filter: &Filter) -> bool {
    let mut current = value;
    for key in &filter.field {
        match current.get(key) {
            Some(next) => current = next,
            None => return false,
        }
    }
    match filter.op {
        "==" => values_equal(current, &filter.literal),
        "!=" => !values_equal(current, &filter.literal),
        "=~" => match (current, &filter.literal) {
            (DataValue::Str(haystack), DataValue::Str(needle)) => {
                haystack.to_lowercase().contains(&needle.to_lowercase())
            }
            _ => false,
        },
        "<" | "<=" | ">" | ">=" => {
            let ordering = match (current.as_f64(), filter.literal.as_f64()) {
                (Some(a), Some(b)) => a.partial_cmp(&b),
                _ => match (current, &filter.literal) {
                    (DataValue::Str(a), DataValue::Str(b)) => Some(a.cmp(b)),
                    _ => None,
                },
            };
            match (ordering, filter.op) {
                (Some(std::cmp::Ordering::Less), "<" | "<=") => true,
                (Some(std::cmp::Ordering::Equal), "<=" | ">=") => true,
                (Some(std::cmp::Ordering::Greater), ">" | ">=") => true,
                _ => false,
            }
        }
        _ => false,
    }
}

fn values_equal(a: &DataValue, b: &DataValue) -> bool {
    match (a.as_f64(), b.as_f64()) {
        (Some(x), Some(y))
            if matches!(a, DataValue::Int(_) | DataValue::Float(_))
                && matches!(b, DataValue::Int(_) | DataValue::Float(_)) =>
        {
            x == y
        }
        _ => a == b,
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DataQueryHit {
    /// Concrete path, e.g. `$.items[2].name`.
    pub path: String,
    pub value: DataValue,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DataQueryOutcome {
    pub hits: Vec<DataQueryHit>,
    pub truncated: bool,
}

fn child_path(base: &str, key: &str) -> String {
    if !key.is_empty()
        && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !key
            .chars()
            .next()
            .map(|c| c.is_ascii_digit())
            .unwrap_or(false)
    {
        format!("{base}.{key}")
    } else {
        let mut quoted = String::new();
        json_escape(key, &mut quoted);
        format!("{base}[{quoted}]")
    }
}

fn collect_recursive<'a>(
    value: &'a DataValue,
    path: &str,
    name: Option<&str>,
    out: &mut Vec<(String, &'a DataValue)>,
    visits: &mut usize,
) {
    if *visits > MAX_QUERY_VISITS || out.len() > MAX_QUERY_RESULTS {
        return;
    }
    *visits += 1;
    match value {
        DataValue::Obj(pairs) => {
            for (key, val) in pairs {
                let child = child_path(path, key);
                if name.map(|n| n == key).unwrap_or(true) {
                    out.push((child.clone(), val));
                }
                collect_recursive(val, &child, name, out, visits);
            }
        }
        DataValue::Arr(items) => {
            for (i, item) in items.iter().enumerate() {
                let child = format!("{path}[{i}]");
                if name.is_none() {
                    out.push((child.clone(), item));
                }
                collect_recursive(item, &child, name, out, visits);
            }
        }
        _ => {}
    }
}

/// Run a JSONPath-lite query. Hits carry cloned values so
/// callers never hold borrows into the parsed document.
pub fn query_data(value: &DataValue, path: &str) -> Result<DataQueryOutcome, String> {
    // Hand-built values bypass parser caps: refuse deep/
    // huge values iteratively instead of overflowing the
    // stack in recursive collection or cloning unbounded
    // hit values.
    if value.depth() > MAX_DATA_DEPTH + 1 {
        return Err("data value nested too deeply to query".into());
    }
    if value.node_count() > MAX_DATA_NODES {
        return Err("data value has too many nodes to query".into());
    }
    let segments = parse_path(path)?;
    let mut current: Vec<(String, &DataValue)> = vec![("$".to_string(), value)];
    let mut visits = 0usize;
    for segment in &segments {
        let mut next: Vec<(String, &DataValue)> = Vec::new();
        for (base, node) in &current {
            visits += 1;
            if visits > MAX_QUERY_VISITS {
                return Err("query visited too many nodes".into());
            }
            match segment {
                Segment::Child(name) => {
                    if let Some(val) = node.get(name) {
                        next.push((child_path(base, name), val));
                    }
                }
                Segment::Index(index) => {
                    if let DataValue::Arr(items) = node {
                        let len = items.len() as i64;
                        let resolved = if *index < 0 { len + index } else { *index };
                        if resolved >= 0 && resolved < len {
                            next.push((format!("{base}[{resolved}]"), &items[resolved as usize]));
                        }
                    }
                }
                Segment::Wildcard => match node {
                    DataValue::Arr(items) => {
                        for (i, item) in items.iter().enumerate() {
                            next.push((format!("{base}[{i}]"), item));
                        }
                    }
                    DataValue::Obj(pairs) => {
                        for (key, val) in pairs {
                            next.push((child_path(base, key), val));
                        }
                    }
                    _ => {}
                },
                Segment::RecursiveChild(name) => {
                    collect_recursive(node, base, Some(name), &mut next, &mut visits);
                }
                Segment::RecursiveWildcard => {
                    collect_recursive(node, base, None, &mut next, &mut visits);
                }
                Segment::Slice(start, end, step) => {
                    if let DataValue::Arr(items) = node {
                        let len = items.len() as i64;
                        let step = step.unwrap_or(1);
                        let resolve = |v: Option<i64>, default: i64| -> i64 {
                            match v {
                                Some(n) if n < 0 => (len + n).max(0),
                                Some(n) => n.min(len),
                                None => default,
                            }
                        };
                        if step > 0 {
                            let mut i = resolve(*start, 0);
                            let stop = resolve(*end, len);
                            while i < stop {
                                next.push((format!("{base}[{i}]"), &items[i as usize]));
                                // A huge step must end the
                                // slice, not overflow.
                                match i.checked_add(step) {
                                    Some(next_i) => i = next_i,
                                    None => break,
                                }
                            }
                        } else {
                            let mut i = match start {
                                Some(n) if *n < 0 => len + n,
                                Some(n) => (*n).min(len - 1),
                                None => len - 1,
                            };
                            let stop = match end {
                                Some(n) if *n < 0 => len + n,
                                Some(n) => *n,
                                None => -1,
                            };
                            while i > stop && i >= 0 {
                                next.push((format!("{base}[{i}]"), &items[i as usize]));
                                match i.checked_add(step) {
                                    Some(next_i) => i = next_i,
                                    None => break,
                                }
                            }
                        }
                    }
                }
                Segment::Filter(filter) => match node {
                    DataValue::Arr(items) => {
                        for (i, item) in items.iter().enumerate() {
                            if filter_matches(item, filter) {
                                next.push((format!("{base}[{i}]"), item));
                            }
                        }
                    }
                    DataValue::Obj(pairs) => {
                        for (key, val) in pairs {
                            if filter_matches(val, filter) {
                                next.push((child_path(base, key), val));
                            }
                        }
                    }
                    _ => {}
                },
            }
            if next.len() > MAX_QUERY_RESULTS * 4 {
                break;
            }
        }
        current = next;
        if current.is_empty() {
            break;
        }
    }
    let truncated = current.len() > MAX_QUERY_RESULTS;
    let hits = current
        .into_iter()
        .take(MAX_QUERY_RESULTS)
        .map(|(path, value)| DataQueryHit {
            path,
            value: value.clone(),
        })
        .collect();
    Ok(DataQueryOutcome { hits, truncated })
}

// --------------------------------------------------------------- wrappers

/// Convert one entry between data formats. Sensitive
/// entries are refused, and so is output that looks
/// sensitive (a parsed-then-emitted secret is still a
/// secret).
/// Structural secret check over a parsed value: a
/// secret-shaped key with a value, or any string/key
/// that looks sensitive standalone. Whole-text detectors
/// miss these once the secret sits inside a document
/// (`a: <64-hex>` converts cleanly otherwise).
fn value_contains_secret(value: &DataValue) -> bool {
    match value {
        DataValue::Str(text) => looks_sensitive(text),
        DataValue::Arr(items) => items.iter().any(value_contains_secret),
        DataValue::Obj(pairs) => pairs.iter().any(|(key, val)| {
            looks_sensitive(key)
                || (is_secret_key(key)
                    && !matches!(val, DataValue::Null)
                    && !matches!(val, DataValue::Str(text) if text.is_empty()))
                || value_contains_secret(val)
        }),
        _ => false,
    }
}

pub fn convert_entry_data(
    entry: &Entry,
    from: Option<DataFormat>,
    to: DataFormat,
) -> Result<String, String> {
    if entry.is_sensitive() {
        return Err("refused: sensitive entries are never converted".into());
    }
    let format = from.unwrap_or_else(|| detect_format(&entry.text));
    let parsed = parse_data(&entry.text, format)?;
    if value_contains_secret(&parsed.value) {
        return Err("refused: converted output looks sensitive".into());
    }
    let output = emit_data(&parsed.value, to)?;
    if looks_sensitive(&output) {
        return Err("refused: converted output looks sensitive".into());
    }
    Ok(output)
}

/// Query one entry's structured content. Sensitive entries
/// are refused; hit values that look sensitive are dropped
/// rather than returned.
/// Is this object key secret-shaped (`password`, `pass`,
/// `api_key`, `db_token`, ...)? Component-wise, so
/// `author` and `tokenizer` are not secret keys.
fn is_secret_key(key: &str) -> bool {
    // Shared with the model detector (proof round 2):
    // camelCase/snake_case/kebab parts, `<qualifier>Key`
    // pairs (`accessKey`, `sessionKey`, `masterKey` — the
    // old part list missed every one of those), cookie
    // keys, and metadata exemptions (`password_hint`,
    // `token_type`). A bare `private` key also counts.
    secret_key_strength(key).is_some() || secret_key_parts(key).iter().any(|part| part == "private")
}
fn value_has_secret_key(value: &DataValue) -> bool {
    match value {
        DataValue::Obj(pairs) => pairs
            .iter()
            .any(|(key, val)| is_secret_key(key) || value_has_secret_key(val)),
        DataValue::Arr(items) => items.iter().any(value_has_secret_key),
        _ => false,
    }
}

/// Does the query path itself reference a secret-shaped
/// field? Such queries are refused whole: even with hits
/// dropped, a filter like `[?(@.pass == 'guess')]` would
/// otherwise be a guessing oracle via sibling hits.
fn path_references_secret_key(path: &str) -> bool {
    path.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .any(|token| !token.is_empty() && is_secret_key(token))
}

pub fn query_entry_data(
    entry: &Entry,
    from: Option<DataFormat>,
    path: &str,
) -> Result<DataQueryOutcome, String> {
    if entry.is_sensitive() {
        return Err("refused: sensitive entries are never queried".into());
    }
    if path_references_secret_key(path) {
        return Err("refused: query references a secret-shaped field".into());
    }
    let format = from.unwrap_or_else(|| detect_format(&entry.text));
    let parsed = parse_data(&entry.text, format)?;
    let mut outcome = query_data(&parsed.value, path)?;
    // Fail closed: a hit whose rendering fails (e.g. over
    // the output cap) cannot be verified non-sensitive, so
    // it is dropped rather than returned unchecked. Hits
    // at or under a secret-shaped key are dropped too:
    // the bare value (`"hunter2x"`) does not look
    // sensitive on its own, so the rendering check alone
    // let `$.creds.pass` straight through.
    outcome.hits.retain(|hit| {
        !value_contains_secret(&hit.value)
            && !looks_sensitive(&hit.path)
            && !value_has_secret_key(&hit.value)
            && !path_references_secret_key(&hit.path)
            && match emit_data(&hit.value, DataFormat::Json) {
                Ok(rendered) => !looks_sensitive(&rendered),
                Err(_) => false,
            }
    });
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EntryKind, Source};

    #[test]
    fn json_parse_and_emit_roundtrip() {
        let parsed =
            parse_json(r#"{"name":"Ada","tags":["a","b"],"n":3,"f":1.5,"ok":true,"x":null}"#)
                .unwrap();
        assert_eq!(
            parsed.value.get("name"),
            Some(&DataValue::Str("Ada".into()))
        );
        let emitted = emit_data(&parsed.value, DataFormat::Json).unwrap();
        let reparsed = parse_json(&emitted).unwrap();
        assert_eq!(reparsed.value, parsed.value);
    }

    #[test]
    fn json_escapes_and_surrogates() {
        let parsed = parse_json(r#""a\nbé😀""#).unwrap();
        assert_eq!(parsed.value, DataValue::Str("a\nbé\u{1F600}".into()));
        assert!(parse_json(r#""\ud800x""#).is_err());
        assert!(parse_json("{").is_err());
        assert!(parse_json("{} extra").is_err());
        let deep = "[".repeat(200) + &"]".repeat(200);
        assert!(parse_json(&deep).is_err());
    }

    #[test]
    fn json_duplicate_keys_counted() {
        let parsed = parse_json(r#"{"a":1,"a":2}"#).unwrap();
        assert_eq!(parsed.duplicate_keys, 1);
        assert_eq!(parsed.value.get("a"), Some(&DataValue::Int(2)));
    }

    #[test]
    fn yaml_block_structures() {
        let parsed = parse_yaml(
            "name: Ada\nage: 36\ntags:\n  - math\n  - code\naddress:\n  city: London\n  zip: '0123'\nactive: true\nnote: null\n",
        )
        .unwrap();
        assert_eq!(
            parsed.value.get("name"),
            Some(&DataValue::Str("Ada".into()))
        );
        assert_eq!(
            parsed.value.get("address").and_then(|a| a.get("zip")),
            Some(&DataValue::Str("0123".into()))
        );
        assert_eq!(parsed.value.get("active"), Some(&DataValue::Bool(true)));
    }

    #[test]
    fn yaml_sequence_of_mappings_and_flow() {
        let parsed = parse_yaml(
            "items:\n  - name: one\n    qty: 2\n  - name: two\n    qty: 3\npoint: {x: 1, y: [2, 3]}\n",
        )
        .unwrap();
        let items = parsed.value.get("items").unwrap();
        let outcome = query_data(&parsed.value, "$.items[*].name").unwrap();
        assert_eq!(outcome.hits.len(), 2);
        assert_eq!(outcome.hits[1].value, DataValue::Str("two".into()));
        assert!(matches!(items, DataValue::Arr(a) if a.len() == 2));
    }

    #[test]
    fn yaml_refuses_tabs_and_unknown_alias() {
        assert!(parse_yaml("a: *missing\n").is_err());
        assert!(parse_yaml("a:\n\tb: 1\n").is_err());
        // Multi-document streams and directives refuse
        // instead of silently merging documents.
        assert!(parse_yaml("a: 1\n---\nb: 2\n").is_err());
        assert!(parse_yaml("%YAML 1.2\n---\na: 1\n").is_err());
        assert!(parse_yaml("a: 1\n...\nb: 2\n").is_err());
        assert!(parse_yaml("---\na: 1\n...\n").is_ok());
    }

    #[test]
    fn yaml_block_scalars_literal_folded_chomping() {
        let parsed = parse_yaml(
            "literal: |\n  line one\n  # not a comment\n\n  line two\nfolded: >\n  word one\n  word two\n\n  new para\nstrip: |-\n  no trailing\nkeep: |+\n  kept\n\n\nnext: 1\n",
        )
        .unwrap();
        assert_eq!(
            parsed.value.get("literal"),
            Some(&DataValue::Str(
                "line one\n# not a comment\n\nline two\n".into()
            ))
        );
        assert_eq!(
            parsed.value.get("folded"),
            Some(&DataValue::Str("word one word two\nnew para\n".into()))
        );
        assert_eq!(
            parsed.value.get("strip"),
            Some(&DataValue::Str("no trailing".into()))
        );
        assert_eq!(
            parsed.value.get("keep"),
            Some(&DataValue::Str("kept\n\n\n".into()))
        );
        assert_eq!(parsed.value.get("next"), Some(&DataValue::Int(1)));
        // Indentation indicator + sequence item + anchor.
        let parsed = parse_yaml("- &a |2\n   indented\n- *a\n").unwrap();
        assert_eq!(
            parsed.value,
            DataValue::Arr(vec![
                DataValue::Str(" indented\n".into()),
                DataValue::Str(" indented\n".into()),
            ])
        );
        // A pipe inside a quoted value is not a header.
        let parsed = parse_yaml("a: \"|\"\n").unwrap();
        assert_eq!(parsed.value.get("a"), Some(&DataValue::Str("|".into())));
    }

    #[test]
    fn yaml_anchors_aliases_merge_and_tags() {
        let parsed = parse_yaml(
            "defaults: &defaults\n  retries: 3\n  mode: fast\njob:\n  <<: *defaults\n  mode: slow\ncopy: *defaults\nlist: [&x 1, *x]\ntyped: !!str 42\nnum: !!int \"7\"\n",
        )
        .unwrap();
        let job = parsed.value.get("job").unwrap();
        assert_eq!(job.get("retries"), Some(&DataValue::Int(3)));
        // Explicit key wins over the merged one.
        assert_eq!(job.get("mode"), Some(&DataValue::Str("slow".into())));
        assert_eq!(parsed.duplicate_keys, 0);
        assert_eq!(parsed.value.get("copy"), parsed.value.get("defaults"));
        assert_eq!(
            parsed.value.get("list"),
            Some(&DataValue::Arr(vec![DataValue::Int(1), DataValue::Int(1)]))
        );
        assert_eq!(
            parsed.value.get("typed"),
            Some(&DataValue::Str("42".into()))
        );
        assert_eq!(parsed.value.get("num"), Some(&DataValue::Int(7)));
        // Merge from a sequence of mappings: earlier wins.
        let parsed =
            parse_yaml("a: &a {x: 1, y: 1}\nb: &b {y: 2, z: 2}\nc:\n  <<: [*a, *b]\n").unwrap();
        let c = parsed.value.get("c").unwrap();
        assert_eq!(c.get("y"), Some(&DataValue::Int(1)));
        assert_eq!(c.get("z"), Some(&DataValue::Int(2)));
        // Custom tags refuse rather than being dropped.
        assert!(parse_yaml("a: !custom 1\n").is_err());
        assert!(parse_yaml("a: !!set {x: null}\n").is_err());
        // Anchor redefinition: later value wins for aliases.
        let parsed = parse_yaml("a: &v 1\nb: &v 2\nc: *v\n").unwrap();
        assert_eq!(parsed.value.get("c"), Some(&DataValue::Int(2)));
    }

    #[test]
    fn yaml_alias_expansion_is_budgeted() {
        // Billion-laughs shape: each level aliases the
        // previous nine times. The clone budget must refuse
        // it instead of allocating the expansion.
        let mut doc =
            String::from("a: &a [\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\"]\n");
        let names = ["b", "c", "d", "e", "f", "g", "h"];
        let mut prev = "a";
        for name in names {
            doc.push_str(&format!(
                "{name}: &{name} [{p},{p},{p},{p},{p},{p},{p},{p},{p}]\n",
                p = format!("*{prev}")
            ));
            prev = name;
        }
        assert!(parse_yaml(&doc).is_err());
    }

    #[test]
    fn toml_multiline_strings() {
        let parsed = parse_toml(
            "basic = \"\"\"\nfirst line\nsecond # not a comment\n\"\"\"\nliteral = '''\nraw \\n stays\n'''\njoined = \"\"\"one \\\n   two\"\"\"\narr = [\"\"\"x\ny\"\"\", 'z']\nquoted = \"a \\\"\\\"\\\" b\"\n# comment with ''' inside\nplain = 1\n",
        )
        .unwrap();
        assert_eq!(
            parsed.value.get("basic"),
            Some(&DataValue::Str(
                "first line\nsecond # not a comment\n".into()
            ))
        );
        assert_eq!(
            parsed.value.get("literal"),
            Some(&DataValue::Str("raw \\n stays\n".into()))
        );
        assert_eq!(
            parsed.value.get("joined"),
            Some(&DataValue::Str("one two".into()))
        );
        assert_eq!(
            parsed.value.get("arr"),
            Some(&DataValue::Arr(vec![
                DataValue::Str("x\ny".into()),
                DataValue::Str("z".into()),
            ]))
        );
        assert_eq!(parsed.value.get("plain"), Some(&DataValue::Int(1)));
        assert!(parse_toml("a = \"\"\"unterminated\n").is_err());
        assert!(parse_toml("a = '''unterminated\n").is_err());
    }

    #[test]
    fn toml_tables_and_arrays() {
        let parsed = parse_toml(
            "title = \"demo\"\ncount = 0x10\n[owner]\nname = \"Ada\"\n[server]\nhost = \"localhost\"\nports = [8000, 8001]\n[[items]]\nname = \"one\"\n[[items]]\nname = \"two\"\n",
        )
        .unwrap();
        assert_eq!(parsed.value.get("count"), Some(&DataValue::Int(16)));
        let outcome = query_data(&parsed.value, "$.items[*].name").unwrap();
        assert_eq!(outcome.hits.len(), 2);
        assert_eq!(
            parsed.value.get("server").and_then(|s| s.get("host")),
            Some(&DataValue::Str("localhost".into()))
        );
    }

    #[test]
    fn toml_duplicate_refused_and_dotted_keys() {
        assert!(parse_toml("a = 1\na = 2\n").is_err());
        let parsed = parse_toml("a.b.c = 1\na.b.d = 2\n").unwrap();
        let outcome = query_data(&parsed.value, "$.a.b.d").unwrap();
        assert_eq!(outcome.hits[0].value, DataValue::Int(2));
    }

    #[test]
    fn conversions_roundtrip() {
        let json = r#"{"name":"Ada","scores":[1,2],"nested":{"ok":true}}"#;
        let yaml = convert_data(json, Some(DataFormat::Json), DataFormat::Yaml).unwrap();
        let back = convert_data(&yaml, Some(DataFormat::Yaml), DataFormat::Json).unwrap();
        assert_eq!(
            parse_json(&back).unwrap().value,
            parse_json(json).unwrap().value
        );
        let toml = convert_data(json, Some(DataFormat::Json), DataFormat::Toml).unwrap();
        let back = convert_data(&toml, Some(DataFormat::Toml), DataFormat::Json).unwrap();
        assert_eq!(
            parse_json(&back).unwrap().value,
            parse_json(json).unwrap().value
        );
        // Null cannot go to TOML.
        assert!(convert_data(r#"{"a":null}"#, Some(DataFormat::Json), DataFormat::Toml).is_err());
    }

    #[test]
    fn detect_format_sniffs() {
        assert_eq!(detect_format("{\"a\":1}"), DataFormat::Json);
        assert_eq!(detect_format("[1,2]"), DataFormat::Json);
        assert_eq!(detect_format("[server]\nhost = \"x\"\n"), DataFormat::Toml);
        assert_eq!(detect_format("key = 1\n"), DataFormat::Toml);
        assert_eq!(detect_format("key: value\n"), DataFormat::Yaml);
    }

    #[test]
    fn jsonpath_features() {
        let doc = parse_json(
            r#"{"store":{"book":[{"title":"A","price":5},{"title":"B","price":15}],"bicycle":{"price":100}}}"#,
        )
        .unwrap()
        .value;
        let titles = query_data(&doc, "$.store.book[*].title").unwrap();
        assert_eq!(titles.hits.len(), 2);
        assert_eq!(titles.hits[0].path, "$.store.book[0].title");
        let prices = query_data(&doc, "$..price").unwrap();
        assert_eq!(prices.hits.len(), 3);
        let cheap = query_data(&doc, "$.store.book[?(@.price < 10)].title").unwrap();
        assert_eq!(cheap.hits.len(), 1);
        assert_eq!(cheap.hits[0].value, DataValue::Str("A".into()));
        let last = query_data(&doc, "$.store.book[-1].title").unwrap();
        assert_eq!(last.hits[0].value, DataValue::Str("B".into()));
        let slice = query_data(&doc, "$.store.book[0:1]").unwrap();
        assert_eq!(slice.hits.len(), 1);
        let contains = query_data(&doc, "$.store.book[?(@.title =~ 'a')]").unwrap();
        assert_eq!(contains.hits.len(), 1);
        assert!(query_data(&doc, "store.book").is_err());
        assert!(query_data(&doc, "$.store[").is_err());
        assert!(query_data(&doc, "$[?(@.x === 1)]").is_err());
    }

    #[test]
    fn entry_wrappers_refuse_sensitive() {
        let entry = |text: &str, sensitive: bool| Entry {
            id: 11,
            text: text.into(),
            kind: EntryKind::Code,
            pinned: false,
            created_unix: 0,
            source: Source::Manual,
            sensitive,
            copy_count: 1,
        };
        let yaml = convert_entry_data(&entry("{\"a\": 1}", false), None, DataFormat::Yaml).unwrap();
        assert!(yaml.contains("a: 1"));
        assert!(convert_entry_data(&entry("{\"a\": 1}", true), None, DataFormat::Yaml).is_err());
        assert!(convert_entry_data(
            &entry("{\"api_key\": \"abc123secret\"}", false),
            None,
            DataFormat::Yaml
        )
        .is_err());
        let hits = query_entry_data(&entry("{\"a\": [1,2]}", false), None, "$.a[*]").unwrap();
        assert_eq!(hits.hits.len(), 2);
        assert!(query_entry_data(&entry("{\"a\": 1}", true), None, "$.a").is_err());
    }

    #[test]
    fn slice_huge_step_does_not_overflow() {
        let doc = parse_json("[10,20,30]").unwrap().value;
        let hits = query_data(&doc, "$[1:3:9223372036854775807]").unwrap();
        assert_eq!(hits.hits.len(), 1);
        assert_eq!(hits.hits[0].value, DataValue::Int(20));
        let hits = query_data(&doc, "$[2::-9223372036854775808]").unwrap();
        assert_eq!(hits.hits.len(), 1);
        assert_eq!(hits.hits[0].value, DataValue::Int(30));
        let hits = query_data(&doc, "$[::-9223372036854775807]").unwrap();
        assert_eq!(hits.hits.len(), 1);
    }

    #[test]
    fn multibyte_and_lone_quote_paths_do_not_panic() {
        let doc = parse_json(r#"[{"a":1}]"#).unwrap().value;
        // Multibyte in a filter field: clean error, no
        // byte-boundary panic.
        assert!(query_data(&doc, "$[?(@.\u{e9} == 1)]").is_err());
        // Multibyte inside a quoted filter literal is fine.
        let hits = query_data(&doc, "$[?(@.a == '\u{e9}')]").unwrap();
        assert!(hits.hits.is_empty());
        // Lone quotes / brackets: errors or plain scalars,
        // never reversed-slice panics.
        assert!(query_data(&doc, "$[']").is_err());
        assert!(query_data(&doc, "$[?(@.a == ')]").is_err());
        assert!(parse_yaml("[").is_ok());
        assert!(parse_yaml("{").is_ok());
        assert!(parse_yaml("a: [\n").is_ok());
        assert!(parse_toml("a = [\n").is_err());
        assert!(parse_toml("a = {\n").is_err());
    }

    #[test]
    fn oversized_hit_is_dropped_fail_closed() {
        // A hit whose JSON rendering exceeds the output cap
        // cannot be verified non-sensitive; it must be
        // dropped, not returned unchecked.
        let big = DataValue::Str("\u{1}".repeat(100_000));
        assert!(emit_data(&big, DataFormat::Json).is_err());
        let entry = |text: String| Entry {
            id: 12,
            text,
            kind: EntryKind::Code,
            pinned: false,
            created_unix: 0,
            source: Source::Manual,
            sensitive: false,
            copy_count: 1,
        };
        let text = format!("k = '{}'\n", "\u{1}".repeat(100_000));
        let hits = query_entry_data(&entry(text), Some(DataFormat::Toml), "$.k").unwrap();
        assert!(hits.hits.is_empty(), "oversized hit must be dropped");
        // A small verifiable hit is still returned.
        let hits =
            query_entry_data(&entry("k = 'abc'\n".into()), Some(DataFormat::Toml), "$.k").unwrap();
        assert_eq!(hits.hits.len(), 1);
    }

    #[test]
    fn toml_multiline_array_parses_in_linear_time() {
        // 40k lines joining one array: rescanning the whole
        // pending statement per line would be quadratic.
        let mut text = String::from("a = [\n");
        for _ in 0..40_000 {
            text.push_str("1,\n");
        }
        text.push_str("]\n");
        let start = std::time::Instant::now();
        let parsed = parse_toml(&text).unwrap();
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "TOML parse took {:?}",
            start.elapsed()
        );
        assert!(
            matches!(parsed.value.get("a"), Some(DataValue::Arr(items)) if items.len() == 40_000)
        );
    }

    #[test]
    fn many_keys_duplicate_handling_stays_fast() {
        // 15k distinct keys plus a duplicate of the first:
        // duplicate handling must not rescan all prior keys.
        let mut json = String::from("{");
        for i in 0..15_000 {
            if i > 0 {
                json.push(',');
            }
            json.push_str(&format!("\"k{i}\":{i}"));
        }
        json.push_str(",\"k0\":99999}");
        let start = std::time::Instant::now();
        let parsed = parse_json(&json).unwrap();
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(parsed.duplicate_keys, 1);
        assert_eq!(parsed.value.get("k0"), Some(&DataValue::Int(99999)));
        assert_eq!(parsed.value.get("k14999"), Some(&DataValue::Int(14999)));

        let mut yaml = String::new();
        for i in 0..15_000 {
            yaml.push_str(&format!("k{i}: {i}\n"));
        }
        yaml.push_str("k0: 99999\n");
        let start = std::time::Instant::now();
        let parsed = parse_yaml(&yaml).unwrap();
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(parsed.duplicate_keys, 1);
        assert_eq!(parsed.value.get("k0"), Some(&DataValue::Int(99999)));
    }

    #[test]
    fn yaml_emit_quotes_ambiguous_strings() {
        let value = DataValue::Obj(vec![
            ("a".into(), DataValue::Str("true".into())),
            ("b".into(), DataValue::Str("0123".into())),
            ("c".into(), DataValue::Str("plain".into())),
        ]);
        let yaml = emit_data(&value, DataFormat::Yaml).unwrap();
        let back = parse_yaml(&yaml).unwrap();
        assert_eq!(back.value, value);
    }
}

// ------------------------------------------------------------------
// Proof/depth round: seeded/hostile corpus over the YAML/TOML
// single-pass surfaces. Each test names the bug it reproduces;
// several were confirmed failing before the accompanying fixes.
#[cfg(test)]
mod proof_tests {
    use super::*;
    use crate::model::{EntryKind, Source};

    fn entry(text: &str) -> Entry {
        Entry {
            id: 77,
            text: text.into(),
            kind: EntryKind::Code,
            pinned: false,
            created_unix: 0,
            source: Source::Manual,
            sensitive: false,
            copy_count: 1,
        }
    }

    /// Deterministic xorshift64* so the corpus is seeded and
    /// reproducible without a rand dependency.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    #[test]
    fn proof_yaml_alias_expansion_charges_bytes_not_just_nodes() {
        // One 60 KiB anchored string aliased 20 times is only
        // ~22 nodes, so a node-only clone budget happily
        // allocates >1 MiB from a ~60 KiB document. Scaling
        // the alias count scales allocation with no bound
        // tied to input size (the classic YAML bomb shape,
        // with bytes instead of nodes).
        let big = "a".repeat(60_000);
        let aliases = vec!["*x"; 20].join(", ");
        let doc = format!("a: &x \"{big}\"\nb: [{aliases}]\n");
        assert!(
            parse_yaml(&doc).is_err(),
            "alias byte expansion must be refused"
        );
        // A modest alias of the same anchor still works.
        let doc = format!("a: &x \"{big}\"\nb: *x\n");
        let parsed = parse_yaml(&doc).unwrap();
        assert_eq!(parsed.value.get("a"), parsed.value.get("b"));
        // Merge keys clone too: merging a mapping with a
        // large string value many times is the same bomb.
        let mut doc = format!("base: &base\n  payload: \"{big}\"\n");
        for i in 0..20 {
            doc.push_str(&format!("job{i}:\n  <<: *base\n"));
        }
        assert!(parse_yaml(&doc).is_err(), "merge byte expansion refused");
    }

    #[test]
    fn proof_toml_brackets_inside_strings_do_not_join_lines() {
        // Bracket counting for multi-line values must respect
        // strings: "[" alone used to swallow following lines
        // as if an array were still open.
        let parsed = parse_toml("a = \"[\"\nb = \"]\"\nc = 1\n").unwrap();
        assert_eq!(parsed.value.get("a"), Some(&DataValue::Str("[".into())));
        assert_eq!(parsed.value.get("b"), Some(&DataValue::Str("]".into())));
        assert_eq!(parsed.value.get("c"), Some(&DataValue::Int(1)));
        // A "]" string inside a multi-line array must not
        // close it early, and a "{" string must not keep it
        // open past the real closer.
        let parsed = parse_toml("a = [\n  \"]\",\n  \"{\",\n  2,\n]\nb = 3\n").unwrap();
        assert_eq!(
            parsed.value.get("a"),
            Some(&DataValue::Arr(vec![
                DataValue::Str("]".into()),
                DataValue::Str("{".into()),
                DataValue::Int(2),
            ]))
        );
        assert_eq!(parsed.value.get("b"), Some(&DataValue::Int(3)));
        // Inline table whose string value contains a brace.
        let parsed = parse_toml("a = { x = \"}\" }\nb = 1\n").unwrap();
        assert_eq!(
            parsed.value.get("a").and_then(|a| a.get("x")),
            Some(&DataValue::Str("}".into()))
        );
        assert_eq!(parsed.value.get("b"), Some(&DataValue::Int(1)));
    }

    #[test]
    fn proof_toml_quoted_keys_may_contain_equals_and_dots() {
        // split_once('=') used to cut inside a quoted key.
        let parsed = parse_toml("\"a=b\" = 1\n'a.c' = 2\n").unwrap();
        assert_eq!(parsed.value.get("a=b"), Some(&DataValue::Int(1)));
        assert_eq!(parsed.value.get("a.c"), Some(&DataValue::Int(2)));
        let parsed = parse_toml("t = { \"a=b\" = 1, \"x.y\" = 2 }\n").unwrap();
        let t = parsed.value.get("t").unwrap();
        assert_eq!(t.get("a=b"), Some(&DataValue::Int(1)));
        assert_eq!(t.get("x.y"), Some(&DataValue::Int(2)));
        // Dotted path with a quoted component containing '='.
        let parsed = parse_toml("\"a=b\".c = 3\n").unwrap();
        assert_eq!(
            parsed.value.get("a=b").and_then(|a| a.get("c")),
            Some(&DataValue::Int(3))
        );
        // A string value containing '=' after a bare key.
        let parsed = parse_toml("a = \"x=y=z\"\n").unwrap();
        assert_eq!(parsed.value.get("a"), Some(&DataValue::Str("x=y=z".into())));
    }

    #[test]
    fn proof_toml_strict_numbers_and_datetimes() {
        for bad in [
            "a = 01\n",
            "a = 00\n",
            "a = 1__2\n",
            "a = 1_\n",
            "a = _1\n",
            "a = 0x_dead\n",
            "a = 0xdead_\n",
            "a = 0b102\n",
            "a = 1.\n",
            "a = .5\n",
            "a = 1.e3\n",
            "a = 1e\n",
            "a = 1e+\n",
            "a = + 1\n",
            "a = 2026-13-01\n",
            "a = 2026-00-10\n",
            "a = 2023-02-29\n",
            "a = 2026-04-31\n",
            "a = 2026-01-ab\n",
            "a = 2026-01-01garbage\n",
            "a = 24:00:00\n",
            "a = 12:60:00\n",
            "a = 12:34:ab\n",
            "a = 12:34:56. \n",
            "a = 1979-05-27T25:00:00Z\n",
            "a = 1979-05-27T07:32:00+25:00\n",
        ] {
            assert!(parse_toml(bad).is_err(), "must refuse {bad:?}");
        }
        for (doc, want) in [
            ("a = 0\n", DataValue::Int(0)),
            ("a = +99\n", DataValue::Int(99)),
            ("a = 1_000_000\n", DataValue::Int(1_000_000)),
            ("a = 0xdead_BEEF\n", DataValue::Int(0xdead_beef)),
            ("a = 0o755\n", DataValue::Int(0o755)),
            ("a = 0b1010\n", DataValue::Int(0b1010)),
            ("a = 1.0\n", DataValue::Float(1.0)),
            ("a = 1e6\n", DataValue::Float(1e6)),
            ("a = -2.5e-3\n", DataValue::Float(-2.5e-3)),
            (
                "a = 224_617.445_991_228\n",
                DataValue::Float(224_617.445_991_228),
            ),
            ("a = 2024-02-29\n", DataValue::Str("2024-02-29".into())),
            (
                "a = 1979-05-27 07:32:00\n",
                DataValue::Str("1979-05-27 07:32:00".into()),
            ),
            (
                "a = 1979-05-27T07:32:00.999Z\n",
                DataValue::Str("1979-05-27T07:32:00.999Z".into()),
            ),
            ("a = 07:32:00.999\n", DataValue::Str("07:32:00.999".into())),
        ] {
            let parsed = parse_toml(doc).unwrap_or_else(|e| panic!("{doc:?}: {e}"));
            assert_eq!(parsed.value.get("a"), Some(&want), "{doc:?}");
        }
        // inf/nan are TOML floats; they parse, emit back to
        // TOML, and are refused for JSON (no such literal).
        for doc in ["a = inf\n", "a = +inf\n", "a = -inf\n", "a = nan\n"] {
            let parsed = parse_toml(doc).unwrap_or_else(|e| panic!("{doc:?}: {e}"));
            assert!(
                matches!(parsed.value.get("a"), Some(DataValue::Float(f)) if !f.is_finite()),
                "{doc:?}"
            );
            assert!(emit_data(&parsed.value, DataFormat::Toml).is_ok());
            assert!(emit_data(&parsed.value, DataFormat::Json).is_err());
        }
    }

    #[test]
    fn proof_toml_table_redefinition_rules() {
        for bad in [
            "[a]\nx = 1\n[a]\ny = 2\n",
            "[[a]]\nx = 1\n[a]\ny = 2\n",
            "a = [{x = 1}]\n[a]\ny = 2\n",
            "a = {x = 1}\n[a]\ny = 2\n",
            "a.b = 1\n[a]\nc = 2\n",
            "a = 1\n[a]\nb = 2\n",
            "[a]\nb = 1\n[a.b]\nc = 2\n",
            "[[a]]\nx = 1\n[[a.b]]\ny = 2\n[a]\nz = 3\n",
            "[a.b]\nx = 1\n[a.b]\ny = 2\n",
        ] {
            assert!(parse_toml(bad).is_err(), "must refuse {bad:?}");
        }
        for good in [
            // Super-table after sub-table is legal TOML.
            "[a.b]\nx = 1\n[a]\ny = 2\n",
            // Sub-table of the latest array element, twice.
            "[[a]]\n[a.b]\nx = 1\n[[a]]\n[a.b]\nx = 2\n",
            "[[a]]\nx = 1\n[[a]]\nx = 2\n",
            "[a]\n[a.b]\nx = 1\n[a.c]\ny = 2\n",
        ] {
            assert!(parse_toml(good).is_ok(), "must accept {good:?}");
        }
        let parsed = parse_toml("[[a]]\n[a.b]\nx = 1\n[[a]]\n[a.b]\nx = 2\n").unwrap();
        let hits = query_data(&parsed.value, "$.a[*].b.x").unwrap();
        assert_eq!(hits.hits.len(), 2);
        assert_eq!(hits.hits[1].value, DataValue::Int(2));
    }

    #[test]
    fn proof_flow_collections_reject_empty_slots() {
        for bad in [
            "a: [1,,2]\n",
            "a: [,]\n",
            "a: [ , ]\n",
            "a: {x: 1,, y: 2}\n",
        ] {
            assert!(parse_yaml(bad).is_err(), "YAML must refuse {bad:?}");
        }
        for bad in [
            "a = [1,,2]\n",
            "a = [,]\n",
            "a = {x = 1,, y = 2}\n",
            "a = {,}\n",
        ] {
            assert!(parse_toml(bad).is_err(), "TOML must refuse {bad:?}");
        }
        // Trailing commas stay legal in arrays (both formats)
        // and YAML flow mappings.
        assert!(parse_yaml("a: [1, 2,]\n").is_ok());
        assert!(parse_yaml("a: {x: 1,}\n").is_ok());
        assert!(parse_toml("a = [1, 2,]\n").is_ok());
    }

    #[test]
    fn proof_comments_respect_apostrophes_and_escapes() {
        // An apostrophe inside a plain scalar is not a quote
        // opener; the trailing comment is still a comment.
        let parsed = parse_yaml("a: don't # comment\nb: 2\n").unwrap();
        assert_eq!(parsed.value.get("a"), Some(&DataValue::Str("don't".into())));
        assert_eq!(parsed.value.get("b"), Some(&DataValue::Int(2)));
        // An escaped quote inside a double-quoted scalar does
        // not end the string, so the # inside stays content.
        let parsed = parse_yaml("a: \"x \\\" # y\" # comment\n").unwrap();
        assert_eq!(
            parsed.value.get("a"),
            Some(&DataValue::Str("x \" # y".into()))
        );
        let parsed = parse_toml("a = \"x \\\" # y\" # comment\nb = 'p # q' # c\n").unwrap();
        assert_eq!(
            parsed.value.get("a"),
            Some(&DataValue::Str("x \" # y".into()))
        );
        assert_eq!(parsed.value.get("b"), Some(&DataValue::Str("p # q".into())));
        // YAML single-quote doubling inside a quoted scalar.
        let parsed = parse_yaml("a: 'it''s # here' # comment\n").unwrap();
        assert_eq!(
            parsed.value.get("a"),
            Some(&DataValue::Str("it's # here".into()))
        );
    }

    #[test]
    fn proof_query_hits_under_secret_keys_are_dropped() {
        // Proof round 2 made `pass:`/`pwd:` entry-level
        // sensitive, so that shape is refused whole now.
        let e = entry(r#"{ "creds": { "pass": "hunter2x", "user": "ada" }, "a": 1 }"#);
        assert!(query_entry_data(&e, None, "$.creds.user").is_err());
        // A short cookie value is not entry-level sensitive,
        // so the entry itself is queryable; the hit under
        // the secret-shaped key must still be dropped,
        // including when the hit is a parent object that
        // merely contains such a key.
        let e = entry(r#"{ "creds": { "cookie": "abcdefghij", "user": "ada" }, "a": 1 }"#);
        // Direct secret-field queries are refused whole
        // (a filter on the field would be a guessing
        // oracle even with hits dropped).
        assert!(query_entry_data(&e, None, "$.creds.cookie").is_err());
        assert!(query_entry_data(&e, None, "$.creds[?(@.cookie == 'abcdefghij')]").is_err());
        let hits = query_entry_data(&e, None, "$.creds").unwrap();
        assert!(hits.hits.is_empty(), "parent hit leaked: {hits:?}");
        assert!(query_entry_data(&e, None, "$..cookie").is_err());
        // Non-secret hits still flow.
        let hits = query_entry_data(&e, None, "$.creds.user").unwrap();
        assert_eq!(hits.hits.len(), 1);
        let hits = query_entry_data(&e, None, "$.a").unwrap();
        assert_eq!(hits.hits.len(), 1);
        // YAML block-scalar password: entry-level detection
        // must catch the assignment shape, so the whole
        // query is refused before parsing.
        let e = entry("user: ada\npassword: |\n  hunter2x\n");
        assert!(query_entry_data(&e, None, "$.password").is_err());
        assert!(convert_entry_data(&e, None, DataFormat::Json).is_err());
    }

    #[test]
    fn proof_multibyte_whitespace_before_quote_does_not_panic() {
        // NBSP / em-space / ideographic space are multibyte
        // whitespace; quote_opens used to slice one byte
        // into them and panic.
        for ws in ['\u{a0}', '\u{2003}', '\u{3000}'] {
            let doc = format!("a: b{ws}c 'x # y'\n");
            let parsed = parse_yaml(&doc).unwrap();
            assert!(matches!(parsed.value.get("a"), Some(DataValue::Str(_))));
            // Also via split_key_value's quote tracking.
            let doc = format!("a{ws}'k # v': 1\n");
            let _ = parse_yaml(&doc);
        }
    }

    #[test]
    fn proof_camel_case_secret_keys_are_secret() {
        for key in [
            "dbPassword",
            "accessToken",
            "clientSecret",
            "privateKey",
            "authToken",
            "APIKey",
            "HTTPAuth",
            "myApiKey",
            "apiKey",
        ] {
            assert!(is_secret_key(key), "{key} must be secret-shaped");
            // Values under such keys are never returned or
            // converted, even when the bare value looks benign.
            let e = entry(&format!(r#"{{ "{key}": "hunter2x", "a": 1 }}"#));
            assert!(
                query_entry_data(&e, None, &format!("$.{key}")).is_err()
                    || query_entry_data(&e, None, &format!("$.{key}"))
                        .unwrap()
                        .hits
                        .is_empty(),
                "{key} value leaked via query"
            );
            assert!(
                convert_entry_data(&e, None, DataFormat::Json).is_err(),
                "{key} value leaked via convert"
            );
        }
        // Non-secret camelCase keys stay queryable.
        for key in [
            "userName",
            "monkeyBusiness",
            "authorName",
            "tokenizerConfig",
            "secretaryGeneral",
        ] {
            assert!(!is_secret_key(key), "{key} must not be secret-shaped");
            let e = entry(&format!(r#"{{ "{key}": "ada" }}"#));
            let hits = query_entry_data(&e, None, &format!("$.{key}")).unwrap();
            assert_eq!(hits.hits.len(), 1, "{key} hit dropped");
        }
    }

    #[test]
    fn proof_i64_min_parses_yaml_and_toml() {
        let parsed = parse_yaml("a: -9223372036854775808\nb: 9223372036854775807\n").unwrap();
        assert_eq!(parsed.value.get("a"), Some(&DataValue::Int(i64::MIN)));
        assert_eq!(parsed.value.get("b"), Some(&DataValue::Int(i64::MAX)));
        // Beyond range demotes to string in YAML, never wraps.
        for doc in ["a: -9223372036854775809\n", "a: 9223372036854775808\n"] {
            let parsed = parse_yaml(doc).unwrap();
            assert!(
                matches!(parsed.value.get("a"), Some(DataValue::Str(_))),
                "{doc} must demote to Str"
            );
        }
        // Radix forms admit i64::MIN too.
        let parsed = parse_yaml("a: -0x8000000000000000\n").unwrap();
        assert_eq!(parsed.value.get("a"), Some(&DataValue::Int(i64::MIN)));

        let parsed = parse_toml("a = -9223372036854775808\nb = 9223372036854775807\n").unwrap();
        assert_eq!(parsed.value.get("a"), Some(&DataValue::Int(i64::MIN)));
        assert_eq!(parsed.value.get("b"), Some(&DataValue::Int(i64::MAX)));
        assert!(parse_toml("a = -9223372036854775809\n").is_err());
        assert!(parse_toml("a = 9223372036854775808\n").is_err());
    }

    #[test]
    fn proof_yaml_alias_key_clone_is_charged() {
        // A huge anchored key string reused as an alias key
        // on many lines clones per use; that clone is
        // charged against the same byte budget as alias
        // values.
        let big = "k".repeat(60_000);
        let mut doc = format!("&x \"{big}\" : 0\n");
        for _ in 0..20 {
            doc.push_str("*x : 1\n");
        }
        assert!(
            parse_yaml(&doc).is_err(),
            "alias key byte expansion must be refused"
        );
        // A modest alias key still works.
        let parsed = parse_yaml("&x mykey : 0\n*x : 1\n").unwrap();
        assert_eq!(parsed.value.get("mykey"), Some(&DataValue::Int(1)));
    }

    #[test]
    fn proof_json_numbers_are_strict() {
        for bad in [
            "01", "1.", "1e", "1e+", "+1", "-.5", "1-2", "-", "1..2", "0x10",
        ] {
            assert!(parse_json(bad).is_err(), "JSON must refuse {bad:?}");
        }
        for good in ["0", "-0", "123", "1.5", "1e6", "1E+6", "-2.5e-3"] {
            assert!(parse_json(good).is_ok(), "JSON must accept {good:?}");
        }
    }

    #[test]
    fn proof_yaml_document_markers() {
        // A second document marker before any content is
        // still a second document.
        assert!(parse_yaml("---\n---\na: 1\n").is_err());
        assert!(parse_yaml("---\na: 1\n---\nb: 2\n").is_err());
        // `--- value` is a document whose content follows
        // the marker on the same line, not a plain scalar
        // whose text starts with dashes.
        let parsed = parse_yaml("--- foo\n").unwrap();
        assert_eq!(parsed.value, DataValue::Str("foo".into()));
        let parsed = parse_yaml("--- {a: 1}\n").unwrap();
        assert_eq!(parsed.value.get("a"), Some(&DataValue::Int(1)));
        // Plain scalars that merely contain dashes are fine.
        let parsed = parse_yaml("a: x---y\n").unwrap();
        assert_eq!(parsed.value.get("a"), Some(&DataValue::Str("x---y".into())));
    }

    #[test]
    fn proof_yaml_core_scalar_forms() {
        let parsed = parse_yaml(
            "hex: 0x10\noct: 0o17\nunder: 1_000\ntagged: !!int 0x10\nf: !!float .inf\ng: .nan\n",
        )
        .unwrap();
        assert_eq!(parsed.value.get("hex"), Some(&DataValue::Int(16)));
        assert_eq!(parsed.value.get("oct"), Some(&DataValue::Int(15)));
        assert_eq!(parsed.value.get("under"), Some(&DataValue::Int(1000)));
        assert_eq!(parsed.value.get("tagged"), Some(&DataValue::Int(16)));
        assert!(matches!(parsed.value.get("f"), Some(DataValue::Float(v)) if v.is_infinite()));
        assert!(matches!(parsed.value.get("g"), Some(DataValue::Float(v)) if v.is_nan()));
        // Non-finite floats cannot be emitted as JSON.
        assert!(emit_data(&parsed.value, DataFormat::Json).is_err());
        // Leading-zero plain scalars stay strings (identifiers).
        let parsed = parse_yaml("zip: 0123\n").unwrap();
        assert_eq!(
            parsed.value.get("zip"),
            Some(&DataValue::Str("0123".into()))
        );
    }

    #[test]
    fn proof_yaml_block_scalar_leading_blank_lines() {
        // A leading blank line in a block scalar is content:
        // one leading newline, folded or literal.
        let parsed = parse_yaml("a: >\n\n  x\nb: |\n\n  y\n").unwrap();
        assert_eq!(parsed.value.get("a"), Some(&DataValue::Str("\nx\n".into())));
        assert_eq!(parsed.value.get("b"), Some(&DataValue::Str("\ny\n".into())));
        let parsed = parse_yaml("a: >\n  x\n\n\n  y\n").unwrap();
        assert_eq!(
            parsed.value.get("a"),
            Some(&DataValue::Str("x\n\ny\n".into()))
        );
    }

    #[test]
    fn proof_emit_roundtrip_hostile_strings() {
        let value = DataValue::Obj(vec![
            ("tab".into(), DataValue::Str("a\tb".into())),
            ("dash".into(), DataValue::Str("---".into())),
            ("dots".into(), DataValue::Str("...".into())),
            ("<<".into(), DataValue::Str("not-a-merge".into())),
            ("ctrl".into(), DataValue::Str("a\u{1}b".into())),
            ("big".into(), DataValue::Float(1e21)),
            ("small".into(), DataValue::Float(1e-7)),
        ]);
        for format in [DataFormat::Json, DataFormat::Yaml, DataFormat::Toml] {
            let emitted = emit_data(&value, format).unwrap();
            let back = parse_data(&emitted, format)
                .unwrap_or_else(|e| panic!("{format:?} reparse of {emitted:?}: {e}"));
            assert_eq!(back.value, value, "{format:?} roundtrip via {emitted:?}");
        }
        // Top-level marker-shaped strings round-trip as YAML.
        for s in ["---", "...", "a\tb"] {
            let value = DataValue::Str(s.into());
            let emitted = emit_data(&value, DataFormat::Yaml).unwrap();
            let back = parse_yaml(&emitted).unwrap();
            assert_eq!(back.value, value, "yaml top-level {s:?} via {emitted:?}");
        }
        // NaN/inf are refused for JSON instead of emitting
        // invalid literals.
        for f in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let value = DataValue::Obj(vec![("a".into(), DataValue::Float(f))]);
            assert!(emit_data(&value, DataFormat::Json).is_err());
        }
    }

    #[test]
    fn proof_error_messages_do_not_echo_input() {
        // Error strings are logged/shown; they must not carry
        // attacker-chosen tokens (a tag or alias name can be
        // a secret-shaped string).
        let err = parse_yaml("a: !hunter2secretvalue 1\n").unwrap_err();
        assert!(!err.contains("hunter2secretvalue"), "tag echoed: {err}");
        let err = parse_yaml("a: *hunter2secretvalue\n").unwrap_err();
        assert!(!err.contains("hunter2secretvalue"), "alias echoed: {err}");
    }

    #[test]
    fn proof_seeded_hostile_corpus_never_panics() {
        // Seeded mutation fuzz over all three parsers plus
        // query/emit: any Ok value must round-trip through
        // JSON emit/reparse (when finite) and respect caps;
        // any Err is fine. Panics fail the test.
        let seeds: &[&str] = &[
            "a: [1, {b: 'x # y'}, \"z\\\"w\"]\nc: |\n  literal # text\n  second\n",
            "a = [1, \"[\", {x = \"}\"}]\n[t]\nk = '''raw\\n'''\n",
            "{\"a\":[1,2.5,\"x\\u00e9\",null,true],\"b\":{\"c\":[]}}",
            "defaults: &d\n  retries: 3\njob:\n  <<: *d\n  mode: !!str fast\n",
            "a = 1979-05-27T07:32:00Z\nb = 0xdead_BEEF\nc = [1_000, 2.5e3]\n",
            "- name: one\n  qty: 2\n- name: two\n  tags: [a, b]\n",
            "a: >-\n  folded text\n  more\n\n  para\nb: &x 42\nc: *x\n",
        ];
        let alphabet: &[u8] = b"ab:=[]{}#\"'|>*!&-,._ \n\t0123456789ex";
        let mut rng = Rng(0xC0FF_EE12_3456_789A);
        for round in 0..4000 {
            let seed = seeds[rng.below(seeds.len())];
            let mut bytes = seed.as_bytes().to_vec();
            for _ in 0..1 + rng.below(6) {
                match rng.below(3) {
                    0 if !bytes.is_empty() => {
                        let at = rng.below(bytes.len());
                        bytes[at] = alphabet[rng.below(alphabet.len())];
                    }
                    1 => {
                        let at = rng.below(bytes.len() + 1);
                        bytes.insert(at, alphabet[rng.below(alphabet.len())]);
                    }
                    _ if bytes.len() > 1 => {
                        let at = rng.below(bytes.len());
                        bytes.remove(at);
                    }
                    _ => {}
                }
            }
            // Mutations are ASCII-only, so this stays UTF-8.
            let text = String::from_utf8(bytes).unwrap();
            for format in [DataFormat::Json, DataFormat::Yaml, DataFormat::Toml] {
                if let Ok(parsed) = parse_data(&text, format) {
                    assert!(parsed.nodes <= MAX_DATA_NODES, "round {round}");
                    assert!(parsed.depth <= MAX_DATA_DEPTH + 8, "round {round}");
                    if let Ok(emitted) = emit_data(&parsed.value, DataFormat::Json) {
                        let back = parse_json(&emitted).unwrap_or_else(|e| {
                            panic!("round {round} {format:?} emit {emitted:?} reparse: {e}")
                        });
                        assert_eq!(back.value, parsed.value, "round {round} {format:?}");
                    }
                    let _ = query_data(&parsed.value, "$..a");
                    let _ = query_data(&parsed.value, "$[*][?(@.a >= 1)]");
                }
            }
            let _ = detect_format(&text);
        }
    }

    #[test]
    fn proof_toml_many_keys_stays_fast() {
        // insert_dotted used to rescan every prior key per
        // insertion: 15k keys is ~112M comparisons. The
        // bound is generous; quadratic code blows past it
        // in debug builds.
        let mut text = String::new();
        for i in 0..15_000 {
            text.push_str(&format!("k{i} = {i}\n"));
        }
        let start = std::time::Instant::now();
        let parsed = parse_toml(&text).unwrap();
        assert!(
            start.elapsed() < std::time::Duration::from_secs(20),
            "TOML many-keys parse took {:?}",
            start.elapsed()
        );
        assert_eq!(parsed.value.get("k14999"), Some(&DataValue::Int(14999)));
        // Same shape under a table header and via dotted keys.
        let mut text = String::from("[t]\n");
        for i in 0..15_000 {
            text.push_str(&format!("k{i} = {i}\n"));
        }
        let start = std::time::Instant::now();
        assert!(parse_toml(&text).is_ok());
        assert!(start.elapsed() < std::time::Duration::from_secs(20));
        let mut text = String::new();
        for i in 0..12_000 {
            text.push_str(&format!("t.k{i} = {i}\n"));
        }
        let start = std::time::Instant::now();
        assert!(parse_toml(&text).is_ok());
        assert!(
            start.elapsed() < std::time::Duration::from_secs(20),
            "TOML dotted many-keys parse took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn proof_yaml_alias_wrapping_cannot_bypass_depth_cap() {
        // Each wrap adds a nesting level; an uncapped chain
        // recurses in depth/clone/drop/emit.
        let mut text = String::from("a0: &a0 [1]\n");
        for i in 1..300 {
            text.push_str(&format!("a{i}: &a{i} [*a{}]\n", i - 1));
        }
        assert!(parse_data(&text, DataFormat::Yaml).is_err());
        // A modest chain still parses.
        let mut ok = String::from("a0: &a0 [1]\n");
        for i in 1..20 {
            ok.push_str(&format!("a{i}: &a{i} [*a{}]\n", i - 1));
        }
        assert!(parse_data(&ok, DataFormat::Yaml).is_ok());
    }

    #[test]
    fn proof_convert_and_query_structural_secrets() {
        let hex = "a1".repeat(32);
        // Whole-text detectors miss embedded secrets; the
        // structural check must refuse conversion.
        let embedded = entry(&format!("a: {hex}\n"));
        assert!(convert_entry_data(&embedded, None, DataFormat::Json).is_err());
        let keyed = entry("{\"api_key\": \"hunter2x\"}");
        assert!(convert_entry_data(&keyed, None, DataFormat::Yaml).is_err());
        let benign = entry("a: 1\n");
        assert!(convert_entry_data(&benign, None, DataFormat::Json).is_ok());
        // A secret-shaped key name must not leak via hit paths.
        let entry = entry("{\"ghp_1234567890abcdef\": 1, \"ok\": 2}");
        // Refused at the entry gate, or the hit is dropped:
        // either way the token never reaches a hit path.
        if let Ok(outcome) = query_entry_data(&entry, None, "$.*") {
            assert!(outcome.hits.iter().all(|hit| !hit.path.contains("ghp_")));
            assert_eq!(outcome.hits.len(), 1);
        }
    }

    #[test]
    fn proof_yaml_block_scalar_in_sequence_mapping() {
        let value = parse_data("- key: |\n    foo\n  other: 1\n", DataFormat::Yaml)
            .unwrap()
            .value;
        assert_eq!(
            value,
            DataValue::Arr(vec![DataValue::Obj(vec![
                ("key".into(), DataValue::Str("foo\n".into())),
                ("other".into(), DataValue::Int(1)),
            ])])
        );
        // Explicit indent indicator must not swallow the
        // sibling key either.
        let value = parse_data("- key: |1\n     foo\n  other: 1\n", DataFormat::Yaml)
            .unwrap()
            .value;
        assert_eq!(
            value,
            DataValue::Arr(vec![DataValue::Obj(vec![
                ("key".into(), DataValue::Str("  foo\n".into())),
                ("other".into(), DataValue::Int(1)),
            ])])
        );
        // Less-indented comment after the body is outside.
        let value = parse_data("a: |\n  x\n# note\nb: 1\n", DataFormat::Yaml)
            .unwrap()
            .value;
        assert_eq!(
            value,
            DataValue::Obj(vec![
                ("a".into(), DataValue::Str("x\n".into())),
                ("b".into(), DataValue::Int(1)),
            ])
        );
        // Indented document marker is not a marker.
        assert!(parse_data(" ---\na: 1\n", DataFormat::Yaml).is_err());
        // Blank body lines keep excess whitespace; clip does
        // not invent a final newline at EOF.
        let value = parse_data("a: |\n  x\n     \n  y\n", DataFormat::Yaml)
            .unwrap()
            .value;
        assert_eq!(
            value,
            DataValue::Obj(vec![("a".into(), DataValue::Str("x\n   \ny\n".into()))])
        );
        let value = parse_data("a: |\n  x", DataFormat::Yaml).unwrap().value;
        assert_eq!(
            value,
            DataValue::Obj(vec![("a".into(), DataValue::Str("x".into()))])
        );
    }

    #[test]
    fn proof_yaml_flow_merge_duplicates_and_empty_nodes() {
        let outcome =
            parse_data("a: &a {x: 1, x: 2}\nb: {<<: *a, y: 3}\n", DataFormat::Yaml).unwrap();
        assert_eq!(outcome.duplicate_keys, 1);
        assert_eq!(
            outcome.value,
            DataValue::Obj(vec![
                (
                    "a".into(),
                    DataValue::Obj(vec![("x".into(), DataValue::Int(2))])
                ),
                (
                    "b".into(),
                    DataValue::Obj(vec![
                        ("x".into(), DataValue::Int(2)),
                        ("y".into(), DataValue::Int(3)),
                    ])
                ),
            ])
        );
        // Empty decorated nodes are null / empty string.
        assert_eq!(
            parse_data("- &a\n- *a\n", DataFormat::Yaml).unwrap().value,
            DataValue::Arr(vec![DataValue::Null, DataValue::Null])
        );
        assert_eq!(
            parse_data("- !!str\n- x\n", DataFormat::Yaml)
                .unwrap()
                .value,
            DataValue::Arr(vec![
                DataValue::Str(String::new()),
                DataValue::Str("x".into())
            ])
        );
        assert_eq!(
            parse_data("a: !!str\n", DataFormat::Yaml).unwrap().value,
            DataValue::Obj(vec![("a".into(), DataValue::Str(String::new()))])
        );
        // !!str preserves the original scalar text.
        for (input, want) in [
            ("a: !!str True\n", "True"),
            ("a: !!str 1.50\n", "1.50"),
            ("a: !!str ~\n", "~"),
        ] {
            assert_eq!(
                parse_data(input, DataFormat::Yaml).unwrap().value,
                DataValue::Obj(vec![("a".into(), DataValue::Str(want.into()))]),
                "{input}"
            );
        }
        // Aliases carry no properties.
        assert!(parse_data("a: &a 1\nb: !!str *a\n", DataFormat::Yaml).is_err());
        // Anchored/alias keys and anchored root collections.
        assert_eq!(
            parse_data("&a key: 1\nb: *a\n", DataFormat::Yaml)
                .unwrap()
                .value,
            DataValue::Obj(vec![
                ("key".into(), DataValue::Int(1)),
                ("b".into(), DataValue::Str("key".into())),
            ])
        );
        assert_eq!(
            parse_data("k: &a mykey\n*a : 1\n", DataFormat::Yaml)
                .unwrap()
                .value,
            DataValue::Obj(vec![
                ("k".into(), DataValue::Str("mykey".into())),
                ("mykey".into(), DataValue::Int(1)),
            ])
        );
        assert_eq!(
            parse_data("&a\n- 1\n- 2\n", DataFormat::Yaml)
                .unwrap()
                .value,
            DataValue::Arr(vec![DataValue::Int(1), DataValue::Int(2)])
        );
    }

    #[test]
    fn proof_toml_multiline_value_position_and_controls() {
        assert!(parse_data("\"\"\"key\"\"\" = 1\n", DataFormat::Toml).is_err());
        assert!(parse_data("[\"\"\"a\"\"\"]\nx = 1\n", DataFormat::Toml).is_err());
        // CRLF inside multiline strings normalizes to LF.
        let value = parse_data("a = \"\"\"x\r\ny\"\"\"\n", DataFormat::Toml)
            .unwrap()
            .value;
        assert_eq!(
            value,
            DataValue::Obj(vec![("a".into(), DataValue::Str("x\ny".into()))])
        );
        let value = parse_data(
            "a = \u{27}\u{27}\u{27}x\r\ny\u{27}\u{27}\u{27}\n",
            DataFormat::Toml,
        )
        .unwrap()
        .value;
        assert_eq!(
            value,
            DataValue::Obj(vec![("a".into(), DataValue::Str("x\ny".into()))])
        );
        // Control characters are illegal in multiline strings.
        assert!(parse_data("a = \"\"\"x\u{1}y\"\"\"\n", DataFormat::Toml).is_err());
        assert!(parse_data(
            "a = \u{27}\u{27}\u{27}x\u{7f}y\u{27}\u{27}\u{27}\n",
            DataFormat::Toml
        )
        .is_err());
        // Multiline strings inside arrays still work.
        assert!(parse_data("a = [\n\"\"\"x\"\"\",\n]\n", DataFormat::Toml).is_ok());
    }
}
