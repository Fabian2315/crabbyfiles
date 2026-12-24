//! Minimal JSON value, parser and writer.
//!
//! The Crabby dependency policy (ADR 0002) allows only audited
//! pure-Rust crates with a written justification; for two small
//! sidecar files (annotations, recent files) a ~200-line own
//! parser is cheaper than a new dependency. Scope is honest:
//! full JSON grammar for objects/arrays/strings/numbers/bools/
//! null, `\uXXXX` escapes including surrogate pairs, no comments
//! or trailing commas (strict JSON in, strict JSON out).

use std::collections::BTreeMap;
use std::fmt;

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    pub fn obj(pairs: Vec<(&str, Json)>) -> Json {
        Json::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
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
    pub fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Json::Num(n) => Some(*n),
            _ => None,
        }
    }
    pub fn as_u64(&self) -> Option<u64> {
        self.as_f64().and_then(|n| {
            // Strictly below 2^64: u64::MAX as f64 rounds up
            // to 2^64, whose cast back saturates to u64::MAX.
            if n.is_finite() && n >= 0.0 && n.fract() == 0.0 && n < 18446744073709551616.0 {
                Some(n as u64)
            } else {
                None
            }
        })
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Pretty-print with two-space indent (sidecars stay human
    /// readable and diffable, like the rest of the suite's files).
    pub fn to_pretty(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, 0);
        out.push('\n');
        out
    }

    fn write(&self, out: &mut String, depth: usize) {
        // Parsed values nest at most 65 deep; a programmatically
        // built value must not recurse (or indent) without
        // bound and overflow the stack.
        if depth > 64 {
            out.push_str("null");
            return;
        }
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Json::Num(n) => {
                if !n.is_finite() {
                    // JSON has no inf/NaN literal: emitting Rust's
                    // `inf`/`NaN` would produce a file our own
                    // parser (and every other) rejects. `null`
                    // keeps the output valid; readers drop the
                    // field rather than trusting a fake number.
                    out.push_str("null");
                } else if n.fract() == 0.0 && n.abs() < 1e15 {
                    out.push_str(&format!("{}", *n as i64));
                } else {
                    out.push_str(&format!("{n}"));
                }
            }
            Json::Str(s) => write_string(out, s),
            Json::Arr(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push_str("[\n");
                for (i, item) in items.iter().enumerate() {
                    out.push_str(&"  ".repeat(depth + 1));
                    item.write(out, depth + 1);
                    if i + 1 < items.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&"  ".repeat(depth));
                out.push(']');
            }
            Json::Obj(map) => {
                if map.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                let n = map.len();
                for (i, (k, v)) in map.iter().enumerate() {
                    out.push_str(&"  ".repeat(depth + 1));
                    write_string(out, k);
                    out.push_str(": ");
                    v.write(out, depth + 1);
                    if i + 1 < n {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&"  ".repeat(depth));
                out.push('}');
            }
        }
    }

    pub fn parse(text: &str) -> Result<Json, JsonError> {
        let bytes = text.as_bytes();
        let mut p = Parser {
            bytes,
            pos: 0,
            nodes: 0,
        };
        p.ws();
        let v = p.value(0)?;
        p.ws();
        if p.pos != bytes.len() {
            return Err(p.err("trailing characters"));
        }
        Ok(v)
    }
}

fn write_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonError(pub String);
impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "json: {}", self.0)
    }
}
impl std::error::Error for JsonError {}

/// Values materialised per parse. Sidecars are size-capped
/// before this runs, but a 16 MiB array of `null`s is still
/// ~4M values; past the cap the parse refuses instead of
/// allocating several times the input.
const MAX_JSON_NODES: usize = 2_000_000;

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
}

impl Parser<'_> {
    fn err(&self, msg: &str) -> JsonError {
        JsonError(format!("{msg} at byte {}", self.pos))
    }
    fn ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }
    fn value(&mut self, depth: usize) -> Result<Json, JsonError> {
        if depth > 64 {
            return Err(self.err("nesting too deep"));
        }
        self.nodes += 1;
        if self.nodes > MAX_JSON_NODES {
            return Err(self.err("too many values"));
        }
        match self.peek().ok_or_else(|| self.err("unexpected end"))? {
            b'{' => {
                self.pos += 1;
                let mut map = BTreeMap::new();
                self.ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(Json::Obj(map));
                }
                loop {
                    self.ws();
                    let key = self.string()?;
                    self.ws();
                    if self.peek() != Some(b':') {
                        return Err(self.err("expected ':'"));
                    }
                    self.pos += 1;
                    self.ws();
                    let val = self.value(depth + 1)?;
                    // Duplicate keys: last-wins would let a
                    // planted sidecar show one value to a human
                    // reviewer and another to the reader.
                    if map.insert(key, val).is_some() {
                        return Err(self.err("duplicate object key"));
                    }
                    self.ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(Json::Obj(map));
                        }
                        _ => return Err(self.err("expected ',' or '}'")),
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                self.ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                loop {
                    self.ws();
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(Json::Arr(items));
                        }
                        _ => return Err(self.err("expected ',' or ']'")),
                    }
                }
            }
            b'"' => Ok(Json::Str(self.string()?)),
            b't' => self.lit("true", Json::Bool(true)),
            b'f' => self.lit("false", Json::Bool(false)),
            b'n' => self.lit("null", Json::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(self.err("unexpected character")),
        }
    }
    fn lit(&mut self, word: &str, value: Json) -> Result<Json, JsonError> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(self.err("bad literal"))
        }
    }
    fn number(&mut self) -> Result<Json, JsonError> {
        // Strict JSON number grammar: `-?(0|[1-9][0-9]*)
        // (.[0-9]+)?([eE][+-]?[0-9]+)?`. A permissive scan
        // accepted `01`, `1.` and `1e` spellings other parsers
        // reject, so a sidecar could mean different things to
        // different readers.
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("bad number")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("bad number"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("bad number"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("bad number"))?;
        // Overflow to f64 infinity (1e999) is deliberately
        // accepted here: downstream readers drop non-finite
        // fields individually, so one planted rect cannot
        // void a whole sidecar, and `to_pretty` writes null.
        text.parse::<f64>()
            .map(Json::Num)
            .map_err(|_| self.err("bad number"))
    }
    fn string(&mut self) -> Result<String, JsonError> {
        if self.peek() != Some(b'"') {
            return Err(self.err("expected string"));
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let b = self.peek().ok_or_else(|| self.err("unterminated string"))?;
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = self.peek().ok_or_else(|| self.err("bad escape"))?;
                    self.pos += 1;
                    match e {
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
                                // High surrogate: a \uXXXX low
                                // half must follow. Anything else
                                // is malformed JSON, not a
                                // replacement character: silently
                                // mangling it would also swallow
                                // the following escape's meaning.
                                if self.peek() != Some(b'\\') {
                                    return Err(self.err("lone high surrogate"));
                                }
                                self.pos += 1;
                                if self.peek() != Some(b'u') {
                                    return Err(self.err("lone high surrogate"));
                                }
                                self.pos += 1;
                                let lo = self.hex4()?;
                                if !(0xdc00..0xe000).contains(&lo) {
                                    return Err(self.err("lone high surrogate"));
                                }
                                let c = 0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00);
                                out.push(
                                    char::from_u32(c)
                                        .ok_or_else(|| self.err("bad surrogate pair"))?,
                                );
                            } else if (0xdc00..0xe000).contains(&hi) {
                                return Err(self.err("lone low surrogate"));
                            } else {
                                out.push(
                                    char::from_u32(hi).ok_or_else(|| self.err("bad \\u escape"))?,
                                );
                            }
                        }
                        _ => return Err(self.err("bad escape")),
                    }
                }
                0x00..=0x1f => {
                    return Err(self.err("raw control character in string"));
                }
                _ => {
                    // Copy the full UTF-8 sequence for this byte.
                    let start = self.pos - 1;
                    let len = utf8_len(b);
                    let end = (start + len).min(self.bytes.len());
                    match std::str::from_utf8(&self.bytes[start..end]) {
                        Ok(s) => {
                            out.push_str(s);
                            self.pos = end;
                        }
                        Err(_) => return Err(self.err("invalid utf-8 in string")),
                    }
                }
            }
        }
    }
    fn hex4(&mut self) -> Result<u32, JsonError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.err("bad \\u escape"));
        }
        let text = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| self.err("bad \\u escape"))?;
        // Exactly four hex digits: from_str_radix alone
        // accepts a leading '+', so "\u+123" would decode
        // as U+0123 in a file other parsers reject.
        if !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(self.err("bad \\u escape"));
        }
        let v = u32::from_str_radix(text, 16).map_err(|_| self.err("bad \\u escape"))?;
        self.pos += 4;
        Ok(v)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let v = Json::obj(vec![
            ("title", Json::Str("Crabby \"PDF\" \\ notes\nline2".into())),
            ("page", Json::Num(3.0)),
            ("scale", Json::Num(1.25)),
            ("open", Json::Bool(true)),
            ("none", Json::Null),
            (
                "items",
                Json::Arr(vec![Json::Num(1.0), Json::Str("é\u{1d11e}".into())]),
            ),
        ]);
        let text = v.to_pretty();
        assert_eq!(Json::parse(&text).unwrap(), v);
    }

    #[test]
    fn parses_escapes_and_surrogates() {
        let v = Json::parse(r#"{"a":"\ud834\udd1e","b":-1.5e2}"#).unwrap();
        assert_eq!(v.get("a").unwrap().as_str(), Some("\u{1d11e}"));
        assert_eq!(v.get("b").unwrap().as_f64(), Some(-150.0));
    }

    #[test]
    fn non_finite_numbers_write_as_null_not_invalid_json() {
        let v = Json::obj(vec![
            ("a", Json::Num(f64::INFINITY)),
            ("b", Json::Num(f64::NEG_INFINITY)),
            ("c", Json::Num(f64::NAN)),
            ("ok", Json::Num(1.5)),
        ]);
        let text = v.to_pretty();
        assert!(!text.contains("inf"), "{text}");
        assert!(!text.contains("NaN"), "{text}");
        let back = Json::parse(&text).unwrap();
        assert_eq!(back.get("a"), Some(&Json::Null));
        assert_eq!(back.get("b"), Some(&Json::Null));
        assert_eq!(back.get("c"), Some(&Json::Null));
        assert_eq!(back.get("ok").unwrap().as_f64(), Some(1.5));
        // A huge exponent parses to infinity in f64; it must
        // not come back out as an invalid literal either.
        let parsed = Json::parse("{\"x\":1e999}").unwrap();
        assert_eq!(parsed.get("x").unwrap().as_f64(), Some(f64::INFINITY));
        assert!(Json::parse(&parsed.to_pretty()).is_ok());
    }

    #[test]
    fn rejects_garbage() {
        assert!(Json::parse("{").is_err());
        assert!(Json::parse("[1,]").is_err());
        assert!(Json::parse("{} extra").is_err());
        assert!(Json::parse("").is_err());
    }

    #[test]
    fn strict_grammar_rejects_ambiguous_sidecars() {
        for bad in [
            "{\"a\":1,\"a\":2}", // duplicate key
            "[01]",
            "[1.]",
            "[1e]",
            "[-]",
            "[1-2]",
            "{\"a\":\"x\ny\"}",     // raw control char in string
            "[\"\\ud800\"]",        // lone high surrogate
            "[\"\\udc00\"]",        // lone low surrogate
            "[\"\\ud800\\u0041\"]", // high surrogate + non-low
        ] {
            assert!(Json::parse(bad).is_err(), "accepted {bad:?}");
        }
        assert!(Json::parse("[0,-0.5e+10,\"\\ud83d\\ude00\"]").is_ok());
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;

    #[test]
    fn proof5_out_of_range_u64_rejected() {
        // 2^64 is past u64::MAX; the f64 cast saturates, so a
        // planted id/page must not read back as u64::MAX.
        assert_eq!(Json::Num(18446744073709551616.0).as_u64(), None);
        assert_eq!(
            Json::Num(18446744073709549568.0).as_u64(),
            Some(18446744073709549568)
        );
    }

    #[test]
    fn proof5_to_pretty_deep_nesting_is_bounded() {
        let mut v = Json::Null;
        for _ in 0..10_000 {
            v = Json::Arr(vec![v]);
        }
        let text = v.to_pretty();
        assert!(
            text.len() < 100_000,
            "pretty output unbounded: {}",
            text.len()
        );
        // Dropping a 10k-deep value recurses; leak it instead.
        std::mem::forget(v);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_unicode_escape_requires_four_hex_digits() {
        // from_str_radix accepts a leading '+': "\u+123"
        // is not JSON and must not decode to U+0123.
        for bad in [r#"["\u+123"]"#, r#"["\u-123"]"#, r#"["\u12 4"]"#] {
            assert!(Json::parse(bad).is_err(), "accepted {bad:?}");
        }
        assert!(Json::parse(r#"["\u0123"]"#).is_ok());
    }
}
