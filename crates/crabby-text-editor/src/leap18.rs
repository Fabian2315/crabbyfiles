//! Leap-18 depth: five subsystems earlier leaps did not grow.
//! The crate could *audit* YAML and *check* XML (`structured.rs`)
//! and parse INI/dotenv/JSON values (`leap17.rs`), but had no TOML
//! or YAML value model, no queryable XML tree, no iCalendar/vCard
//! model, and no civil date/time arithmetic. This module adds:
//! 1. **TOML** — bounded TOML 1.0 parser into the Leap-17
//!    [`JsonValue`] model (tables, arrays of tables, dotted keys,
//!    inline tables, basic/literal/multiline strings, hex/octal/
//!    binary integers, floats, datetimes) with redefinition and
//!    duplicate detection, plus a serializer. Non-finite floats
//!    and datetimes become strings (the model is JSON-shaped).
//! 2. **YAML subset** — block mappings/sequences, flow
//!    collections, quoted/block scalars, anchors/aliases with an
//!    expansion budget (alias bombs fail closed), merge keys,
//!    core-schema typing, multi-document streams, block emitter.
//!    Complex keys and custom-tag semantics are out of subset.
//! 3. **XML DOM + XPath-lite** — tree parser (elements,
//!    attributes, text, CDATA, comments, PIs, predefined/numeric
//!    entities) refusing `<!ENTITY` outright (no XXE/expansion),
//!    serializer, and XPath subset (`/a/b[2]`, `//i[@id='x']`,
//!    `@attr`, `text()`, `*`).
//! 4. **iCalendar/vCard** — RFC 5545/6350 unfolding, parameters,
//!    component trees, TEXT escaping, 75-octet folding, and an
//!    RRULE parser/expander (DAILY/WEEKLY/MONTHLY/YEARLY,
//!    INTERVAL/COUNT/UNTIL/BYDAY/BYMONTHDAY/BYMONTH).
//! 5. **Civil date/time** — ISO 8601/RFC 3339 date/time/datetime/
//!    duration parse+format, weekday, ISO week dates, clamped
//!    day/month arithmetic, Unix conversion. Proleptic Gregorian;
//!    offsets are fixed numbers, no timezone database claimed.
//! Hostile-input rules: every input/node/depth/result/expansion
//! is capped before the allocation or loop it bounds and fails
//! closed; forged public-field values are re-validated
//! iteratively before bounded recursion; slicing is char-boundary
//! safe and inflatable arithmetic is checked/saturating.
use crate::leap17::{json_scalar_bytes, validate_json_value, JsonValue};
use std::collections::{HashMap, HashSet};
use std::fmt;

/// The shared data model TOML/YAML parse into and serialize
/// from (Leap-17's JSON value).
pub type DataValue = JsonValue;

pub const MAX_LEAP18_BYTES: usize = 1024 * 1024;
pub const MAX_DATA_DEPTH: usize = 64;
/// Most nodes (values + members) in one parsed document,
pub const MAX_DATA_NODES: usize = 100_000;

/// A Leap-18 parse/validation error with a byte offset where
/// one is meaningful (`usize::MAX` when not position-bound).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leap18Error {
    pub offset: usize,
    pub message: String,
}
impl Leap18Error {
    fn at(offset: usize, message: impl Into<String>) -> Self {
        Leap18Error {
            offset,
            message: message.into(),
        }
    }
    fn plain(message: impl Into<String>) -> Self {
        Leap18Error::at(usize::MAX, message)
    }
}
impl fmt::Display for Leap18Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.offset == usize::MAX {
            write!(f, "{}", self.message)
        } else {
            write!(f, "{} (at byte {})", self.message, self.offset)
        }
    }
}
impl std::error::Error for Leap18Error {}
type Res<T> = Result<T, Leap18Error>;
fn err(message: impl Into<String>) -> Leap18Error {
    Leap18Error::plain(message)
}
fn check_bytes(text: &str) -> Res<()> {
    if text.len() > MAX_LEAP18_BYTES {
        return Err(err("input exceeds size cap"));
    }
    Ok(())
}
/// Push without duplicate scan; caller checked the
/// member index (proof17: obj_insert scan per key made
/// wide tables quadratic). Returns member position.
fn obj_push(value: &mut JsonValue, key: String, item: JsonValue) -> Res<usize> {
    match value {
        JsonValue::Object(members) => {
            members.push((key, item));
            Ok(members.len() - 1)
        }
        _ => Err(err("expected a table/mapping")),
    }
}
fn obj_at_mut<'v>(value: &'v mut JsonValue, idx: usize) -> Option<&'v mut JsonValue> {
    match value {
        JsonValue::Object(members) => members.get_mut(idx).map(|(_, v)| v),
        _ => None,
    }
}

/// Count nodes iteratively (forged-value safe).
fn count_nodes(value: &JsonValue) -> usize {
    let mut nodes = 0usize;
    let mut stack = vec![value];
    while let Some(v) = stack.pop() {
        nodes = nodes.saturating_add(1);
        match v {
            JsonValue::Array(items) => stack.extend(items.iter()),
            JsonValue::Object(members) => {
                nodes = nodes.saturating_add(members.len());
                stack.extend(members.iter().map(|(_, m)| m));
            }
            _ => {}
        }
        if nodes > MAX_DATA_NODES {
            return nodes;
        }
    }
    nodes
}

/// and invalid values are errors.
// =====================================================================
// 1. TOML
// =====================================================================

pub const MAX_TOML_KEY_SEGMENTS: usize = 32;
struct TomlParser<'a> {
    text: &'a str,
    pos: usize,
    nodes: usize,
    /// Paths of tables defined by an explicit `[header]`,
    /// as interned path IDs (proof18: joined path keys made
    /// every assignment under a long header re-join and
    /// re-hash the whole header, and stored a full copy of
    /// it per frozen key).
    /// Each entry carries an epoch stamp: the generations
    /// of the array-of-tables ancestors it was recorded
    /// under. Appending a `[[header]]` element bumps that
    /// header's epoch, which lazily invalidates every
    /// entry recorded under the previous element
    /// (proof22: clearing by rescanning the whole frozen
    /// set per append was root-keys x appends, and the
    /// explicit/table-array sets were not cleared at all,
    /// so `[fruit.physical]` under a second `[[fruit]]`
    /// element was refused as defined twice).
    explicit: HashMap<usize, Vec<(usize, u64)>>,
    /// Paths that may not be extended: inline tables, values,
    /// static arrays and everything inside them.
    frozen: HashMap<usize, Vec<(usize, u64)>>,
    /// Paths that are arrays of tables (`[[header]]`) in
    /// the current element context.
    table_arrays: HashMap<usize, Vec<(usize, u64)>>,
    /// Current epoch per array-of-tables path ID, bumped
    /// on every `[[header]]` append.
    epochs: HashMap<usize, u64>,
    /// Member index: table path ID -> key -> member position
    /// (proof17 duplicate/navigation scans).
    member_index: HashMap<usize, MemberEntry>,
    /// Interned paths: parent ID -> segment -> path ID.
    /// Root is ID 0.
    path_children: HashMap<usize, HashMap<String, usize>>,
    /// Path ID -> parent path ID (root's parent is itself).
    path_parents: Vec<usize>,
    /// Last navigated path and how to walk it again: member
    /// positions are append-only-stable, and an array-of-
    /// tables level resolves to its (possibly new) last
    /// element, so assignments under one header navigate in
    /// O(depth) with no segment hashing.
    cached_path: Vec<String>,
    cached_ids: Vec<usize>,
    cached_positions: Vec<usize>,
    cached_is_array: Vec<bool>,
}

/// Intern `(parent, segment)` as a path ID.
fn child_path_id(
    children: &mut HashMap<usize, HashMap<String, usize>>,
    parents: &mut Vec<usize>,
    parent: usize,
    segment: &str,
) -> usize {
    if let Some(&id) = children.get(&parent).and_then(|m| m.get(segment)) {
        return id;
    }
    let id = parents.len();
    parents.push(parent);
    children
        .entry(parent)
        .or_default()
        .insert(segment.to_string(), id);
    id
}

/// Member index entry with its epoch stamp (see
/// `TomlParser::explicit`).
#[derive(Default)]
struct MemberEntry {
    stamp: Vec<(usize, u64)>,
    members: HashMap<String, usize>,
}
impl<'a> TomlParser<'a> {
    fn err(&self, message: impl Into<String>) -> Leap18Error {
        Leap18Error::at(self.pos, message)
    }
    fn peek(&self) -> Option<char> {
        self.text[self.pos..].chars().next()
    }
    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }
    fn eat(&mut self, want: char) -> bool {
        if self.peek() == Some(want) {
            self.pos += want.len_utf8();
            true
        } else {
            false
        }
    }
    fn charge(&mut self) -> Res<()> {
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > MAX_DATA_NODES {
            return Err(self.err("document node count exceeds cap"));
        }
        Ok(())
    }
    /// Spaces/tabs only (not newlines).
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(' ') | Some('\t')) {
            self.pos += 1;
        }
    }
    /// Whitespace, newlines and whole comments.
    fn skip_ws_comments(&mut self) {
        loop {
            match self.peek() {
                Some(' ') | Some('\t') | Some('\n') | Some('\r') => self.pos += 1,
                Some('#') => {
                    while let Some(ch) = self.peek() {
                        if ch == '\n' {
                            break;
                        }
                        self.pos += ch.len_utf8();
                    }
                }
                _ => break,
            }
        }
    }
    fn expect_line_end(&mut self) -> Res<()> {
        self.skip_ws();
        if self.eat('#') {
            while let Some(ch) = self.peek() {
                if ch == '\n' {
                    break;
                }
                self.pos += ch.len_utf8();
            }
        }
        match self.peek() {
            None => Ok(()),
            Some('\n') => {
                self.pos += 1;
                Ok(())
            }
            Some('\r') => {
                self.pos += 1;
                self.eat('\n');
                Ok(())
            }
            Some(_) => Err(self.err("expected end of line")),
        }
    }
    fn parse_key_segment(&mut self) -> Res<String> {
        self.skip_ws();
        match self.peek() {
            Some('"') => self.parse_basic_string(),
            Some('\'') => self.parse_literal_string(),
            _ => {
                let start = self.pos;
                while let Some(ch) = self.peek() {
                    if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                if start == self.pos {
                    return Err(self.err("expected a key"));
                }
                Ok(self.text[start..self.pos].to_string())
            }
        }
    }
    fn parse_dotted_key(&mut self) -> Res<Vec<String>> {
        let mut parts = vec![self.parse_key_segment()?];
        loop {
            self.skip_ws();
            if !self.eat('.') {
                break;
            }
            if parts.len() >= MAX_TOML_KEY_SEGMENTS {
                return Err(self.err("dotted key too long"));
            }
            parts.push(self.parse_key_segment()?);
        }
        Ok(parts)
    }
    fn parse_basic_string(&mut self) -> Res<String> {
        self.pos += 1;
        let mut out = String::new();
        loop {
            match self.bump() {
                None | Some('\n') => return Err(self.err("unterminated string")),
                Some('"') => return Ok(out),
                Some('\\') => out.push(self.parse_escape()?),
                Some(ch) if (ch as u32) < 0x20 && ch != '\t' => {
                    return Err(self.err("control character in string"))
                }
                Some(ch) => out.push(ch),
            }
            if out.len() > MAX_LEAP18_BYTES {
                return Err(self.err("string exceeds cap"));
            }
        }
    }
    fn parse_escape(&mut self) -> Res<char> {
        match self.bump() {
            Some('b') => Ok('\u{8}'),
            Some('t') => Ok('\t'),
            Some('n') => Ok('\n'),
            Some('f') => Ok('\u{c}'),
            Some('r') => Ok('\r'),
            Some('"') => Ok('"'),
            Some('\\') => Ok('\\'),
            Some('e') => Ok('\u{1b}'),
            Some(kind @ ('u' | 'U')) => {
                let digits = if kind == 'u' { 4 } else { 8 };
                let mut code: u32 = 0;
                for _ in 0..digits {
                    let d = self
                        .bump()
                        .and_then(|c| c.to_digit(16))
                        .ok_or_else(|| self.err("bad unicode escape"))?;
                    code = code * 16 + d;
                }
                char::from_u32(code).ok_or_else(|| self.err("unicode escape is not a scalar"))
            }
            _ => Err(self.err("invalid escape sequence")),
        }
    }
    fn parse_literal_string(&mut self) -> Res<String> {
        self.pos += 1; // opening '
        let start = self.pos;
        loop {
            match self.peek() {
                None | Some('\n') => return Err(self.err("unterminated literal string")),
                Some('\'') => {
                    let s = self.text[start..self.pos].to_string();
                    self.pos += 1;
                    return Ok(s);
                }
                Some(ch) => self.pos += ch.len_utf8(),
            }
        }
    }
    fn parse_multiline(&mut self, quote: char) -> Res<String> {
        self.pos += 3;
        if self.peek() == Some('\r') {
            self.pos += 1;
        }
        self.eat('\n');
        let mut out = String::new();
        loop {
            if self.text[self.pos..].starts_with(&quote.to_string().repeat(3)) {
                self.pos += 3;
                for _ in 0..2 {
                    if self.peek() == Some(quote) {
                        out.push(quote);
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                return Ok(out);
            }
            match self.bump() {
                None => return Err(self.err("unterminated multiline string")),
                Some('\\') if quote == '"' => {
                    let save = self.pos;
                    let mut p = self.pos;
                    let bytes = self.text.as_bytes();
                    while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
                        p += 1;
                    }
                    if p < bytes.len() && (bytes[p] == b'\n' || bytes[p] == b'\r') {
                        self.pos = p;
                        self.skip_ws_comments_no_comment();
                    } else {
                        self.pos = save;
                        out.push(self.parse_escape()?);
                    }
                }
                Some(ch) => out.push(ch),
            }
            if out.len() > MAX_LEAP18_BYTES {
                return Err(self.err("string exceeds cap"));
            }
        }
    }
    fn skip_ws_comments_no_comment(&mut self) {
        while matches!(
            self.peek(),
            Some(' ') | Some('\t') | Some('\n') | Some('\r')
        ) {
            self.pos += 1;
        }
    }
    fn parse_value(&mut self, depth: usize) -> Res<JsonValue> {
        if depth > MAX_DATA_DEPTH {
            return Err(self.err("value nesting too deep"));
        }
        self.charge()?;
        self.skip_ws();
        match self.peek() {
            Some('"') => {
                if self.text[self.pos..].starts_with("\"\"\"") {
                    Ok(JsonValue::String(self.parse_multiline('"')?))
                } else {
                    Ok(JsonValue::String(self.parse_basic_string()?))
                }
            }
            Some('\'') => {
                if self.text[self.pos..].starts_with("'''") {
                    Ok(JsonValue::String(self.parse_multiline('\'')?))
                } else {
                    Ok(JsonValue::String(self.parse_literal_string()?))
                }
            }
            Some('[') => self.parse_array(depth),
            Some('{') => self.parse_inline_table(depth),
            Some(_) => self.parse_scalar(),
            None => Err(self.err("expected a value")),
        }
    }
    fn parse_array(&mut self, depth: usize) -> Res<JsonValue> {
        self.pos += 1; // [
        let mut items = Vec::new();
        loop {
            self.skip_ws_comments();
            if self.eat(']') {
                return Ok(JsonValue::Array(items));
            }
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws_comments();
            if self.eat(',') {
                continue;
            }
            if self.eat(']') {
                return Ok(JsonValue::Array(items));
            }
            return Err(self.err("expected ',' or ']' in array"));
        }
    }
    fn parse_inline_table(&mut self, depth: usize) -> Res<JsonValue> {
        self.pos += 1; // {
        let mut table = JsonValue::Object(Vec::new());
        let mut index: HashMap<usize, MemberEntry> = HashMap::new();
        let mut children: HashMap<usize, HashMap<String, usize>> = HashMap::new();
        let mut parents: Vec<usize> = vec![0];
        self.skip_ws();
        if self.eat('}') {
            return Ok(table);
        }
        loop {
            let key = self.parse_dotted_key()?;
            self.skip_ws();
            if !self.eat('=') {
                return Err(self.err("expected '=' in inline table"));
            }
            let value = self.parse_value(depth + 1)?;
            insert_dotted(
                &mut table,
                &key,
                value,
                &mut index,
                &mut children,
                &mut parents,
                0,
            )
            .map_err(|e| self.err(e.message))?;
            self.skip_ws();
            if self.eat(',') {
                self.skip_ws();
                continue;
            }
            if self.eat('}') {
                return Ok(table);
            }
            return Err(self.err("expected ',' or '}' in inline table"));
        }
    }
    fn parse_scalar(&mut self) -> Res<JsonValue> {
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if ch == '\n' || ch == '\r' || ch == '#' || ch == ',' || ch == ']' || ch == '}' {
                break;
            }
            self.pos += ch.len_utf8();
        }
        let raw = self.text[start..self.pos].trim();
        if raw.is_empty() {
            return Err(self.err("expected a value"));
        }
        toml_scalar(raw).ok_or_else(|| Leap18Error::at(start, format!("invalid value {raw:?}")))
    }
}

/// Insert `value` at a dotted path inside `table`, creating
/// intermediate tables; duplicates and non-table collisions
fn insert_dotted(
    table: &mut JsonValue,
    key: &[String],
    value: JsonValue,
    index: &mut HashMap<usize, MemberEntry>,
    children: &mut HashMap<usize, HashMap<String, usize>>,
    parents: &mut Vec<usize>,
    base_id: usize,
) -> Res<()> {
    let mut cur = table;
    let mut parent_id = base_id;
    for (i, segment) in key.iter().enumerate() {
        let existing = index
            .get(&parent_id)
            .and_then(|entry| entry.members.get(segment))
            .copied();
        if i + 1 == key.len() {
            if existing.is_some() {
                return Err(err(format!("duplicate key {segment:?}")));
            }
            let pos = obj_push(cur, segment.clone(), value)?;
            index
                .entry(parent_id)
                .or_default()
                .members
                .insert(segment.clone(), pos);
            return Ok(());
        }
        let pos = match existing {
            Some(pos) => pos,
            None => {
                let pos = obj_push(cur, segment.clone(), JsonValue::Object(Vec::new()))?;
                index
                    .entry(parent_id)
                    .or_default()
                    .members
                    .insert(segment.clone(), pos);
                pos
            }
        };
        parent_id = child_path_id(children, parents, parent_id, segment);
        cur = obj_at_mut(cur, pos).expect("indexed member");
        if !matches!(cur, JsonValue::Object(_)) {
            return Err(err(format!("key {segment:?} is not a table")));
        }
    }
    unreachable!("dotted keys are never empty")
}

/// Validate/convert a bare TOML scalar token.
fn toml_scalar(raw: &str) -> Option<JsonValue> {
    match raw {
        "true" => return Some(JsonValue::Bool(true)),
        "false" => return Some(JsonValue::Bool(false)),
        "inf" | "+inf" => return Some(JsonValue::String("+inf".into())),
        "-inf" => return Some(JsonValue::String("-inf".into())),
        "nan" | "+nan" | "-nan" => return Some(JsonValue::String("nan".into())),
        _ => {}
    }
    if let Some(dt) = normalize_toml_datetime(raw) {
        return Some(JsonValue::String(dt));
    }
    let clean: String = raw.chars().filter(|c| *c != '_').collect();
    if !valid_underscores(raw) {
        return None;
    }
    for (prefix, radix) in [("0x", 16), ("0o", 8), ("0b", 2)] {
        if let Some(digits) = clean.strip_prefix(prefix) {
            // `from_str_radix` accepts a sign after the prefix
            // (`0x-1`); TOML does not (proof9).
            if digits.is_empty() || !digits.bytes().all(|b| (b as char).is_digit(radix)) {
                return None;
            }
            let v = i64::from_str_radix(digits, radix).ok()?;
            return Some(JsonValue::Number(v.to_string()));
        }
    }
    if is_toml_decimal_int(&clean) {
        let v: i64 = clean.parse().ok()?;
        return Some(JsonValue::Number(v.to_string()));
    }
    if is_toml_float(&clean) {
        let v: f64 = clean.parse().ok()?;
        if !v.is_finite() {
            return None;
        }
        return Some(JsonValue::Number(format_float(v)));
    }
    None
}
fn valid_underscores(raw: &str) -> bool {
    // Underscores must sit between digits of the value's own
    // radix (proof9: alphanumeric neighbours let `1_e2` and
    // `0x_ff` through; TOML allows neither).
    let b = raw.as_bytes();
    let digit = |c: u8| -> bool {
        if raw.starts_with("0x") {
            c.is_ascii_hexdigit()
        } else if raw.starts_with("0o") {
            (b'0'..=b'7').contains(&c)
        } else if raw.starts_with("0b") {
            c == b'0' || c == b'1'
        } else {
            c.is_ascii_digit()
        }
    };
    for (i, &c) in b.iter().enumerate() {
        if c == b'_' {
            let prev_ok = i > 0 && digit(b[i - 1]);
            let next_ok = i + 1 < b.len() && digit(b[i + 1]);
            if !prev_ok || !next_ok {
                return false;
            }
        }
    }
    true
}
fn is_toml_decimal_int(s: &str) -> bool {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && (digits.len() == 1 || !digits.starts_with('0'))
}
fn is_toml_float(s: &str) -> bool {
    // Must contain '.' or an exponent, with digits on both
    if s.starts_with(['+', '-']) && s[1..].starts_with(['+', '-']) {
        return false;
    }
    let body = s.strip_prefix(['+', '-']).unwrap_or(s);
    if body.is_empty() || body.starts_with('.') || body.ends_with('.') {
        return false;
    }
    if !(body.contains('.') || body.contains('e') || body.contains('E')) {
        return false;
    }
    if body
        .bytes()
        .any(|b| !(b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-')))
    {
        return false;
    }
    let int_part = body.split(['.', 'e', 'E']).next().unwrap_or("");
    if int_part.len() > 1 && int_part.starts_with('0') {
        return false;
    }
    s.parse::<f64>().is_ok()
}

/// Shortest round-trip-ish float rendering that stays a JSON
/// number (always has '.' or an exponent).
fn format_float(v: f64) -> String {
    if v == 0.0 {
        return if v.is_sign_negative() {
            "-0.0".into()
        } else {
            "0.0".into()
        };
    }
    let s = format!("{v}");
    if s.contains('.') || s.contains('e') || s.contains("inf") || s.contains("NaN") {
        s
    } else {
        format!("{s}.0")
    }
}

/// Parse a TOML document into the shared value model.
/// Datetimes and non-finite floats become strings (see module
pub fn parse_toml(text: &str) -> Res<JsonValue> {
    check_bytes(text)?;
    let mut p = TomlParser {
        text,
        pos: 0,
        nodes: 0,
        explicit: HashMap::new(),
        frozen: HashMap::new(),
        table_arrays: HashMap::new(),
        epochs: HashMap::new(),
        member_index: HashMap::new(),
        path_children: HashMap::new(),
        path_parents: vec![0],
        cached_path: Vec::new(),
        cached_ids: vec![0],
        cached_positions: Vec::new(),
        cached_is_array: Vec::new(),
    };
    let mut root = JsonValue::Object(Vec::new());
    let mut current: Vec<String> = Vec::new();
    loop {
        p.skip_ws_comments();
        let Some(ch) = p.peek() else { break };
        if ch == '[' {
            let array_table = p.text[p.pos..].starts_with("[[");
            p.pos += if array_table { 2 } else { 1 };
            let header = p.parse_dotted_key()?;
            p.skip_ws();
            if array_table {
                if !p.text[p.pos..].starts_with("]]") {
                    return Err(p.err("expected ']]'"));
                }
                p.pos += 2;
            } else if !p.eat(']') {
                return Err(p.err("expected ']'"));
            }
            p.expect_line_end()?;
            p.open_table(&mut root, &header, array_table)?;
            current = header;
        } else {
            let key = p.parse_dotted_key()?;
            p.skip_ws();
            if !p.eat('=') {
                return Err(p.err("expected '='"));
            }
            let value = p.parse_value(0)?;
            p.expect_line_end()?;
            p.assign(&mut root, &current, &key, value)?;
        }
    }
    Ok(root)
}
impl<'a> TomlParser<'a> {
    /// Interned IDs for every prefix of `path` (root first).
    fn ids_for(&mut self, path: &[String]) -> Vec<usize> {
        let mut ids = Vec::with_capacity(path.len() + 1);
        let mut parent = 0usize;
        ids.push(parent);
        for segment in path {
            parent = child_path_id(
                &mut self.path_children,
                &mut self.path_parents,
                parent,
                segment,
            );
            ids.push(parent);
        }
        ids
    }
    /// True when every stamped epoch is still current.
    fn stamp_current(&self, stamp: &[(usize, u64)]) -> bool {
        stamp
            .iter()
            .all(|(id, epoch)| self.epochs.get(id) == Some(epoch))
    }
    /// Epoch stamp for an entry recorded at `id`: the
    /// generations of the array-of-tables ancestors that
    /// are valid in the current element context (a stale
    /// nested array from a previous element must not be
    /// stamped, or redeclaring it would invalidate
    /// unrelated entries). `include_self` for entries
    /// belonging to the last element of `id` itself
    /// (the member index).
    fn stamp_for(&self, id: usize, include_self: bool) -> Vec<(usize, u64)> {
        let mut stamp = Vec::new();
        let mut cur = if include_self {
            id
        } else {
            self.path_parents[id]
        };
        loop {
            if cur == 0 {
                break;
            }
            if let Some(entry_stamp) = self.table_arrays.get(&cur) {
                if self.stamp_current(entry_stamp) {
                    stamp.push((cur, self.epochs.get(&cur).copied().unwrap_or(0)));
                }
            }
            cur = self.path_parents[cur];
        }
        stamp
    }
    fn frozen_valid(&self, id: usize) -> bool {
        self.frozen
            .get(&id)
            .is_some_and(|stamp| self.stamp_current(stamp))
    }
    fn explicit_valid(&self, id: usize) -> bool {
        self.explicit
            .get(&id)
            .is_some_and(|stamp| self.stamp_current(stamp))
    }
    fn table_array_valid(&self, id: usize) -> bool {
        self.table_arrays
            .get(&id)
            .is_some_and(|stamp| self.stamp_current(stamp))
    }
    /// Member position of `segment` under `parent_id` in
    /// the current element, dropping a stale entry left
    /// by a previous array element.
    fn member_pos(&mut self, parent_id: usize, segment: &str) -> Option<usize> {
        let stale = self
            .member_index
            .get(&parent_id)
            .is_some_and(|entry| !self.stamp_current(&entry.stamp));
        if stale {
            self.member_index.remove(&parent_id);
            return None;
        }
        self.member_index
            .get(&parent_id)
            .and_then(|entry| entry.members.get(segment))
            .copied()
    }
    fn member_insert(&mut self, parent_id: usize, segment: String, pos: usize) {
        let stale = self
            .member_index
            .get(&parent_id)
            .is_some_and(|entry| !self.stamp_current(&entry.stamp));
        if stale {
            self.member_index.remove(&parent_id);
        }
        let stamp = self.stamp_for(parent_id, true);
        self.member_index
            .entry(parent_id)
            .or_insert_with(|| MemberEntry {
                stamp,
                members: HashMap::new(),
            })
            .members
            .insert(segment, pos);
    }
    fn is_frozen_ids(&self, ids: &[usize]) -> bool {
        // Frozen if the path or any ancestor was assigned
        // in the current element context.
        ids[1..].iter().any(|id| self.frozen_valid(*id))
    }
    /// Navigate to the table at `path`, creating implicit
    /// intermediate tables. Returns a mutable reference.
    fn navigate<'v>(&mut self, root: &'v mut JsonValue, path: &[String]) -> Res<&'v mut JsonValue> {
        if path == self.cached_path.as_slice() && self.cached_positions.len() == path.len() {
            let mut cur = root;
            for (i, &pos) in self.cached_positions.iter().enumerate() {
                if self.cached_is_array[i] {
                    cur = match obj_at_mut(cur, pos) {
                        Some(JsonValue::Array(items)) => items
                            .last_mut()
                            .ok_or_else(|| self.err("array of tables is empty"))?,
                        _ => return Err(self.err("array of tables was replaced")),
                    };
                } else {
                    cur = obj_at_mut(cur, pos).expect("indexed member");
                    if !matches!(cur, JsonValue::Object(_)) {
                        return Err(self.err(format!("key {:?} is not a table", path[i])));
                    }
                }
            }
            return Ok(cur);
        }
        let ids = self.ids_for(path);
        let mut positions = Vec::with_capacity(path.len());
        let mut is_array = Vec::with_capacity(path.len());
        let mut cur = root;
        for (i, segment) in path.iter().enumerate() {
            let parent_id = ids[i];
            let existing = self.member_pos(parent_id, segment);
            if self.table_array_valid(ids[i + 1]) {
                let pos = existing.ok_or_else(|| self.err("array of tables was replaced"))?;
                cur = match obj_at_mut(cur, pos) {
                    Some(JsonValue::Array(items)) => items
                        .last_mut()
                        .ok_or_else(|| self.err("array of tables is empty"))?,
                    _ => return Err(self.err("array of tables was replaced")),
                };
                positions.push(pos);
                is_array.push(true);
                continue;
            }
            let pos = match existing {
                Some(pos) => pos,
                None => {
                    self.charge()?;
                    let pos = obj_push(cur, segment.clone(), JsonValue::Object(Vec::new()))
                        .map_err(|e| self.err(e.message))?;
                    self.member_insert(parent_id, segment.clone(), pos);
                    pos
                }
            };
            cur = obj_at_mut(cur, pos).expect("indexed member");
            if !matches!(cur, JsonValue::Object(_)) {
                return Err(self.err(format!("key {segment:?} is not a table")));
            }
            positions.push(pos);
            is_array.push(false);
        }
        self.cached_path = path.to_vec();
        self.cached_ids = ids;
        self.cached_positions = positions;
        self.cached_is_array = is_array;
        Ok(cur)
    }
    fn open_table(
        &mut self,
        root: &mut JsonValue,
        header: &[String],
        array_table: bool,
    ) -> Res<()> {
        let ids = self.ids_for(header);
        if self.is_frozen_ids(&ids) {
            return Err(self.err("table was already defined by a key/value pair"));
        }
        let key_id = *ids.last().expect("non-empty header");
        if array_table {
            if self.explicit_valid(key_id) {
                return Err(self.err("table already defined; cannot become an array"));
            }
            let (last, parent_path) = header.split_last().expect("non-empty header");
            let parent_id = ids[header.len() - 1];
            let parent = self.navigate(root, parent_path)?;
            let existing = self.member_pos(parent_id, last);
            match existing {
                None => {
                    self.charge()?;
                    let pos = obj_push(
                        parent,
                        last.clone(),
                        JsonValue::Array(vec![JsonValue::Object(Vec::new())]),
                    )
                    .map_err(|e| self.err(e.message))?;
                    self.member_insert(parent_id, last.clone(), pos);
                }
                Some(pos) => match obj_at_mut(parent, pos) {
                    Some(JsonValue::Array(items)) => {
                        if !self.table_array_valid(key_id) {
                            return Err(self.err("static array cannot become an array of tables"));
                        }
                        self.charge()?;
                        items.push(JsonValue::Object(Vec::new()));
                    }
                    _ => return Err(self.err("key already holds a non-array value")),
                },
            }
            // New array element (proof22): bump the epoch
            // so frozen/explicit/table-array/member entries
            // recorded under the previous element go stale
            // lazily, instead of rescanning those sets.
            let stamp = self.stamp_for(key_id, false);
            *self.epochs.entry(key_id).or_insert(0) += 1;
            self.table_arrays.insert(key_id, stamp);
            return Ok(());
        }
        if self.table_array_valid(key_id) {
            return Err(self.err("array of tables cannot be redefined as a table"));
        }
        if self.explicit_valid(key_id) {
            return Err(self.err("table defined twice"));
        }
        let stamp = self.stamp_for(key_id, false);
        self.explicit.insert(key_id, stamp);
        self.navigate(root, header)?;
        Ok(())
    }
    fn assign(
        &mut self,
        root: &mut JsonValue,
        current: &[String],
        key: &[String],
        value: JsonValue,
    ) -> Res<()> {
        let table = self.navigate(root, current)?;
        // navigate cached `current`; its ID is the base for
        // dotted-key frozen checks and insertion.
        let base_id = self.cached_ids[current.len()];
        // Dotted-key intermediates are frozen once defined.
        let mut parent = base_id;
        let mut parent_ids = vec![base_id];
        for segment in &key[..key.len().saturating_sub(1)] {
            parent = child_path_id(
                &mut self.path_children,
                &mut self.path_parents,
                parent,
                segment,
            );
            if self.frozen_valid(parent) {
                return Err(self.err("dotted-key table cannot be extended"));
            }
            parent_ids.push(parent);
        }
        // Drop stale member entries (previous array
        // element) along the key path before the duplicate
        // check in insert_dotted; entries it creates are
        // stamped below.
        for &parent_id in &parent_ids {
            let stale = self
                .member_index
                .get(&parent_id)
                .is_some_and(|entry| !self.stamp_current(&entry.stamp));
            if stale {
                self.member_index.remove(&parent_id);
            }
        }
        insert_dotted(
            table,
            key,
            value,
            &mut self.member_index,
            &mut self.path_children,
            &mut self.path_parents,
            base_id,
        )
        .map_err(|e| self.err(e.message))?;
        for &parent_id in &parent_ids {
            let stamp = self.stamp_for(parent_id, true);
            if let Some(entry) = self.member_index.get_mut(&parent_id) {
                entry.stamp = stamp;
            }
        }
        // Everything assigned by key=value is frozen: later
        // headers/dotted keys may not extend it.
        let mut parent = base_id;
        for segment in key {
            parent = child_path_id(
                &mut self.path_children,
                &mut self.path_parents,
                parent,
                segment,
            );
            let stamp = self.stamp_for(parent, false);
            self.frozen.insert(parent, stamp);
        }
        Ok(())
    }
}

/// Serialize a data value as TOML. The root must be an object;
/// `null` anywhere is an error (TOML has no null), as are
/// A forged `Number` must be representable in the target
/// format (proof18: `1e999` and 20-digit integers were
/// emitted verbatim and parsed back lossy/different).
fn check_serializable_number(n: &str) -> Res<()> {
    let ok = if n.contains(['.', 'e', 'E']) {
        n.parse::<f64>().map(|v| v.is_finite()).unwrap_or(false)
    } else {
        n.parse::<i64>().is_ok()
    };
    if ok {
        Ok(())
    } else {
        Err(err(format!("number {n:?} is not representable")))
    }
}

pub fn serialize_toml(value: &JsonValue) -> Res<String> {
    validate_json_value(value).map_err(|e| err(e.message))?;
    let JsonValue::Object(members) = value else {
        return Err(err("TOML root must be a table"));
    };
    let mut out = String::new();
    write_toml_table(members, &[], &mut out, 0)?;
    if out.len() > MAX_LEAP18_BYTES {
        return Err(err("serialized TOML exceeds cap"));
    }
    Ok(out)
}
fn toml_key(key: &str) -> String {
    if !key.is_empty()
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        key.to_string()
    } else {
        toml_string(key)
    }
}
fn toml_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ch if (ch as u32) < 0x20 || ch as u32 == 0x7f => {
                out.push_str(&format!("\\u{:04X}", ch as u32));
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}
fn toml_inline(value: &JsonValue, depth: usize) -> Res<String> {
    if depth > MAX_DATA_DEPTH {
        return Err(err("value nesting too deep"));
    }
    Ok(match value {
        JsonValue::Null => return Err(err("TOML has no null")),
        JsonValue::Bool(b) => b.to_string(),
        JsonValue::Number(n) => {
            check_serializable_number(n)?;
            n.clone()
        }
        JsonValue::String(s) => toml_string(s),
        JsonValue::Array(items) => {
            let mut parts = Vec::new();
            let mut total = 0usize;
            for item in items {
                let part = toml_inline(item, depth + 1)?;
                total = total.saturating_add(part.len());
                if total > MAX_LEAP18_BYTES {
                    return Err(err("serialized TOML exceeds cap"));
                }
                parts.push(part);
            }
            format!("[{}]", parts.join(", "))
        }
        JsonValue::Object(members) => {
            let mut seen = HashSet::new();
            let mut parts = Vec::new();
            let mut total = 0usize;
            for (k, v) in members {
                if !seen.insert(k) {
                    return Err(err(format!("duplicate key {k:?}")));
                }
                let part = format!("{} = {}", toml_key(k), toml_inline(v, depth + 1)?);
                total = total.saturating_add(part.len());
                if total > MAX_LEAP18_BYTES {
                    return Err(err("serialized TOML exceeds cap"));
                }
                parts.push(part);
            }
            format!("{{{}}}", parts.join(", "))
        }
    })
}
fn is_table_array(value: &JsonValue) -> bool {
    matches!(value, JsonValue::Array(items)
        if !items.is_empty() && items.iter().all(|i| matches!(i, JsonValue::Object(_))))
}
fn write_toml_table(
    members: &[(String, JsonValue)],
    path: &[String],
    out: &mut String,
    depth: usize,
) -> Res<()> {
    if depth > MAX_DATA_DEPTH {
        return Err(err("value nesting too deep"));
    }
    let mut seen = HashSet::new();
    for (k, _) in members {
        if !seen.insert(k) {
            return Err(err(format!("duplicate key {k:?}")));
        }
    }
    for (k, v) in members {
        if !matches!(v, JsonValue::Object(_)) && !is_table_array(v) {
            out.push_str(&format!("{} = {}\n", toml_key(k), toml_inline(v, depth)?));
            if out.len() > MAX_LEAP18_BYTES {
                return Err(err("serialized TOML exceeds cap"));
            }
        }
    }
    for (k, v) in members {
        // Header only for table members (proof21: the
        // full path was rebuilt, cloning every segment,
        // for every scalar member and then discarded).
        if !matches!(v, JsonValue::Object(_)) && !is_table_array(v) {
            continue;
        }
        let mut child_path = path.to_vec();
        child_path.push(k.clone());
        let header = child_path
            .iter()
            .map(|s| toml_key(s))
            .collect::<Vec<_>>()
            .join(".");
        match v {
            JsonValue::Object(sub) => {
                // Check before repeating a long header per
                // table-array item (proof18: the cap was
                // only checked after a whole member, so a
                // long key x many items allocated far past
                // it before refusing).
                if out.len().saturating_add(header.len()) > MAX_LEAP18_BYTES {
                    return Err(err("serialized TOML exceeds cap"));
                }
                out.push_str(&format!("\n[{header}]\n"));
                write_toml_table(sub, &child_path, out, depth + 1)?;
            }
            JsonValue::Array(items) if is_table_array(v) => {
                for item in items {
                    let JsonValue::Object(sub) = item else {
                        unreachable!("checked by is_table_array")
                    };
                    if out.len().saturating_add(header.len()) > MAX_LEAP18_BYTES {
                        return Err(err("serialized TOML exceeds cap"));
                    }
                    out.push_str(&format!("\n[[{header}]]\n"));
                    write_toml_table(sub, &child_path, out, depth + 1)?;
                }
            }
            _ => {}
        }
        if out.len() > MAX_LEAP18_BYTES {
            return Err(err("serialized TOML exceeds cap"));
        }
    }
    Ok(())
}

// =====================================================================
// 2. YAML subset
// =====================================================================

pub const MAX_YAML_ANCHORS: usize = 1_024;
#[derive(Clone)]
struct YLine {
    /// Leading-space count; `None` for blank/comment lines.
    indent: Option<usize>,
    /// Content after indentation, comment stripped, right-trimmed.
    content: String,
    /// Original line (for block scalars).
    raw: String,
    offset: usize,
}
struct YamlParser {
    lines: Vec<YLine>,
    pos: usize,
    anchors: HashMap<String, JsonValue>,
    nodes: usize,
    /// Aggregate scalar bytes copied by alias expansion.
    alias_scalar_bytes: usize,
}
fn strip_yaml_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    let (mut in_s, mut in_d) = (false, false);
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' if !in_d => {
                let prev_ok =
                    i == 0 || matches!(bytes[i - 1], b' ' | b':' | b'-' | b'[' | b'{' | b',');
                if in_s || prev_ok {
                    in_s = !in_s;
                }
            }
            b'"' if !in_s => {
                if i == 0 || bytes[i - 1] != b'\\' {
                    in_d = !in_d;
                }
            }
            b'#' if !in_s && !in_d && (i == 0 || bytes[i - 1] == b' ' || bytes[i - 1] == b'\t') => {
                return s[..i].trim_end();
            }
            _ => {}
        }
        i += 1;
    }
    s.trim_end()
}
fn yaml_lines(text: &str) -> Res<Vec<YLine>> {
    let mut lines = Vec::new();
    let mut offset = 0usize;
    for raw_line in text.split('\n') {
        let raw = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let lead_len = raw.len() - raw.trim_start_matches([' ', '\t']).len();
        let lead = &raw[..lead_len];
        let rest = &raw[lead_len..];
        if !rest.is_empty() && lead.contains('\t') {
            return Err(Leap18Error::at(offset, "tab character in YAML indentation"));
        }
        let content = strip_yaml_comment(rest);
        let indent = if content.is_empty() {
            None
        } else {
            Some(lead_len)
        };
        lines.push(YLine {
            indent,
            content: content.to_string(),
            raw: raw.to_string(),
            offset,
        });
        offset += raw_line.len() + 1;
        if lines.len() > 100_000 {
            return Err(err("too many lines"));
        }
    }
    Ok(lines)
}

/// Split a stream into documents on `---`/`...` lines.
fn yaml_documents(text: &str) -> Vec<String> {
    let mut docs: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut started = false;
    for line in text.split('\n') {
        let t = line.trim_end();
        if t == "---" || t.starts_with("--- ") {
            if started || !cur.trim().is_empty() {
                docs.push(std::mem::take(&mut cur));
            }
            started = true;
            if t.len() > 4 {
                cur.push_str(&t[4..]);
                cur.push('\n');
            }
        } else if t == "..." {
            docs.push(std::mem::take(&mut cur));
            started = false;
        } else {
            cur.push_str(line);
            cur.push('\n');
        }
    }
    if started || !cur.trim().is_empty() || docs.is_empty() {
        docs.push(cur);
    }
    docs
}

/// Parse one YAML document (subset — see module docs).
pub fn parse_yaml(text: &str) -> Res<JsonValue> {
    let docs = parse_yaml_documents(text)?;
    match docs.len() {
        1 => Ok(docs.into_iter().next().expect("one document")),
        _ => Err(err(
            "stream has multiple documents; use parse_yaml_documents",
        )),
    }
}

/// Parse a YAML stream into one value per document.
pub fn parse_yaml_documents(text: &str) -> Res<Vec<JsonValue>> {
    check_bytes(text)?;
    let docs = yaml_documents(text);
    if docs.len() > 256 {
        return Err(err("too many documents"));
    }
    // Node/alias budgets are aggregate across the stream
    // (proof16: each document reset them, so 256 documents
    // expanded >200 MB of alias scalars from <1 MiB input).
    let mut budget = (0usize, 0usize);
    let mut out = Vec::with_capacity(docs.len());
    for doc in &docs {
        out.push(parse_yaml_one(doc, &mut budget)?);
    }
    Ok(out)
}
fn parse_yaml_one(text: &str, budget: &mut (usize, usize)) -> Res<JsonValue> {
    let mut p = YamlParser {
        lines: yaml_lines(text)?,
        pos: 0,
        anchors: HashMap::new(),
        nodes: budget.0,
        alias_scalar_bytes: budget.1,
    };
    let value = p.parse_block(0, 0)?;
    p.skip_blank();
    if p.pos < p.lines.len() {
        let line = &p.lines[p.pos];
        return Err(Leap18Error::at(
            line.offset,
            "unexpected content (bad indentation?)",
        ));
    }
    *budget = (p.nodes, p.alias_scalar_bytes);
    Ok(value)
}
impl YamlParser {
    fn charge(&mut self, n: usize) -> Res<()> {
        self.nodes = self.nodes.saturating_add(n);
        if self.nodes > MAX_DATA_NODES {
            return Err(err("document node count exceeds cap (alias expansion?)"));
        }
        Ok(())
    }
    fn skip_blank(&mut self) {
        while self.pos < self.lines.len() && self.lines[self.pos].indent.is_none() {
            self.pos += 1;
        }
    }
    fn peek(&mut self) -> Option<(usize, String, usize)> {
        self.skip_blank();
        self.lines
            .get(self.pos)
            .map(|l| (l.indent.expect("significant"), l.content.clone(), l.offset))
    }
    fn parse_block(&mut self, min_indent: usize, depth: usize) -> Res<JsonValue> {
        if depth > MAX_DATA_DEPTH {
            return Err(err("YAML nesting too deep"));
        }
        let Some((indent, content, _)) = self.peek() else {
            return Ok(JsonValue::Null);
        };
        if indent < min_indent {
            return Ok(JsonValue::Null);
        }
        if content == "-" || content.starts_with("- ") {
            self.parse_seq(indent, depth)
        } else if split_yaml_key(&content).is_some() {
            self.parse_map(indent, depth)
        } else {
            self.pos += 1;
            let value = self.parse_value_after_key(&content, indent, depth)?;
            Ok(self.fold_plain_continuation(value, indent)?)
        }
    }
    fn parse_map(&mut self, indent: usize, depth: usize) -> Res<JsonValue> {
        self.charge(1)?;
        let mut members: Vec<(String, JsonValue)> = Vec::new();
        // Seen-key set (proof18: `members.iter().any` per
        // key was quadratic on wide maps).
        let mut seen: HashSet<String> = HashSet::new();
        let mut merges: Vec<JsonValue> = Vec::new();
        while let Some((ind, content, offset)) = self.peek() {
            if ind != indent {
                break;
            }
            let Some((key_raw, rest)) = split_yaml_key(&content) else {
                break;
            };
            self.pos += 1;
            let key = self.parse_key(&key_raw, offset)?;
            let rest = rest.trim();
            let mut value = if rest.is_empty() {
                self.parse_nested(indent, depth)?
            } else {
                let v = self.parse_value_after_key(rest, indent, depth)?;
                self.fold_plain_continuation(v, indent)?
            };
            // Only a plain (unquoted) `<<` is a merge key
            // (proof18: a quoted "<<" emitted for a literal
            // key parsed back as a merge, losing the key).
            if key == "<<" && key_raw.trim() == "<<" {
                // JsonValue implements Drop (proof21), so
                // fields cannot move out; drain instead.
                if matches!(value, JsonValue::Object(_)) {
                    merges.push(value);
                } else if let JsonValue::Array(items) = &mut value {
                    {
                        for item in items.drain(..) {
                            if !matches!(item, JsonValue::Object(_)) {
                                return Err(Leap18Error::at(
                                    offset,
                                    "merge key sequence must hold mappings",
                                ));
                            }
                            merges.push(item);
                        }
                    }
                } else {
                    return Err(Leap18Error::at(offset, "merge key value must be a mapping"));
                }
                continue;
            }
            if !seen.insert(key.clone()) {
                return Err(Leap18Error::at(offset, format!("duplicate key {key:?}")));
            }
            members.push((key, value));
        }
        for mut merge in merges {
            if let JsonValue::Object(pairs) = &mut merge {
                for (k, v) in pairs.drain(..) {
                    if seen.insert(k.clone()) {
                        members.push((k, v));
                    }
                }
            }
        }
        Ok(JsonValue::Object(members))
    }
    fn parse_seq(&mut self, indent: usize, depth: usize) -> Res<JsonValue> {
        self.charge(1)?;
        let mut items = Vec::new();
        while let Some((ind, content, _)) = self.peek() {
            if ind != indent || !(content == "-" || content.starts_with("- ")) {
                break;
            }
            let item = content[1..].trim_start().to_string();
            if item.is_empty() {
                self.pos += 1;
                items.push(self.parse_nested(indent, depth)?);
            } else if item == "-" || item.starts_with("- ") || split_yaml_key(&item).is_some() {
                self.lines[self.pos].indent = Some(indent + 2);
                self.lines[self.pos].content = item;
                items.push(self.parse_block(indent + 2, depth + 1)?);
            } else {
                self.pos += 1;
                let v = self.parse_value_after_key(&item, indent, depth)?;
                items.push(self.fold_plain_continuation(v, indent)?);
            }
        }
        Ok(JsonValue::Array(items))
    }
    /// Value for a key/item whose line had nothing after it:
    /// a deeper block, a same-indent sequence (legal under a
    fn parse_nested(&mut self, parent_indent: usize, depth: usize) -> Res<JsonValue> {
        match self.peek() {
            Some((ind, _, _)) if ind > parent_indent => {
                self.parse_block(parent_indent + 1, depth + 1)
            }
            Some((ind, content, _))
                if ind == parent_indent && (content == "-" || content.starts_with("- ")) =>
            {
                self.parse_seq(parent_indent, depth + 1)
            }
            _ => Ok(JsonValue::Null),
        }
    }
    /// Parse an inline-ish value that may instead be a block
    /// scalar header or an anchor/tag prefixing a nested block.
    fn parse_value_after_key(&mut self, rest: &str, indent: usize, depth: usize) -> Res<JsonValue> {
        let (anchor, tag, body) = split_yaml_prefixes(rest);
        if body.starts_with('|') || body.starts_with('>') {
            let v = self.parse_block_scalar(body, indent)?;
            return self.register(anchor, tag, v);
        }
        if body.is_empty() && (anchor.is_some() || tag.is_some()) {
            let v = self.parse_nested(indent, depth)?;
            return self.register(anchor, tag, v);
        }
        self.parse_inline(rest, depth)
    }
    /// Plain scalars fold continuation lines that are more
    /// indented than their key/item into one space-joined value.
    fn fold_plain_continuation(&mut self, value: JsonValue, indent: usize) -> Res<JsonValue> {
        let JsonValue::String(s) = &value else {
            return Ok(value);
        };
        let mut out = s.clone();
        let mut folded = false;
        while let Some((ind, content, _)) = self.peek() {
            if ind <= indent || split_yaml_key(&content).is_some() {
                break;
            }
            if content == "-" || content.starts_with("- ") {
                break;
            }
            self.pos += 1;
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(content.trim());
            folded = true;
            if out.len() > MAX_LEAP18_BYTES {
                return Err(err("scalar exceeds cap"));
            }
        }
        if folded {
            Ok(JsonValue::String(out))
        } else {
            Ok(value)
        }
    }
    fn register(
        &mut self,
        anchor: Option<String>,
        _tag: Option<String>,
        value: JsonValue,
    ) -> Res<JsonValue> {
        if let Some(name) = anchor {
            if self.anchors.len() >= MAX_YAML_ANCHORS && !self.anchors.contains_key(&name) {
                return Err(err("too many anchors"));
            }
            self.anchors.insert(name, value.clone());
        }
        Ok(value)
    }
    fn parse_key(&mut self, raw: &str, offset: usize) -> Res<String> {
        let raw = raw.trim();
        if raw == "?" {
            return Err(Leap18Error::at(offset, "complex keys are not supported"));
        }
        match &self.parse_inline(raw, MAX_DATA_DEPTH)? {
            JsonValue::String(s) => Ok(s.clone()),
            JsonValue::Number(n) => Ok(n.clone()),
            JsonValue::Bool(b) => Ok(b.to_string()),
            JsonValue::Null => Ok("null".into()),
            _ => Err(Leap18Error::at(offset, "mapping key must be a scalar")),
        }
    }
    fn parse_block_scalar(&mut self, header: &str, parent_indent: usize) -> Res<JsonValue> {
        self.charge(1)?;
        let folded = header.starts_with('>');
        let mut chomp = ' '; // ' ' clip, '-' strip, '+' keep
        let mut explicit_indent: Option<usize> = None;
        for ch in header[1..].chars() {
            match ch {
                '-' | '+' => chomp = ch,
                '1'..='9' => explicit_indent = Some(ch as usize - '0' as usize),
                ' ' | '\t' => {}
                _ => return Err(err("bad block scalar header")),
            }
        }
        let mut block_indent = explicit_indent.map(|d| parent_indent + d);
        let mut collected: Vec<String> = Vec::new();
        let mut i = self.pos;
        while i < self.lines.len() {
            let line = &self.lines[i];
            let raw = &line.raw;
            if raw.trim().is_empty() {
                collected.push(String::new());
                i += 1;
                continue;
            }
            let ind = raw.len() - raw.trim_start_matches(' ').len();
            let want = match block_indent {
                Some(w) => w,
                None => {
                    if ind <= parent_indent {
                        break;
                    }
                    block_indent = Some(ind);
                    ind
                }
            };
            if ind < want {
                break;
            }
            collected.push(raw[want.min(raw.len())..].to_string());
            i += 1;
            if collected.len() > 100_000 {
                return Err(err("block scalar too large"));
            }
        }
        let trailing_blanks = collected.iter().rev().take_while(|l| l.is_empty()).count();
        let content_lines = &collected[..collected.len() - trailing_blanks];
        self.pos = i - trailing_blanks;
        let mut body = if folded {
            fold_block_lines(content_lines)
        } else {
            content_lines.join("\n")
        };
        if !content_lines.is_empty() {
            match chomp {
                '-' => {}
                '+' => {
                    body.push('\n');
                    for _ in 0..trailing_blanks {
                        body.push('\n');
                    }
                }
                _ => body.push('\n'),
            }
        }
        if body.len() > MAX_LEAP18_BYTES {
            return Err(err("block scalar exceeds cap"));
        }
        Ok(JsonValue::String(body))
    }
    fn parse_inline(&mut self, text: &str, depth: usize) -> Res<JsonValue> {
        if depth > MAX_DATA_DEPTH {
            return Err(err("YAML nesting too deep"));
        }
        self.charge(1)?;
        let (anchor, tag, body) = split_yaml_prefixes(text.trim());
        let body = body.trim();
        let value = if body.is_empty() {
            JsonValue::Null
        } else if let Some(name) = body.strip_prefix('*') {
            let name = name.trim();
            if !valid_anchor_name(name) {
                return Err(err("bad alias"));
            }
            let (scalar_bytes, nodes) = {
                let target = self
                    .anchors
                    .get(name)
                    .ok_or_else(|| err(format!("unknown alias *{name}")))?;
                (json_scalar_bytes(target), count_nodes(target))
            };
            // Alias expansion is charged per node copied, so
            // exponential anchor bombs hit the cap — and per
            // scalar byte copied, checked *before* cloning:
            // node count alone let a 400KB anchored scalar be
            // aliased 50k times (~20GB) inside the input cap.
            if self.alias_scalar_bytes.saturating_add(scalar_bytes) > MAX_LEAP18_BYTES {
                return Err(err("alias expansion exceeds scalar byte cap"));
            }
            self.charge(nodes)?;
            self.alias_scalar_bytes += scalar_bytes;
            self.anchors
                .get(name)
                .cloned()
                .ok_or_else(|| err(format!("unknown alias *{name}")))?
        } else if body.starts_with('[') {
            if !body.ends_with(']') {
                return Err(err("unterminated flow sequence"));
            }
            let inner = &body[1..body.len() - 1];
            let mut items = Vec::new();
            for part in split_flow(inner)? {
                if part.trim().is_empty() {
                    continue;
                }
                items.push(self.parse_inline(&part, depth + 1)?);
            }
            JsonValue::Array(items)
        } else if body.starts_with('{') {
            if !body.ends_with('}') {
                return Err(err("unterminated flow mapping"));
            }
            let inner = &body[1..body.len() - 1];
            let mut members: Vec<(String, JsonValue)> = Vec::new();
            let mut seen: HashSet<String> = HashSet::new();
            for part in split_flow(inner)? {
                if part.trim().is_empty() {
                    continue;
                }
                let (k, v) = split_yaml_key(part.trim())
                    .ok_or_else(|| err("flow mapping entry needs ':'"))?;
                let key = self.parse_key(&k, 0)?;
                if !seen.insert(key.clone()) {
                    return Err(err(format!("duplicate key {key:?}")));
                }
                members.push((key, self.parse_inline(v.trim(), depth + 1)?));
            }
            JsonValue::Object(members)
        } else if body.starts_with('\'') {
            JsonValue::String(parse_yaml_single_quoted(body)?)
        } else if body.starts_with('"') {
            JsonValue::String(parse_yaml_double_quoted(body)?)
        } else if body.starts_with(['|', '>', '%', '@', '`']) {
            return Err(err(format!(
                "unsupported YAML construct starting with {:?}",
                &body[..1]
            )));
        } else {
            yaml_plain_scalar(body)?
        };
        let value = apply_yaml_tag(tag.as_deref(), value, body)?;
        self.register(anchor, None, value)
    }
}
fn valid_anchor_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Peel leading `&anchor` / `!tag` / `!!tag` prefixes.
fn split_yaml_prefixes(text: &str) -> (Option<String>, Option<String>, &str) {
    let mut anchor = None;
    let mut tag = None;
    let mut rest = text.trim_start();
    loop {
        if let Some(after) = rest.strip_prefix('&') {
            let name: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect();
            if name.is_empty() {
                break;
            }
            anchor = Some(name.clone());
            rest = after[name.len()..].trim_start();
        } else if rest.starts_with('!') {
            let token: String = rest.chars().take_while(|c| !c.is_whitespace()).collect();
            if token.len() < 2 {
                break;
            }
            tag = Some(token.clone());
            rest = rest[token.len()..].trim_start();
        } else {
            break;
        }
    }
    (anchor, tag, rest)
}
fn apply_yaml_tag(tag: Option<&str>, value: JsonValue, body: &str) -> Res<JsonValue> {
    let Some(tag) = tag else { return Ok(value) };
    match tag {
        "!!str" => Ok(JsonValue::String(match &value {
            JsonValue::String(s) => s.clone(),
            JsonValue::Number(n) => n.clone(),
            JsonValue::Bool(b) => b.to_string(),
            JsonValue::Null => "null".into(),
            _ => body.to_string(),
        })),
        "!!int" | "!!float" | "!!bool" | "!!null" => {
            let scalar = yaml_plain_scalar(body.trim_matches(['"', '\'']))?;
            let ok = matches!(
                (tag, &scalar),
                ("!!int", JsonValue::Number(_))
                    | ("!!float", JsonValue::Number(_))
                    | ("!!bool", JsonValue::Bool(_))
                    | ("!!null", JsonValue::Null)
            );
            if ok {
                Ok(scalar)
            } else {
                Err(err(format!("value does not match tag {tag}")))
            }
        }
        t if t.starts_with("!!") => Err(err(format!("unsupported tag {t}"))),
        // Custom tags: value kept as-is (documented subset).
        _ => Ok(value),
    }
}

/// Split `key: rest` / `key:` at the first top-level colon
/// followed by space or end-of-line. Returns None when the
fn split_yaml_key(content: &str) -> Option<(String, &str)> {
    let bytes = content.as_bytes();
    let (mut in_s, mut in_d, mut depth) = (false, false, 0i32);
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' if !in_d => in_s = !in_s,
            b'"' if !in_s && (i == 0 || bytes[i - 1] != b'\\') => in_d = !in_d,
            b'[' | b'{' if !in_s && !in_d => depth += 1,
            b']' | b'}' if !in_s && !in_d => depth -= 1,
            b':' if !in_s && !in_d && depth == 0 => {
                if i + 1 == bytes.len() {
                    return Some((content[..i].to_string(), ""));
                }
                if bytes[i + 1] == b' ' {
                    let key = content[..i].trim();
                    if key.is_empty() {
                        return None;
                    }
                    return Some((key.to_string(), &content[i + 2..]));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Split flow-collection contents on top-level commas.
fn split_flow(inner: &str) -> Res<Vec<String>> {
    let bytes = inner.as_bytes();
    let (mut in_s, mut in_d, mut depth) = (false, false, 0i32);
    let mut parts = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' if !in_d => in_s = !in_s,
            b'"' if !in_s && (i == 0 || bytes[i - 1] != b'\\') => in_d = !in_d,
            b'[' | b'{' if !in_s && !in_d => depth += 1,
            b']' | b'}' if !in_s && !in_d => {
                depth -= 1;
                if depth < 0 {
                    return Err(err("unbalanced flow collection"));
                }
            }
            b',' if !in_s && !in_d && depth == 0 => {
                parts.push(inner[start..i].to_string());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if in_s || in_d || depth != 0 {
        return Err(err("unbalanced flow collection"));
    }
    parts.push(inner[start..].to_string());
    if parts.len() > MAX_DATA_NODES {
        return Err(err("flow collection too large"));
    }
    Ok(parts)
}
fn parse_yaml_single_quoted(body: &str) -> Res<String> {
    if body.len() < 2 || !body.ends_with('\'') {
        return Err(err("unterminated single-quoted scalar"));
    }
    Ok(body[1..body.len() - 1].replace("''", "'"))
}
fn parse_yaml_double_quoted(body: &str) -> Res<String> {
    if body.len() < 2 || !body.ends_with('"') {
        return Err(err("unterminated double-quoted scalar"));
    }
    let inner = &body[1..body.len() - 1];
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('0') => out.push('\0'),
            Some('a') => out.push('\u{7}'),
            Some('b') => out.push('\u{8}'),
            Some('f') => out.push('\u{c}'),
            Some('v') => out.push('\u{b}'),
            Some('e') => out.push('\u{1b}'),
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('/') => out.push('/'),
            Some(' ') => out.push(' '),
            Some(kind @ ('x' | 'u' | 'U')) => {
                let digits = match kind {
                    'x' => 2,
                    'u' => 4,
                    _ => 8,
                };
                let mut code: u32 = 0;
                for _ in 0..digits {
                    let d = chars
                        .next()
                        .and_then(|c| c.to_digit(16))
                        .ok_or_else(|| err("bad hex escape"))?;
                    code = code * 16 + d;
                }
                out.push(char::from_u32(code).ok_or_else(|| err("escape is not a scalar"))?);
            }
            _ => return Err(err("invalid escape in double-quoted scalar")),
        }
    }
    Ok(out)
}

/// YAML 1.2 core-schema plain scalar typing.
fn yaml_plain_scalar(body: &str) -> Res<JsonValue> {
    let s = body.trim();
    match s {
        "" | "~" | "null" | "Null" | "NULL" => return Ok(JsonValue::Null),
        "true" | "True" | "TRUE" => return Ok(JsonValue::Bool(true)),
        "false" | "False" | "FALSE" => return Ok(JsonValue::Bool(false)),
        ".inf" | ".Inf" | ".INF" | "+.inf" => return Ok(JsonValue::String("+inf".into())),
        "-.inf" | "-.Inf" | "-.INF" => return Ok(JsonValue::String("-inf".into())),
        ".nan" | ".Nan" | ".NAN" => return Ok(JsonValue::String("nan".into())),
        _ => {}
    }
    if s.contains(": ") || s.ends_with(':') {
        return Err(err(format!("bad plain scalar {s:?}")));
    }
    // Underscores only between digits (proof9: `_1`, `1__2`,
    // `1_`, `0_x10` decoded as numbers); a leading '+' is not
    // YAML 1.2 core-schema numeric either, and a sign after a
    // radix prefix (`0x-1`) is a plain string.
    if s.starts_with('+') {
        return Ok(JsonValue::String(s.to_string()));
    }
    let clean: String = if valid_underscores(s) {
        s.chars().filter(|c| *c != '_').collect()
    } else {
        s.to_string()
    };
    if let Some(hex) = clean.strip_prefix("0x") {
        if !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            if let Ok(v) = i64::from_str_radix(hex, 16) {
                return Ok(JsonValue::Number(v.to_string()));
            }
        }
    }
    if let Some(oct) = clean.strip_prefix("0o") {
        if !oct.is_empty() && oct.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
            if let Ok(v) = i64::from_str_radix(oct, 8) {
                return Ok(JsonValue::Number(v.to_string()));
            }
        }
    }
    if is_toml_decimal_int(&clean)
        || (clean.len() > 1 && clean.starts_with('0') && clean.bytes().all(|b| b.is_ascii_digit()))
    {
        if let Ok(v) = clean.parse::<i64>() {
            return Ok(JsonValue::Number(v.to_string()));
        }
    }
    if is_yaml_float(&clean) {
        if let Ok(v) = clean.parse::<f64>() {
            if v.is_finite() {
                return Ok(JsonValue::Number(format_float(v)));
            }
        }
    }
    Ok(JsonValue::String(s.to_string()))
}
fn is_yaml_float(s: &str) -> bool {
    // No leading '+' in the YAML 1.2 core schema (proof9).
    if s.starts_with('+') {
        return false;
    }
    let body = s.strip_prefix('-').unwrap_or(s);
    if body.is_empty() {
        return false;
    }
    if !(body.contains('.') || body.contains('e') || body.contains('E')) {
        return false;
    }
    body.bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
        && body
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit() || c == '.')
        && s.parse::<f64>().is_ok()
}
fn fold_block_lines(lines: &[String]) -> String {
    let mut out = String::new();
    for (i, line) in lines.iter().enumerate() {
        if i == 0 {
            out.push_str(line);
        } else if line.is_empty() {
            out.push('\n');
        } else if lines[i - 1].is_empty() {
            out.push_str(line);
        } else if line.starts_with(' ') || lines[i - 1].starts_with(' ') {
            out.push('\n');
            out.push_str(line);
        } else {
            out.push(' ');
            out.push_str(line);
        }
    }
    out
}

/// Emit a data value as block-style YAML.
pub fn emit_yaml(value: &JsonValue) -> Res<String> {
    validate_json_value(value).map_err(|e| err(e.message))?;
    // Aggregate scalar precheck, as in serialize_json: the
    // post-write cap alone let forged values expand to
    // nodes x string-cap bytes first.
    if json_scalar_bytes(value) > MAX_LEAP18_BYTES {
        return Err(err("emitted YAML exceeds cap"));
    }
    // Refuse unrepresentable forged numbers (proof18).
    let mut stack = vec![value];
    while let Some(v) = stack.pop() {
        match v {
            JsonValue::Number(n) => check_serializable_number(n)?,
            JsonValue::Array(items) => stack.extend(items.iter()),
            JsonValue::Object(members) => stack.extend(members.iter().map(|(_, v)| v)),
            _ => {}
        }
    }
    let mut out = String::new();
    // Empty root containers are scalars ({} / []): the block
    // emitter wrote nothing for them, which parses back as
    // null (proof14).
    if let Some(scalar) = yaml_scalar_text(value) {
        out.push_str(&scalar);
        out.push('\n');
        return Ok(out);
    }
    emit_yaml_block(value, 0, &mut out)?;
    if out.len() > MAX_LEAP18_BYTES {
        return Err(err("emitted YAML exceeds cap"));
    }
    Ok(out)
}
fn yaml_scalar_text(value: &JsonValue) -> Option<String> {
    match value {
        JsonValue::Null => Some("null".into()),
        JsonValue::Bool(b) => Some(b.to_string()),
        JsonValue::Number(n) => Some(n.clone()),
        JsonValue::String(s) => Some(yaml_quote_if_needed(s)),
        JsonValue::Array(items) if items.is_empty() => Some("[]".into()),
        JsonValue::Object(m) if m.is_empty() => Some("{}".into()),
        _ => None,
    }
}
fn yaml_quote_if_needed(s: &str) -> String {
    let needs = s.is_empty()
        || s.trim() != s
        || matches!(
            yaml_plain_scalar(s),
            Ok(v) if !matches!(v, JsonValue::String(_))
        )
        || s.starts_with([
            '!', '&', '*', '[', ']', '{', '}', ',', '#', '|', '>', '@', '`', '"', '\'', '%', '-',
            '?', ':', '<', '=',
        ])
        || s.contains(": ")
        || s.contains(" #")
        || s.ends_with(':')
        || s.chars().any(|c| (c as u32) < 0x20);
    if !needs {
        return s.to_string();
    }
    let mut out = String::from("\"");
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => out.push_str(&format!("\\x{:02X}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}
fn emit_yaml_block(value: &JsonValue, indent: usize, out: &mut String) -> Res<()> {
    if indent > MAX_DATA_DEPTH * 2 {
        return Err(err("value nesting too deep"));
    }
    let pad = " ".repeat(indent);
    match value {
        JsonValue::Object(members) => {
            let mut seen = HashSet::new();
            for (k, v) in members {
                if !seen.insert(k) {
                    return Err(err(format!("duplicate key {k:?}")));
                }
                let key = yaml_quote_if_needed(k);
                match yaml_scalar_text(v) {
                    Some(scalar) => out.push_str(&format!("{pad}{key}: {scalar}\n")),
                    None => {
                        out.push_str(&format!("{pad}{key}:\n"));
                        emit_yaml_block(v, indent + 2, out)?;
                    }
                }
            }
            Ok(())
        }
        JsonValue::Array(items) => {
            for item in items {
                match yaml_scalar_text(item) {
                    Some(scalar) => out.push_str(&format!("{pad}- {scalar}\n")),
                    None => {
                        out.push_str(&format!("{pad}-\n"));
                        emit_yaml_block(item, indent + 2, out)?;
                    }
                }
            }
            Ok(())
        }
        scalar => {
            out.push_str(&format!(
                "{pad}{}\n",
                yaml_scalar_text(scalar).expect("scalar")
            ));
            Ok(())
        }
    }
}

// =====================================================================
// 3. XML DOM + XPath-lite
// =====================================================================

pub const MAX_XML_DEPTH: usize = 128;
pub const MAX_XML_NODES: usize = 100_000;
pub const MAX_XML_ATTRS: usize = 1_024;
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum XmlNode {
    Element(XmlElement),
    Text(String),
    CData(String),
    Comment(String),
    ProcessingInstruction { target: String, data: String },
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XmlElement {
    pub name: String,
    pub attributes: Vec<(String, String)>,
    pub children: Vec<XmlNode>,
}
impl XmlElement {
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
    /// Concatenated text/CDATA of direct children.
    pub fn text(&self) -> String {
        let mut out = String::new();
        for child in &self.children {
            match child {
                XmlNode::Text(t) | XmlNode::CData(t) => out.push_str(t),
                _ => {}
            }
        }
        out
    }
}

/// Validate a (possibly forged) XML tree iteratively: depth,
/// node/attribute caps, name shapes, duplicate attributes.
fn valid_xml_chars(s: &str) -> bool {
    // ASCII fast path: validating many under-cap texts
    // char-by-char dominated serialize_xml (proof18).
    if s.bytes()
        .all(|b| matches!(b, 0x9 | 0xA | 0xD | 0x20..=0x7E))
    {
        return true;
    }
    s.chars().all(|c| xml_char(c as u32).is_some())
}

pub fn validate_xml(root: &XmlElement) -> Res<usize> {
    // Count each node exactly once (proof18: element
    // children were counted in the parent loop and again
    // when popped, so valid trees under the cap were
    // refused and Ok counts could exceed the cap).
    let mut nodes = 1usize;
    let mut stack: Vec<(&XmlElement, usize)> = vec![(root, 1)];
    while let Some((elem, depth)) = stack.pop() {
        if depth > MAX_XML_DEPTH {
            return Err(err("XML nesting too deep"));
        }
        if !valid_xml_name(&elem.name) {
            return Err(err(format!("invalid element name {:?}", elem.name)));
        }
        if elem.attributes.len() > MAX_XML_ATTRS {
            return Err(err("too many attributes"));
        }
        let mut seen = HashSet::new();
        for (k, v) in &elem.attributes {
            if !valid_xml_name(k) || !seen.insert(k) {
                return Err(err(format!("invalid or duplicate attribute {k:?}")));
            }
            if v.len() > MAX_LEAP18_BYTES || !valid_xml_chars(v) {
                return Err(err("attribute value exceeds cap or has invalid chars"));
            }
        }
        for child in &elem.children {
            nodes = nodes.saturating_add(1);
            if nodes > MAX_XML_NODES {
                return Err(err("XML node count exceeds cap"));
            }
            match child {
                XmlNode::Element(e) => stack.push((e, depth + 1)),
                XmlNode::Text(t) => {
                    if t.len() > MAX_LEAP18_BYTES || !valid_xml_chars(t) {
                        return Err(err("XML text exceeds cap or has invalid chars"));
                    }
                }
                XmlNode::CData(t) => {
                    if t.len() > MAX_LEAP18_BYTES || !valid_xml_chars(t) || t.contains("]]>") {
                        return Err(err("invalid CDATA content"));
                    }
                }
                XmlNode::Comment(t) => {
                    if t.len() > MAX_LEAP18_BYTES
                        || !valid_xml_chars(t)
                        || t.contains("--")
                        || t.ends_with('-')
                    {
                        return Err(err("invalid comment content"));
                    }
                }
                XmlNode::ProcessingInstruction { target, data } => {
                    if !valid_xml_name(target)
                        || target.eq_ignore_ascii_case("xml")
                        || data.len() > MAX_LEAP18_BYTES
                        || !valid_xml_chars(data)
                        || data.contains("?>")
                    {
                        return Err(err("invalid processing instruction"));
                    }
                }
            }
        }
    }
    Ok(nodes)
}
fn valid_xml_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_alphabetic() || c == '_' || c == ':' => {}
        _ => return false,
    }
    name.len() <= 1_024 && chars.all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
}
struct XmlParser<'a> {
    text: &'a str,
    pos: usize,
    nodes: usize,
}
impl<'a> XmlParser<'a> {
    fn err(&self, message: impl Into<String>) -> Leap18Error {
        Leap18Error::at(self.pos, message)
    }
    fn rest(&self) -> &'a str {
        &self.text[self.pos..]
    }
    fn charge(&mut self) -> Res<()> {
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > MAX_XML_NODES {
            return Err(self.err("XML node count exceeds cap"));
        }
        Ok(())
    }
    fn skip_ws(&mut self) -> usize {
        let start = self.pos;
        while self.pos < self.text.len()
            && matches!(self.text.as_bytes()[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
        self.pos - start
    }
    fn parse_name(&mut self) -> Res<String> {
        let start = self.pos;
        for ch in self.rest().chars() {
            if ch.is_alphanumeric() || matches!(ch, '_' | '-' | '.' | ':') {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
        let name = &self.text[start..self.pos];
        if !valid_xml_name(name) {
            return Err(self.err(format!("invalid XML name {name:?}")));
        }
        Ok(name.to_string())
    }
    /// Decode entity/character references in a raw chunk.
    fn decode_entities(&self, raw: &str, base: usize) -> Res<String> {
        // Literal invalid XML chars (proof18: `&#1;` was
        // refused but a literal control char parsed).
        if !valid_xml_chars(raw) {
            return Err(Leap18Error::at(base, "invalid XML character"));
        }
        if !raw.contains('&') {
            return Ok(raw.replace("\r\n", "\n").replace('\r', "\n"));
        }
        let mut out = String::with_capacity(raw.len());
        let mut rest = raw;
        let mut consumed = 0usize;
        while let Some(amp) = rest.find('&') {
            out.push_str(&rest[..amp].replace("\r\n", "\n").replace('\r', "\n"));
            let after = &rest[amp + 1..];
            let semi = after
                .find(';')
                .filter(|&s| s <= 12)
                .ok_or_else(|| Leap18Error::at(base + consumed + amp, "unterminated entity"))?;
            let entity = &after[..semi];
            let ch = match entity {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    let code = u32::from_str_radix(&entity[2..], 16).map_err(|_| {
                        Leap18Error::at(base + consumed + amp, "bad character reference")
                    })?;
                    xml_char(code)
                        .ok_or_else(|| Leap18Error::at(base + consumed + amp, "bad character"))?
                }
                _ if entity.starts_with('#') => {
                    let code: u32 = entity[1..].parse().map_err(|_| {
                        Leap18Error::at(base + consumed + amp, "bad character reference")
                    })?;
                    xml_char(code)
                        .ok_or_else(|| Leap18Error::at(base + consumed + amp, "bad character"))?
                }
                other => {
                    return Err(Leap18Error::at(
                        base + consumed + amp,
                        format!("unknown entity &{other}; (DTD entities are refused)"),
                    ))
                }
            };
            out.push(ch);
            consumed += amp + 1 + semi + 1;
            rest = &raw[consumed..];
        }
        out.push_str(&rest.replace("\r\n", "\n").replace('\r', "\n"));
        Ok(out)
    }
    fn parse_comment(&mut self) -> Res<XmlNode> {
        self.pos += 4;
        let end = self
            .rest()
            .find("-->")
            .ok_or_else(|| self.err("unterminated comment"))?;
        let body = &self.rest()[..end];
        if body.contains("--") || !valid_xml_chars(body) {
            return Err(self.err("invalid XML comment"));
        }
        let node = XmlNode::Comment(body.to_string());
        self.pos += end + 3;
        self.charge()?;
        Ok(node)
    }
    fn parse_pi(&mut self) -> Res<XmlNode> {
        self.pos += 2;
        let target = self.parse_name()?;
        self.skip_ws();
        let end = self
            .rest()
            .find("?>")
            .ok_or_else(|| self.err("unterminated processing instruction"))?;
        let raw_data = &self.rest()[..end];
        if !valid_xml_chars(raw_data) {
            return Err(self.err("invalid XML character in processing instruction"));
        }
        let data = raw_data.trim_end().to_string();
        self.pos += end + 2;
        self.charge()?;
        Ok(XmlNode::ProcessingInstruction { target, data })
    }
    fn parse_cdata(&mut self) -> Res<XmlNode> {
        self.pos += 9;
        let end = self
            .rest()
            .find("]]>")
            .ok_or_else(|| self.err("unterminated CDATA section"))?;
        if !valid_xml_chars(&self.rest()[..end]) {
            return Err(self.err("invalid XML character in CDATA"));
        }
        let body = self.rest()[..end].replace("\r\n", "\n").replace('\r', "\n");
        self.pos += end + 3;
        self.charge()?;
        Ok(XmlNode::CData(body))
    }
    fn parse_doctype(&mut self) -> Res<()> {
        // At "<!DOCTYPE". Skip it, but refuse entity
        // declarations anywhere inside (XXE / expansion).
        let start = self.pos;
        let mut depth = 0i32;
        let bytes = self.text.as_bytes();
        let mut i = self.pos;
        while i < bytes.len() {
            match bytes[i] {
                b'[' => depth += 1,
                b']' => depth -= 1,
                b'>' if depth <= 0 => {
                    let decl = &self.text[start..=i];
                    if decl.contains("<!ENTITY") {
                        return Err(Leap18Error::at(
                            start,
                            "DOCTYPE entity declarations are refused",
                        ));
                    }
                    self.pos = i + 1;
                    return Ok(());
                }
                _ => {}
            }
            i += 1;
        }
        Err(self.err("unterminated DOCTYPE"))
    }
    fn parse_element(&mut self, depth: usize) -> Res<XmlElement> {
        if depth > MAX_XML_DEPTH {
            return Err(self.err("XML nesting too deep"));
        }
        self.charge()?;
        debug_assert!(self.rest().starts_with('<'));
        self.pos += 1;
        let name = self.parse_name()?;
        let mut attributes: Vec<(String, String)> = Vec::new();
        loop {
            let had_ws = self.skip_ws() > 0;
            if self.rest().starts_with("/>") {
                self.pos += 2;
                return Ok(XmlElement {
                    name,
                    attributes,
                    children: Vec::new(),
                });
            }
            if self.rest().starts_with('>') {
                self.pos += 1;
                break;
            }
            if !had_ws {
                return Err(self.err("expected whitespace before attribute"));
            }
            if attributes.len() >= MAX_XML_ATTRS {
                return Err(self.err("too many attributes"));
            }
            let attr_name = self.parse_name()?;
            if attributes.iter().any(|(k, _)| *k == attr_name) {
                return Err(self.err(format!("duplicate attribute {attr_name:?}")));
            }
            self.skip_ws();
            if !self.rest().starts_with('=') {
                return Err(self.err("expected '=' after attribute name"));
            }
            self.pos += 1;
            self.skip_ws();
            let quote = self.rest().chars().next().unwrap_or('\0');
            if quote != '"' && quote != '\'' {
                return Err(self.err("attribute value must be quoted"));
            }
            self.pos += 1;
            let value_start = self.pos;
            let end = self
                .rest()
                .find(quote)
                .ok_or_else(|| self.err("unterminated attribute value"))?;
            let raw = &self.rest()[..end];
            if raw.contains('<') {
                return Err(self.err("'<' in attribute value"));
            }
            // Attribute-value normalization: literal whitespace
            let normalized: String = raw
                .chars()
                .map(|c| {
                    if matches!(c, '\t' | '\n' | '\r') {
                        ' '
                    } else {
                        c
                    }
                })
                .collect();
            let value = self.decode_entities(&normalized, value_start)?;
            self.pos += end + 1;
            attributes.push((attr_name, value));
        }
        let mut children = Vec::new();
        loop {
            if self.pos >= self.text.len() {
                return Err(self.err(format!("unterminated element <{name}>")));
            }
            if self.rest().starts_with("</") {
                self.pos += 2;
                let close = self.parse_name()?;
                self.skip_ws();
                if !self.rest().starts_with('>') {
                    return Err(self.err("expected '>' in close tag"));
                }
                self.pos += 1;
                if close != name {
                    return Err(self.err(format!("mismatched close tag </{close}> for <{name}>")));
                }
                return Ok(XmlElement {
                    name,
                    attributes,
                    children,
                });
            } else if self.rest().starts_with("<!--") {
                children.push(self.parse_comment()?);
            } else if self.rest().starts_with("<![CDATA[") {
                children.push(self.parse_cdata()?);
            } else if self.rest().starts_with("<?") {
                children.push(self.parse_pi()?);
            } else if self.rest().starts_with("<!") {
                return Err(self.err("unexpected markup declaration inside element"));
            } else if self.rest().starts_with('<') {
                let child = self.parse_element(depth + 1)?;
                children.push(XmlNode::Element(child));
            } else {
                let start = self.pos;
                let end = self.rest().find('<').unwrap_or(self.rest().len());
                let raw = &self.rest()[..end];
                if raw.contains("]]>") {
                    return Err(self.err("']]>' in character data"));
                }
                let text = self.decode_entities(raw, start)?;
                self.pos += end;
                if !text.is_empty() {
                    self.charge()?;
                    children.push(XmlNode::Text(text));
                }
            }
        }
    }
}
fn xml_char(code: u32) -> Option<char> {
    match code {
        0x9 | 0xA | 0xD | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF => {
            char::from_u32(code)
        }
        _ => None,
    }
}

/// Parse an XML document into its root element. Prolog,
/// comments, PIs and a DOCTYPE (without entity declarations)
pub fn parse_xml(text: &str) -> Res<XmlElement> {
    check_bytes(text)?;
    let mut p = XmlParser {
        text: text.strip_prefix('\u{feff}').unwrap_or(text),
        pos: 0,
        nodes: 0,
    };
    let mut root: Option<XmlElement> = None;
    loop {
        // Character data outside the root must be whitespace.
        if !p.rest().starts_with('<') {
            let end = p.rest().find('<').unwrap_or(p.rest().len());
            if !p.rest()[..end].trim().is_empty() {
                return Err(p.err("character data outside the root element"));
            }
            p.pos += end;
            if p.pos >= p.text.len() {
                break;
            }
            continue;
        }
        if p.rest().starts_with("<!--") {
            p.parse_comment()?;
        } else if p.rest().starts_with("<?") {
            p.parse_pi()?;
        } else if p.rest().starts_with("<!DOCTYPE") {
            if root.is_some() {
                return Err(p.err("DOCTYPE after the root element"));
            }
            p.parse_doctype()?;
        } else if p.rest().starts_with("<!") || p.rest().starts_with("</") {
            return Err(p.err("unexpected markup outside the root element"));
        } else {
            if root.is_some() {
                return Err(p.err("multiple root elements"));
            }
            root = Some(p.parse_element(1)?);
        }
        if p.pos >= p.text.len() {
            break;
        }
    }
    root.ok_or_else(|| err("no root element"))
}

/// Serialize an XML tree. With `pretty`, element-only content
/// is indented; mixed content is left untouched so text is
pub fn serialize_xml(root: &XmlElement, pretty: bool) -> Res<String> {
    // Aggregate lower-bound precheck first (proof18: many
    // individually-under-cap texts were escaped/copied
    // into a far-over-cap output before refusing).
    let mut total = 0usize;
    let mut stack: Vec<&XmlElement> = vec![root];
    while let Some(elem) = stack.pop() {
        total = total
            .saturating_add(elem.name.len().saturating_mul(2))
            .saturating_add(5);
        for (k, v) in &elem.attributes {
            total = total
                .saturating_add(k.len())
                .saturating_add(v.len())
                .saturating_add(4);
        }
        for child in &elem.children {
            match child {
                XmlNode::Element(e) => stack.push(e),
                XmlNode::Text(t) => total = total.saturating_add(t.len()),
                XmlNode::CData(t) => total = total.saturating_add(t.len()).saturating_add(12),
                XmlNode::Comment(t) => total = total.saturating_add(t.len()).saturating_add(7),
                XmlNode::ProcessingInstruction { target, data } => {
                    total = total
                        .saturating_add(target.len())
                        .saturating_add(data.len())
                        .saturating_add(5)
                }
            }
        }
        if total > MAX_LEAP18_BYTES {
            return Err(err("serialized XML exceeds cap"));
        }
    }
    validate_xml(root)?;
    let mut out = String::new();
    write_xml_element(root, pretty, 0, &mut out)?;
    if out.len() > MAX_LEAP18_BYTES {
        return Err(err("serialized XML exceeds cap"));
    }
    Ok(out)
}
fn xml_escape_text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\r', "&#13;")
}
fn xml_escape_attr(s: &str) -> String {
    xml_escape_text(s)
        .replace('"', "&quot;")
        .replace('\t', "&#9;")
        .replace('\n', "&#10;")
}
fn write_xml_element(elem: &XmlElement, pretty: bool, depth: usize, out: &mut String) -> Res<()> {
    if depth > MAX_XML_DEPTH {
        return Err(err("XML nesting too deep"));
    }
    if out.len() > MAX_LEAP18_BYTES {
        return Err(err("serialized XML exceeds cap"));
    }
    out.push('<');
    out.push_str(&elem.name);
    for (k, v) in &elem.attributes {
        if out.len().saturating_add(k.len()).saturating_add(v.len()) > MAX_LEAP18_BYTES {
            return Err(err("serialized XML exceeds cap"));
        }
        out.push_str(&format!(" {k}=\"{}\"", xml_escape_attr(v)));
    }
    if elem.children.is_empty() {
        out.push_str("/>");
        return Ok(());
    }
    out.push('>');
    let element_only = elem.children.iter().all(|c| {
        matches!(
            c,
            XmlNode::Element(_) | XmlNode::Comment(_) | XmlNode::ProcessingInstruction { .. }
        )
    });
    for child in &elem.children {
        if pretty && element_only {
            out.push('\n');
            out.push_str(&"  ".repeat(depth + 1));
        }
        match child {
            XmlNode::Element(e) => write_xml_element(e, pretty, depth + 1, out)?,
            XmlNode::Text(t) => {
                if out.len().saturating_add(t.len()) > MAX_LEAP18_BYTES {
                    return Err(err("serialized XML exceeds cap"));
                }
                out.push_str(&xml_escape_text(t))
            }
            XmlNode::CData(t) => {
                if t.contains("]]>") {
                    return Err(err("CDATA content contains ']]>'"));
                }
                out.push_str(&format!("<![CDATA[{t}]]>"));
            }
            XmlNode::Comment(t) => {
                if t.contains("--") || t.ends_with('-') {
                    return Err(err("comment content contains '--'"));
                }
                out.push_str(&format!("<!--{t}-->"));
            }
            XmlNode::ProcessingInstruction { target, data } => {
                if data.contains("?>") {
                    return Err(err("PI data contains '?>'"));
                }
                if data.is_empty() {
                    out.push_str(&format!("<?{target}?>"));
                } else {
                    out.push_str(&format!("<?{target} {data}?>"));
                }
            }
        }
    }
    if pretty && element_only {
        out.push('\n');
        out.push_str(&"  ".repeat(depth));
    }
    out.push_str(&format!("</{}>", elem.name));
    Ok(())
}

/// One XPath-lite result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum XpathHit<'a> {
    Element(&'a XmlElement),
    Attribute {
        element: &'a XmlElement,
        value: &'a str,
    },
    Text(String),
}

/// Evaluate the XPath subset: steps separated by `/` (child)
/// or `//` (descendant-or-self then child), each step a name
pub fn xpath_lite<'a>(root: &'a XmlElement, path: &str) -> Res<Vec<XpathHit<'a>>> {
    validate_xml(root)?;
    if path.len() > 8_192 || path.trim().is_empty() {
        return Err(err("bad XPath expression"));
    }
    let (steps, terminal) = parse_xpath(path)?;
    let mut current: Vec<&XmlElement> = vec![root];
    for (i, step) in steps.iter().enumerate() {
        let mut next: Vec<&XmlElement> = Vec::new();
        // Dedup parents by identity before applying
        // predicates (proof18: repeated `//a` steps
        // rescanned overlapping subtrees per current
        // element). Predicates are per-parent, so dedup
        // preserves their semantics.
        let parents: Vec<&XmlElement> = if step.descendant {
            descendants_or_self_many(&current)
        } else {
            current.clone()
        };
        {
            for parent in parents {
                // No predicates and no first-step special
                // cases: collect directly, no per-parent
                // allocation (proof18).
                if i > 0 && step.predicates.is_empty() {
                    for child in &parent.children {
                        if let XmlNode::Element(e) = child {
                            if step.matches_name(&e.name) {
                                next.push(e);
                            }
                        }
                    }
                    continue;
                }
                let mut matched: Vec<&XmlElement> = Vec::new();
                if i == 0 && !step.anchored {
                    if step.matches_name(&parent.name)
                        && (!step.descendant || std::ptr::eq(parent, root))
                    {
                        matched.push(parent);
                    }
                }
                for child in &parent.children {
                    if let XmlNode::Element(e) = child {
                        if step.matches_name(&e.name) {
                            matched.push(e);
                        }
                    }
                }
                if i == 0 && step.anchored {
                    matched.retain(|e| std::ptr::eq(*e, root));
                    if matched.is_empty() && step.matches_name(&root.name) {
                        matched.push(root);
                    }
                }
                apply_predicates(&mut matched, step);
                next.extend(matched);
            }
        }
        let mut seen: PtrSet = PtrSet::default();
        next.retain(|e| seen.insert(*e as *const XmlElement));
        if next.len() > MAX_XML_NODES {
            return Err(err("result exceeds cap"));
        }
        current = next;
        if current.is_empty() {
            break;
        }
    }
    // A descendant terminal (//@id, //text()) applies to
    // descendants-or-self of the current set (proof17: the
    // flag was dropped, so //@id silently returned nothing).
    let expand = |current: Vec<&'a XmlElement>, descendant: bool| -> Vec<&'a XmlElement> {
        if !descendant {
            return current;
        }
        descendants_or_self_many(&current)
    };
    Ok(match terminal {
        None => current.into_iter().map(XpathHit::Element).collect(),
        Some(XpathTerminal::Attribute(name, descendant)) => expand(current, descendant)
            .into_iter()
            .filter_map(|e| {
                e.attr(&name)
                    .map(|value| XpathHit::Attribute { element: e, value })
            })
            .collect(),
        Some(XpathTerminal::Text(true)) => {
            // //text() is descendant text nodes, not the
            // aggregated text of every descendant element.
            let mut hits = Vec::new();
            for elem in expand(current, true) {
                for child in &elem.children {
                    if let XmlNode::Text(t) | XmlNode::CData(t) = child {
                        hits.push(XpathHit::Text(t.clone()));
                    }
                }
            }
            hits
        }
        Some(XpathTerminal::Text(false)) => current
            .into_iter()
            .map(|e| XpathHit::Text(e.text()))
            .collect(),
    })
}
/// Fast hasher for element-pointer sets: SipHash over
/// pointers dominated repeated descendant steps in debug
/// builds (proof18).
#[derive(Default)]
struct PtrHasher(u64);
impl std::hash::Hasher for PtrHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 ^ b as u64).wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    fn write_usize(&mut self, n: usize) {
        self.0 = (n as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 16;
    }
}
type PtrSet = HashSet<*const XmlElement, std::hash::BuildHasherDefault<PtrHasher>>;

/// Descendants-or-self of every element in `roots`,
/// deduped by identity, without re-traversing subtrees
/// already covered by an earlier root (proof18: repeated
/// `//a` steps rescanned overlapping subtrees).
fn descendants_or_self_many<'a>(roots: &[&'a XmlElement]) -> Vec<&'a XmlElement> {
    let mut out = Vec::new();
    let mut seen: PtrSet = PtrSet::default();
    let mut stack: Vec<&XmlElement> = Vec::new();
    for root in roots {
        if seen.contains(&(*root as *const XmlElement)) {
            continue;
        }
        stack.push(root);
        while let Some(elem) = stack.pop() {
            if !seen.insert(elem as *const XmlElement) {
                continue;
            }
            out.push(elem);
            for child in elem.children.iter().rev() {
                if let XmlNode::Element(e) = child {
                    stack.push(e);
                }
            }
        }
    }
    out
}
#[derive(Debug)]
enum XpathTerminal {
    Attribute(String, bool),
    Text(bool),
}
#[derive(Debug)]
struct XpathStep {
    name: String,
    descendant: bool,
    anchored: bool,
    predicates: Vec<XpathPredicate>,
}
impl XpathStep {
    fn matches_name(&self, name: &str) -> bool {
        self.name == "*" || self.name == name
    }
}
#[derive(Debug)]
enum XpathPredicate {
    Position(usize),
    HasAttr(String),
    AttrEq(String, String),
}
fn apply_predicates(matched: &mut Vec<&XmlElement>, step: &XpathStep) {
    for pred in &step.predicates {
        match pred {
            XpathPredicate::Position(n) => {
                let picked = matched.get(n.wrapping_sub(1)).copied();
                matched.clear();
                if let Some(e) = picked {
                    matched.push(e);
                }
            }
            XpathPredicate::HasAttr(name) => matched.retain(|e| e.attr(name).is_some()),
            XpathPredicate::AttrEq(name, value) => {
                matched.retain(|e| e.attr(name) == Some(value.as_str()))
            }
        }
    }
}
fn parse_xpath(path: &str) -> Res<(Vec<XpathStep>, Option<XpathTerminal>)> {
    let mut steps = Vec::new();
    let mut rest = path.trim();
    let mut anchored = false;
    let mut descendant_next = false;
    if let Some(r) = rest.strip_prefix("//") {
        descendant_next = true;
        rest = r;
    } else if let Some(r) = rest.strip_prefix('/') {
        anchored = true;
        rest = r;
    }
    if rest.is_empty() {
        return Err(err("empty XPath"));
    }
    let mut raw_steps: Vec<(bool, String)> = Vec::new();
    let bytes = rest.as_bytes();
    let (mut depth, mut quote) = (0i32, 0u8);
    let mut start = 0usize;
    let mut i = 0usize;
    let mut pending_descendant = descendant_next;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' | b'"' => {
                if quote == 0 {
                    quote = bytes[i];
                } else if quote == bytes[i] {
                    quote = 0;
                }
            }
            b'[' if quote == 0 => depth += 1,
            b']' if quote == 0 => depth -= 1,
            b'/' if quote == 0 && depth == 0 => {
                raw_steps.push((pending_descendant, rest[start..i].to_string()));
                if i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    pending_descendant = true;
                    i += 1;
                } else {
                    pending_descendant = false;
                }
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    raw_steps.push((pending_descendant, rest[start..].to_string()));
    if raw_steps.len() > 64 {
        return Err(err("XPath has too many steps"));
    }
    let mut terminal = None;
    for (idx, (descendant, raw)) in raw_steps.iter().enumerate() {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(err("empty XPath step"));
        }
        let is_last = idx + 1 == raw_steps.len();
        if let Some(attr) = raw.strip_prefix('@') {
            if !is_last || !valid_xml_name(attr) {
                return Err(err("bad @attribute step"));
            }
            terminal = Some(XpathTerminal::Attribute(attr.to_string(), *descendant));
            continue;
        }
        if raw == "text()" {
            if !is_last {
                return Err(err("text() must be the final step"));
            }
            terminal = Some(XpathTerminal::Text(*descendant));
            continue;
        }
        let (name, preds_raw) = match raw.find('[') {
            Some(p) => (&raw[..p], &raw[p..]),
            None => (raw, ""),
        };
        if name != "*" && !valid_xml_name(name) {
            return Err(err(format!("bad XPath step {raw:?}")));
        }
        let mut predicates = Vec::new();
        let mut preds = preds_raw;
        while !preds.is_empty() {
            if !preds.starts_with('[') {
                return Err(err("bad XPath predicate"));
            }
            let close =
                find_predicate_close(preds).ok_or_else(|| err("unterminated XPath predicate"))?;
            predicates.push(parse_predicate(&preds[1..close])?);
            if predicates.len() > 16 {
                return Err(err("too many XPath predicates"));
            }
            preds = &preds[close + 1..];
        }
        steps.push(XpathStep {
            name: name.to_string(),
            descendant: *descendant,
            anchored: anchored && idx == 0,
            predicates,
        });
    }
    Ok((steps, terminal))
}
fn find_predicate_close(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut quote = 0u8;
    for (i, &b) in bytes.iter().enumerate().skip(1) {
        match b {
            b'\'' | b'"' => {
                if quote == 0 {
                    quote = b;
                } else if quote == b {
                    quote = 0;
                }
            }
            b']' if quote == 0 => return Some(i),
            _ => {}
        }
    }
    None
}
fn parse_predicate(raw: &str) -> Res<XpathPredicate> {
    let raw = raw.trim();
    if let Ok(n) = raw.parse::<usize>() {
        if n == 0 {
            return Err(err("XPath positions are 1-based"));
        }
        return Ok(XpathPredicate::Position(n));
    }
    let (lhs, value) = match raw.split_once('=') {
        Some((l, v)) => (l.trim(), Some(unquote_xpath(v.trim())?)),
        None => (raw, None),
    };
    if let Some(attr) = lhs.strip_prefix('@') {
        if !valid_xml_name(attr) {
            return Err(err("bad attribute in predicate"));
        }
        return Ok(match value {
            Some(v) => XpathPredicate::AttrEq(attr.to_string(), v),
            None => XpathPredicate::HasAttr(attr.to_string()),
        });
    }
    Err(err(format!("unsupported predicate [{raw}]")))
}
fn unquote_xpath(v: &str) -> Res<String> {
    let bytes = v.as_bytes();
    if bytes.len() >= 2
        && (bytes[0] == b'\'' || bytes[0] == b'"')
        && bytes[bytes.len() - 1] == bytes[0]
    {
        Ok(v[1..v.len() - 1].to_string())
    } else {
        Err(err("predicate value must be quoted"))
    }
}

// =====================================================================
// 5. Civil date/time
// =====================================================================
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CivilDate {
    pub year: i32,
    pub month: u32,
    pub day: u32,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CivilTime {
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub nanos: u32,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CivilDateTime {
    pub date: CivilDate,
    pub time: CivilTime,
    /// Fixed UTC offset in minutes; `None` = naive/local as
    pub offset_minutes: Option<i32>,
}

pub fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

pub fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}
impl CivilDate {
    pub fn new(year: i32, month: u32, day: u32) -> Option<Self> {
        let date = CivilDate { year, month, day };
        date.is_valid().then_some(date)
    }
    pub fn is_valid(&self) -> bool {
        (-9999..=9999).contains(&self.year)
            && (1..=12).contains(&self.month)
            && self.day >= 1
            && self.day <= days_in_month(self.year, self.month)
    }
    /// Days since 1970-01-01 (Howard Hinnant's algorithm).
    pub fn days_from_epoch(&self) -> i64 {
        let y = if self.month <= 2 {
            self.year as i64 - 1
        } else {
            self.year as i64
        };
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = y - era * 400;
        // i64 month arithmetic (proof18: forged
        // month = u32::MAX overflowed `month + 9`).
        let mp = (self.month as i64 + 9) % 12;
        let doy = (153 * mp + 2) / 5 + self.day as i64 - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }
    pub fn from_days_from_epoch(days: i64) -> Option<Self> {
        let z = days.checked_add(719_468)?;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
        let year = if month <= 2 { y + 1 } else { y };
        CivilDate::new(i32::try_from(year).ok()?, month, day)
    }
    /// 0 = Monday … 6 = Sunday.
    pub fn weekday(&self) -> u32 {
        // 1970-01-01 was a Thursday (=3 with Monday=0).
        (self.days_from_epoch() + 3).rem_euclid(7) as u32
    }
    pub fn day_of_year(&self) -> u32 {
        let jan1 = CivilDate {
            year: self.year,
            month: 1,
            day: 1,
        };
        (self.days_from_epoch() - jan1.days_from_epoch() + 1) as u32
    }
    /// ISO 8601 week date: (week-year, week 1..=53, weekday 1=Mon..7=Sun).
    pub fn iso_week_date(&self) -> (i32, u32, u32) {
        let weekday = self.weekday() + 1;
        let thursday = self.add_days(4 - weekday as i64).unwrap_or(*self);
        let week_year = thursday.year;
        let jan4 = CivilDate {
            year: week_year,
            month: 1,
            day: 4,
        };
        let first_thursday = jan4
            .add_days(4 - (jan4.weekday() + 1) as i64)
            .unwrap_or(jan4);
        let week = ((thursday.days_from_epoch() - first_thursday.days_from_epoch()) / 7 + 1) as u32;
        (week_year, week, weekday)
    }
    pub fn add_days(&self, days: i64) -> Option<Self> {
        if !self.is_valid() {
            return None;
        }
        CivilDate::from_days_from_epoch(self.days_from_epoch().checked_add(days)?)
    }
    /// Add months, clamping the day to the target month
    /// (Jan 31 + 1 month = Feb 28/29).
    pub fn add_months(&self, months: i64) -> Option<Self> {
        if !self.is_valid() {
            return None;
        }
        let total = (self.year as i64)
            .checked_mul(12)?
            .checked_add(self.month as i64 - 1)?
            .checked_add(months)?;
        let year = i32::try_from(total.div_euclid(12)).ok()?;
        let month = (total.rem_euclid(12) + 1) as u32;
        let day = self.day.min(days_in_month(year, month));
        CivilDate::new(year, month, day)
    }
    /// `self - other` in days.
    pub fn diff_days(&self, other: CivilDate) -> Option<i64> {
        if !self.is_valid() || !other.is_valid() {
            return None;
        }
        Some(self.days_from_epoch() - other.days_from_epoch())
    }
}
impl fmt::Display for CivilDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.year < 0 {
            write!(
                f,
                "-{:04}-{:02}-{:02}",
                -(self.year as i64),
                self.month,
                self.day
            )
        } else {
            write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
        }
    }
}
impl CivilTime {
    pub fn is_valid(&self) -> bool {
        self.hour < 24 && self.minute < 60 && self.second <= 60 && self.nanos < 1_000_000_000
    }
    fn seconds_of_day(&self) -> i64 {
        self.hour as i64 * 3600 + self.minute as i64 * 60 + self.second.min(59) as i64
    }
}
impl fmt::Display for CivilTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02}:{:02}:{:02}", self.hour, self.minute, self.second)?;
        if self.nanos > 0 {
            let frac = format!("{:09}", self.nanos);
            write!(f, ".{}", frac.trim_end_matches('0'))?;
        }
        Ok(())
    }
}
impl CivilDateTime {
    pub fn is_valid(&self) -> bool {
        self.date.is_valid()
            && self.time.is_valid()
            && self
                .offset_minutes
                .is_none_or(|o| (-14 * 60..=14 * 60).contains(&o))
    }
    /// Unix seconds, treating a naive value as UTC (stated,
    /// not hidden). Leap second 60 clamps to 59.
    pub fn unix_seconds(&self) -> Option<i64> {
        if !self.is_valid() {
            return None;
        }
        let local = self
            .date
            .days_from_epoch()
            .checked_mul(86_400)?
            .checked_add(self.time.seconds_of_day())?;
        Some(local - self.offset_minutes.unwrap_or(0) as i64 * 60)
    }
    pub fn from_unix_seconds(seconds: i64, offset_minutes: Option<i32>) -> Option<Self> {
        let offset = offset_minutes.unwrap_or(0);
        if !(-14 * 60..=14 * 60).contains(&offset) {
            return None;
        }
        let local = seconds.checked_add(offset as i64 * 60)?;
        let days = local.div_euclid(86_400);
        let secs = local.rem_euclid(86_400);
        Some(CivilDateTime {
            date: CivilDate::from_days_from_epoch(days)?,
            time: CivilTime {
                hour: (secs / 3600) as u32,
                minute: ((secs % 3600) / 60) as u32,
                second: (secs % 60) as u32,
                nanos: 0,
            },
            offset_minutes,
        })
    }
    /// The same instant expressed at another fixed offset.
    pub fn add_duration(&self, duration: Duration) -> Option<Self> {
        return add_duration_to(*self, duration);
    }
    fn add_exact(&self, duration: Duration) -> Option<Self> {
        if !self.is_valid() || !duration.is_valid() {
            return None;
        }
        let total_nanos =
            (self.time.nanos as i64).checked_add(duration.nanos as i64 * duration.sign())?;
        let carry = total_nanos.div_euclid(1_000_000_000);
        let nanos = total_nanos.rem_euclid(1_000_000_000) as u32;
        let unix = self
            .unix_seconds()?
            .checked_add(duration.seconds.checked_mul(duration.sign())?)?
            .checked_add(carry)?;
        let mut out = CivilDateTime::from_unix_seconds(unix, self.offset_minutes)?;
        out.time.nanos = nanos;
        Some(out)
    }
}
impl fmt::Display for CivilDateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}T{}", self.date, self.time)?;
        match self.offset_minutes {
            None => Ok(()),
            Some(0) => write!(f, "Z"),
            Some(o) => {
                let sign = if o < 0 { '-' } else { '+' };
                let a = (o as i64).abs();
                write!(f, "{sign}{:02}:{:02}", a / 60, a % 60)
            }
        }
    }
}
fn fixed_digits(s: &str, n: usize) -> Option<u32> {
    if s.len() != n || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Parse `YYYY-MM-DD` (also basic `YYYYMMDD`).
pub fn parse_date(s: &str) -> Option<CivilDate> {
    let s = s.trim();
    if s.len() == 8 && s.bytes().all(|b| b.is_ascii_digit()) {
        return CivilDate::new(
            fixed_digits(&s[0..4], 4)? as i32,
            fixed_digits(&s[4..6], 2)?,
            fixed_digits(&s[6..8], 2)?,
        );
    }
    let mut parts = s.split('-');
    let year_s = parts.next()?;
    if year_s.len() != 4 {
        return None;
    }
    let date = CivilDate::new(
        fixed_digits(year_s, 4)? as i32,
        fixed_digits(parts.next()?, 2)?,
        fixed_digits(parts.next()?, 2)?,
    )?;
    if parts.next().is_some() {
        return None;
    }
    Some(date)
}

/// Parse `HH:MM[:SS[.fraction]]` (also basic `HHMMSS`).
pub fn parse_time(s: &str) -> Option<CivilTime> {
    let s = s.trim();
    if (s.len() == 6 || s.len() == 4) && s.bytes().all(|b| b.is_ascii_digit()) {
        let time = CivilTime {
            hour: fixed_digits(&s[0..2], 2)?,
            minute: fixed_digits(&s[2..4], 2)?,
            second: if s.len() == 6 {
                fixed_digits(&s[4..6], 2)?
            } else {
                0
            },
            nanos: 0,
        };
        return time.is_valid().then_some(time);
    }
    let (main, frac) = match s.split_once('.') {
        Some((m, f)) => (m, Some(f)),
        None => (s, None),
    };
    let mut parts = main.split(':');
    let hour = fixed_digits(parts.next()?, 2)?;
    let minute = fixed_digits(parts.next()?, 2)?;
    let second = match parts.next() {
        Some(sec) => fixed_digits(sec, 2)?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    let nanos = match frac {
        None => 0,
        Some(f) => {
            if f.is_empty() || f.len() > 9 || !f.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let mut padded = f.to_string();
            while padded.len() < 9 {
                padded.push('0');
            }
            padded.parse().ok()?
        }
    };
    let time = CivilTime {
        hour,
        minute,
        second,
        nanos,
    };
    time.is_valid().then_some(time)
}

/// Parse an RFC 3339 / ISO 8601 datetime: date, `T` or space,
/// time, optional `Z` or `±HH:MM` / `±HHMM` offset. A bare
pub fn parse_datetime(s: &str) -> Option<CivilDateTime> {
    let s = s.trim();
    if let Some(date) = parse_date(s) {
        return Some(CivilDateTime {
            date,
            time: CivilTime {
                hour: 0,
                minute: 0,
                second: 0,
                nanos: 0,
            },
            offset_minutes: None,
        });
    }
    let split = s.find(['T', 't', ' '])?;
    let date = parse_date(&s[..split])?;
    let rest = &s[split + 1..];
    if rest.is_empty() {
        return None;
    }
    let (time_part, offset) = if let Some(t) = rest.strip_suffix(['Z', 'z']) {
        (t, Some(0))
    } else if let Some(idx) = rest.rfind(['+', '-']) {
        if idx == 0 {
            return None;
        }
        let sign = if rest.as_bytes()[idx] == b'-' { -1 } else { 1 };
        let off = &rest[idx + 1..];
        let (oh, om) = if let Some((h, m)) = off.split_once(':') {
            (fixed_digits(h, 2)?, fixed_digits(m, 2)?)
        } else if off.len() == 4 {
            (fixed_digits(&off[0..2], 2)?, fixed_digits(&off[2..4], 2)?)
        } else if off.len() == 2 {
            (fixed_digits(off, 2)?, 0)
        } else {
            return None;
        };
        if oh > 14 || om >= 60 || (oh == 14 && om > 0) {
            return None;
        }
        (&rest[..idx], Some(sign * (oh as i32 * 60 + om as i32)))
    } else {
        (rest, None)
    };
    let dt = CivilDateTime {
        date,
        time: parse_time(time_part)?,
        offset_minutes: offset,
    };
    dt.is_valid().then_some(dt)
}

/// Normalize a TOML datetime token to RFC 3339-ish text, or
/// None when the token is not a valid datetime/date/time.
fn normalize_toml_datetime(raw: &str) -> Option<String> {
    if let Some(date) = parse_date(raw) {
        if raw.contains('-') {
            return Some(date.to_string());
        }
        return None;
    }
    if raw.contains(':') && !raw.contains(['T', 't', ' ']) {
        let time = parse_time(raw)?;
        if raw.matches(':').count() != 2 {
            return None;
        }
        return Some(time.to_string());
    }
    if raw.contains(['T', 't', ' ']) {
        let dt = parse_datetime(raw)?;
        if dt.time.second == 0 && !raw.contains(':') {
            return None;
        }
        let time_part = raw.split(['T', 't', ' ']).nth(1)?;
        if time_part.matches(':').count() < 2 {
            return None;
        }
        return Some(dt.to_string());
    }
    None
}

/// An ISO 8601 duration. Calendar units (years/months) are
/// kept separate from exact seconds because a month is not a
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Duration {
    pub negative: bool,
    pub years: i64,
    pub months: i64,
    pub weeks: i64,
    pub days: i64,
    pub seconds: i64,
    pub nanos: u32,
}
impl Duration {
    pub fn is_valid(&self) -> bool {
        self.years >= 0
            && self.months >= 0
            && self.weeks >= 0
            && self.days >= 0
            && self.seconds >= 0
            && self.nanos < 1_000_000_000
            && self.years <= 100_000
            && self.months <= 1_200_000
            && self.weeks <= 5_200_000
            && self.days <= 36_500_000
            && self.seconds <= 3_153_600_000_000
    }
    fn sign(&self) -> i64 {
        if self.negative {
            -1
        } else {
            1
        }
    }
}

/// Parse an ISO 8601 duration: `[-]P[nY][nM][nW][nD][T[nH][nM][n[.f]S]]`.
/// A fractional part is accepted only on seconds (the smallest
pub fn parse_duration(s: &str) -> Option<Duration> {
    let s = s.trim();
    let (negative, rest) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let body = rest.strip_prefix('P')?;
    if body.is_empty() {
        return None;
    }
    let (date_part, time_part) = match body.split_once('T') {
        Some((d, t)) => (d, Some(t)),
        None => (body, None),
    };
    let mut dur = Duration {
        negative,
        years: 0,
        months: 0,
        weeks: 0,
        days: 0,
        seconds: 0,
        nanos: 0,
    };
    let mut any = false;
    let mut rest = date_part;
    for (unit, slot) in [
        ('Y', &mut dur.years),
        ('M', &mut dur.months),
        ('W', &mut dur.weeks),
        ('D', &mut dur.days),
    ] {
        if let Some((value, after)) = take_duration_field(rest, unit)? {
            *slot = value;
            rest = after;
            any = true;
        }
    }
    if !rest.is_empty() {
        return None;
    }
    if let Some(mut rest) = time_part {
        if rest.is_empty() {
            return None;
        }
        let mut hours = 0i64;
        let mut minutes = 0i64;
        if let Some((v, after)) = take_duration_field(rest, 'H')? {
            hours = v;
            rest = after;
            any = true;
        }
        if let Some((v, after)) = take_duration_field(rest, 'M')? {
            minutes = v;
            rest = after;
            any = true;
        }
        if !rest.is_empty() {
            let sec = rest.strip_suffix('S')?;
            let (whole, frac) = match sec.split_once('.') {
                Some((w, f)) => (w, Some(f)),
                None => (sec, None),
            };
            if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let secs: i64 = whole.parse().ok()?;
            if let Some(f) = frac {
                if f.is_empty() || f.len() > 9 || !f.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                let mut padded = f.to_string();
                while padded.len() < 9 {
                    padded.push('0');
                }
                dur.nanos = padded.parse().ok()?;
            }
            dur.seconds = secs;
            any = true;
        }
        dur.seconds = hours
            .checked_mul(3600)?
            .checked_add(minutes.checked_mul(60)?)?
            .checked_add(dur.seconds)?;
    }
    (any && dur.is_valid()).then_some(dur)
}
fn take_duration_field<'a>(rest: &'a str, unit: char) -> Option<Option<(i64, &'a str)>> {
    let digits: usize = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 {
        return Some(None);
    }
    if rest[digits..].starts_with(unit) {
        let value: i64 = rest[..digits].parse().ok()?;
        Some(Some((value, &rest[digits + 1..])))
    } else {
        Some(None)
    }
}

/// Add a duration: calendar units first (with day clamping),
/// then exact time. `None` on overflow/invalid input.
pub fn add_duration_to(dt: CivilDateTime, duration: Duration) -> Option<CivilDateTime> {
    if !dt.is_valid() || !duration.is_valid() {
        return None;
    }
    let sign = duration.sign();
    let months = duration
        .years
        .checked_mul(12)?
        .checked_add(duration.months)?
        .checked_mul(sign)?;
    let date = dt.date.add_months(months)?;
    let days = duration
        .weeks
        .checked_mul(7)?
        .checked_add(duration.days)?
        .checked_mul(sign)?;
    let date = date.add_days(days)?;
    CivilDateTime { date, ..dt }.add_exact(Duration {
        negative: duration.negative,
        years: 0,
        months: 0,
        weeks: 0,
        days: 0,
        seconds: duration.seconds,
        nanos: duration.nanos,
    })
}

// =====================================================================
// 4. iCalendar / vCard (RFC 5545 / 6350 content lines)
// =====================================================================

pub const MAX_CONTENT_LINES: usize = 50_000;
pub const MAX_COMPONENT_DEPTH: usize = 16;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentLine {
    pub name: String,
    pub params: Vec<(String, Vec<String>)>,
    /// Raw value as written (use [`ContentLine::text`] for
    pub value: String,
}
impl ContentLine {
    pub fn param(&self, name: &str) -> Option<&[String]> {
        self.params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }
    pub fn text(&self) -> String {
        text_unescape(&self.value)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Component {
    pub name: String,
    pub properties: Vec<ContentLine>,
    pub children: Vec<Component>,
}
impl Component {
    pub fn get(&self, name: &str) -> Option<&ContentLine> {
        self.properties
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
    }
    pub fn text(&self, name: &str) -> Option<String> {
        self.get(name).map(|p| p.text())
    }
}

/// Unescape a TEXT value (`\\`, `\;`, `\,`, `\n`/`\N`).
pub fn text_unescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') | Some('N') => out.push('\n'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Escape a string as a TEXT value.
pub fn text_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\;"),
            ',' => out.push_str("\\,"),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            ch => out.push(ch),
        }
    }
    out
}
fn valid_content_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}
fn unfold_lines(text: &str) -> Res<Vec<String>> {
    let mut lines: Vec<String> = Vec::new();
    for raw in text.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.starts_with([' ', '\t']) {
            match lines.last_mut() {
                Some(prev) => prev.push_str(&line[1..]),
                None => return Err(err("continuation line with no predecessor")),
            }
        } else if !line.is_empty() {
            lines.push(line.to_string());
        }
        if lines.len() > MAX_CONTENT_LINES {
            return Err(err("too many content lines"));
        }
        if lines.last().is_some_and(|l| l.len() > MAX_LEAP18_BYTES) {
            return Err(err("content line exceeds cap"));
        }
    }
    Ok(lines)
}

/// Split on `sep` outside double quotes.
fn split_unquoted(s: &str, sep: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in s.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                cur.push(ch);
            }
            c if c == sep && !in_quotes => {
                parts.push(std::mem::take(&mut cur));
            }
            c => cur.push(c),
        }
    }
    parts.push(cur);
    parts
}
fn parse_content_line(line: &str) -> Res<ContentLine> {
    let bytes = line.as_bytes();
    let mut in_quotes = false;
    let mut colon = None;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'"' => in_quotes = !in_quotes,
            b':' if !in_quotes => {
                colon = Some(i);
                break;
            }
            _ => {}
        }
    }
    let colon = colon.ok_or_else(|| err(format!("content line has no ':': {line:?}")))?;
    let (left, value) = (&line[..colon], &line[colon + 1..]);
    let mut segments = split_unquoted(left, ';').into_iter();
    let name = segments
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_uppercase();
    if !valid_content_name(&name) {
        return Err(err(format!("bad property name {name:?}")));
    }
    let mut params = Vec::new();
    for segment in segments {
        let (pname, pvalues) = segment
            .split_once('=')
            .ok_or_else(|| err(format!("bad parameter {segment:?}")))?;
        let pname = pname.trim().to_ascii_uppercase();
        if !valid_content_name(&pname) {
            return Err(err(format!("bad parameter name {pname:?}")));
        }
        let values: Vec<String> = split_unquoted(pvalues, ',')
            .into_iter()
            .map(|v| {
                let v = v.trim();
                v.strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(v)
                    .to_string()
            })
            .collect();
        if params.len() >= 64 {
            return Err(err("too many parameters"));
        }
        params.push((pname, values));
    }
    Ok(ContentLine {
        name,
        params,
        value: value.to_string(),
    })
}

/// Parse BEGIN/END component trees. When `root_name` is set,
/// every top-level component must have that name.
pub fn parse_components(text: &str, root_name: Option<&str>) -> Res<Vec<Component>> {
    check_bytes(text)?;
    let mut roots: Vec<Component> = Vec::new();
    let mut stack: Vec<Component> = Vec::new();
    let mut total = 0usize;
    for line in unfold_lines(text)? {
        let parsed = parse_content_line(&line)?;
        total += 1;
        match parsed.name.as_str() {
            "BEGIN" => {
                let name = parsed.value.trim().to_ascii_uppercase();
                if !valid_content_name(&name) {
                    return Err(err(format!("bad component name {name:?}")));
                }
                if stack.len() >= MAX_COMPONENT_DEPTH {
                    return Err(err("component nesting too deep"));
                }
                stack.push(Component {
                    name,
                    properties: Vec::new(),
                    children: Vec::new(),
                });
            }
            "END" => {
                let name = parsed.value.trim().to_ascii_uppercase();
                let done = stack.pop().ok_or_else(|| err("END without BEGIN"))?;
                if done.name != name {
                    return Err(err(format!("END:{name} closes BEGIN:{}", done.name)));
                }
                match stack.last_mut() {
                    Some(parent) => parent.children.push(done),
                    None => {
                        if let Some(want) = root_name {
                            if !done.name.eq_ignore_ascii_case(want) {
                                return Err(err(format!(
                                    "expected {want} component, found {}",
                                    done.name
                                )));
                            }
                        }
                        roots.push(done);
                    }
                }
            }
            _ => match stack.last_mut() {
                Some(current) => current.properties.push(parsed),
                None => {
                    return Err(err(format!(
                        "property {} outside any component",
                        parsed.name
                    )))
                }
            },
        }
        if total > MAX_CONTENT_LINES {
            return Err(err("too many content lines"));
        }
    }
    if !stack.is_empty() {
        return Err(err("unterminated component"));
    }
    if roots.is_empty() {
        return Err(err("no components found"));
    }
    Ok(roots)
}

/// Parse an iCalendar stream (one or more VCALENDARs).
pub fn parse_icalendar(text: &str) -> Res<Vec<Component>> {
    parse_components(text, Some("VCALENDAR"))
}

/// Parse a vCard stream (one or more VCARDs).
pub fn parse_vcards(text: &str) -> Res<Vec<Component>> {
    parse_components(text, Some("VCARD"))
}

/// Validate a (possibly forged) component tree iteratively.
pub fn validate_component(root: &Component) -> Res<usize> {
    let mut count = 0usize;
    let mut stack: Vec<(&Component, usize)> = vec![(root, 1)];
    while let Some((comp, depth)) = stack.pop() {
        if depth > MAX_COMPONENT_DEPTH || !valid_content_name(&comp.name) {
            return Err(err("invalid component"));
        }
        count = count.saturating_add(1 + comp.properties.len());
        if count > MAX_CONTENT_LINES {
            return Err(err("component tree exceeds cap"));
        }
        for prop in &comp.properties {
            if !valid_content_name(&prop.name)
                || prop.value.len() > MAX_LEAP18_BYTES
                || prop.params.len() > 64
                || prop
                    .params
                    .iter()
                    .any(|(k, vs)| !valid_content_name(k) || vs.len() > 256)
            {
                return Err(err("invalid property"));
            }
        }
        stack.extend(comp.children.iter().map(|c| (c, depth + 1)));
    }
    Ok(count)
}

/// Serialize components with CRLF line endings and folding at
/// 75 octets (never splitting a UTF-8 scalar). Values are
pub fn serialize_components(components: &[Component]) -> Res<String> {
    let mut out = String::new();
    for comp in components {
        validate_component(comp)?;
        write_component(comp, &mut out, 0)?;
    }
    if out.len() > MAX_LEAP18_BYTES {
        return Err(err("serialized output exceeds cap"));
    }
    Ok(out)
}
fn write_component(comp: &Component, out: &mut String, depth: usize) -> Res<()> {
    if depth > MAX_COMPONENT_DEPTH {
        return Err(err("component nesting too deep"));
    }
    push_folded(out, &format!("BEGIN:{}", comp.name.to_ascii_uppercase()));
    for prop in &comp.properties {
        let mut line = prop.name.to_ascii_uppercase();
        for (pname, values) in &prop.params {
            line.push(';');
            line.push_str(&pname.to_ascii_uppercase());
            line.push('=');
            let rendered: Vec<String> = values
                .iter()
                .map(|v| {
                    if v.contains([':', ';', ',']) {
                        format!("\"{}\"", v.replace('"', "'"))
                    } else {
                        v.clone()
                    }
                })
                .collect();
            line.push_str(&rendered.join(","));
        }
        line.push(':');
        line.push_str(&prop.value);
        if line.contains(['\n', '\r']) {
            return Err(err(
                "property value contains a raw newline; escape it as \\n",
            ));
        }
        push_folded(out, &line);
        if out.len() > MAX_LEAP18_BYTES {
            return Err(err("serialized output exceeds cap"));
        }
    }
    for child in &comp.children {
        write_component(child, out, depth + 1)?;
    }
    push_folded(out, &format!("END:{}", comp.name.to_ascii_uppercase()));
    Ok(())
}
fn push_folded(out: &mut String, line: &str) {
    let mut rest = line;
    let mut first = true;
    loop {
        let budget = if first { 75 } else { 74 };
        if rest.len() <= budget {
            if !first {
                out.push(' ');
            }
            out.push_str(rest);
            out.push_str("\r\n");
            return;
        }
        let mut cut = budget;
        while !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        if !first {
            out.push(' ');
        }
        out.push_str(&rest[..cut]);
        out.push_str("\r\n");
        rest = &rest[cut..];
        first = false;
    }
}

/// Parse an iCalendar DATE / DATE-TIME property value
/// (`20261219`, `20261219T120000`, `...Z`).
pub fn parse_ical_datetime(value: &str) -> Option<CivilDateTime> {
    let value = value.trim();
    if let Some(date) = parse_date(value) {
        return Some(CivilDateTime {
            date,
            time: CivilTime {
                hour: 0,
                minute: 0,
                second: 0,
                nanos: 0,
            },
            offset_minutes: None,
        });
    }
    let (main, offset) = match value.strip_suffix('Z') {
        Some(m) => (m, Some(0)),
        None => (value, None),
    };
    let (date_part, time_part) = main.split_once('T')?;
    let dt = CivilDateTime {
        date: parse_date(date_part)?,
        time: parse_time(time_part)?,
        offset_minutes: offset,
    };
    dt.is_valid().then_some(dt)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RRuleFreq {
    Daily,
    Weekly,
    Monthly,
    Yearly,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RRule {
    pub freq: RRuleFreq,
    pub interval: u32,
    pub count: Option<u32>,
    pub until: Option<CivilDateTime>,
    /// (ordinal, weekday Mon=0): ordinal only meaningful for
    pub byday: Vec<(Option<i32>, u32)>,
    pub bymonthday: Vec<i32>,
    pub bymonth: Vec<u32>,
}
fn weekday_from_code(code: &str) -> Option<u32> {
    Some(match code {
        "MO" => 0,
        "TU" => 1,
        "WE" => 2,
        "TH" => 3,
        "FR" => 4,
        "SA" => 5,
        "SU" => 6,
        _ => return None,
    })
}

/// Parse an RRULE value (subset — see module docs). Unknown
/// rule parts are an error, never silently ignored.
pub fn parse_rrule(value: &str) -> Res<RRule> {
    if value.len() > 4_096 {
        return Err(err("RRULE exceeds cap"));
    }
    let mut rule = RRule {
        freq: RRuleFreq::Daily,
        interval: 1,
        count: None,
        until: None,
        byday: Vec::new(),
        bymonthday: Vec::new(),
        bymonth: Vec::new(),
    };
    let mut seen_freq = false;
    for part in value.split(';') {
        let (key, val) = part
            .split_once('=')
            .ok_or_else(|| err(format!("bad RRULE part {part:?}")))?;
        let val = val.trim();
        match key.trim().to_ascii_uppercase().as_str() {
            "FREQ" => {
                seen_freq = true;
                rule.freq = match val.to_ascii_uppercase().as_str() {
                    "DAILY" => RRuleFreq::Daily,
                    "WEEKLY" => RRuleFreq::Weekly,
                    "MONTHLY" => RRuleFreq::Monthly,
                    "YEARLY" => RRuleFreq::Yearly,
                    other => return Err(err(format!("unsupported FREQ={other}"))),
                };
            }
            "INTERVAL" => rule.interval = rrule_u32(val, 10_000)?,
            "COUNT" => rule.count = Some(rrule_u32(val, u32::MAX)?),
            "UNTIL" => rule.until = Some(parse_ical_datetime(val).ok_or_else(|| err("bad UNTIL"))?),
            "BYDAY" | "BYWEEKDAY" => {
                for item in val.split(',') {
                    let item = item.trim().to_ascii_uppercase();
                    // ASCII check before slicing the weekday
                    // code off the end (proof16: a multibyte
                    // item panicked in split_at).
                    if item.len() < 2 || !item.is_ascii() {
                        return Err(err("bad BYDAY entry"));
                    }
                    let (ordinal, code) = item.split_at(item.len() - 2);
                    let weekday =
                        weekday_from_code(code).ok_or_else(|| err("bad BYDAY weekday"))?;
                    let ordinal = if ordinal.is_empty() {
                        None
                    } else {
                        Some(
                            ordinal
                                .parse::<i32>()
                                .ok()
                                .filter(|&n| n != 0 && (-53..=53).contains(&n))
                                .ok_or_else(|| err("bad BYDAY ordinal"))?,
                        )
                    };
                    rule.byday.push((ordinal, weekday));
                }
            }
            "BYMONTHDAY" => rule.bymonthday = rrule_ints(val, -31, 31)?,
            "BYMONTH" => {
                rule.bymonth = rrule_ints(val, 1, 12)?
                    .into_iter()
                    .map(|n| n as u32)
                    .collect()
            }
            "WKST" if val.eq_ignore_ascii_case("MO") => {}
            "WKST" => return Err(err("only WKST=MO is supported")),
            other => return Err(err(format!("unsupported RRULE part {other}"))),
        }
        if rule.byday.len() > 64 || rule.bymonthday.len() > 64 || rule.bymonth.len() > 12 {
            return Err(err("RRULE list too large"));
        }
    }
    if !seen_freq {
        return Err(err("RRULE needs FREQ"));
    }
    if rule.count.is_some() && rule.until.is_some() {
        return Err(err("COUNT and UNTIL must not both appear"));
    }
    validate_rrule(&rule)?;
    Ok(rule)
}
fn rrule_u32(val: &str, max: u32) -> Res<u32> {
    val.parse::<u32>()
        .ok()
        .filter(|&n| n >= 1 && n <= max)
        .ok_or_else(|| err("bad RRULE number"))
}
fn rrule_ints(val: &str, lo: i32, hi: i32) -> Res<Vec<i32>> {
    val.split(',')
        .map(|item| {
            item.trim()
                .parse::<i32>()
                .ok()
                .filter(|&n| n != 0 && (lo..=hi).contains(&n))
                .ok_or_else(|| err("bad RRULE list entry"))
        })
        .collect()
}
fn validate_rrule(rule: &RRule) -> Res<()> {
    // Ordinal BYDAY is only meaningful monthly/yearly
    // (per month here), and a month has at most 5 of a
    // weekday (proof16: WEEKLY silently dropped the
    // ordinal, YEARLY 20MO walked past year 9999 and
    // panicked; both are refused as unsupported instead).
    let ordinal_ok = rule.byday.iter().all(|(o, _)| match o {
        None => true,
        Some(n) => {
            matches!(rule.freq, RRuleFreq::Monthly | RRuleFreq::Yearly)
                && *n != 0
                && (-5..=5).contains(n)
        }
    });
    let ok = ordinal_ok
        && (1..=10_000).contains(&rule.interval)
        && rule.count.is_none_or(|n| n >= 1)
        && rule.until.is_none_or(|u| u.is_valid())
        && rule.byday.len() <= 64
        && rule.byday.iter().all(|(_, w)| *w <= 6)
        && rule.bymonthday.len() <= 64
        && rule
            .bymonthday
            .iter()
            .all(|&n| n != 0 && (-31..=31).contains(&n))
        && rule.bymonth.len() <= 12
        && rule.bymonth.iter().all(|&m| (1..=12).contains(&m));
    if ok {
        Ok(())
    } else {
        Err(err("invalid RRULE"))
    }
}

/// Expand a recurrence starting at `start` (which is always
/// the first instance, per RFC 5545), at most `limit`
pub fn expand_rrule(start: CivilDateTime, rule: &RRule, limit: usize) -> Res<Vec<CivilDateTime>> {
    if !start.is_valid() {
        return Err(err("invalid start datetime"));
    }
    validate_rrule(rule)?;
    let limit = limit.min(10_000);
    if limit == 0 {
        return Ok(Vec::new());
    }
    let want = rule.count.map(|c| (c as usize).min(limit)).unwrap_or(limit);
    let mut out: Vec<CivilDateTime> = Vec::new();
    let push = |date: CivilDate, out: &mut Vec<CivilDateTime>| -> bool {
        let candidate = CivilDateTime { date, ..start };
        if candidate.date < start.date {
            return true;
        }
        if let Some(until) = rule.until {
            let past = if until.offset_minutes.is_none()
                && until.time.hour == 0
                && until.time.minute == 0
                && until.time.second == 0
            {
                candidate.date > until.date
            } else {
                candidate.unix_seconds().unwrap_or(i64::MAX)
                    > until.unix_seconds().unwrap_or(i64::MIN)
            };
            if past {
                return false;
            }
        }
        if out.last().map(|d: &CivilDateTime| d.date) != Some(date) {
            out.push(candidate);
        }
        out.len() < want
    };
    // DTSTART itself.
    if !push(start.date, &mut out) {
        return Ok(out);
    }
    let interval = rule.interval as i64;
    // sorted candidate list filtered to after DTSTART.
    for period in 0..20_000i64 {
        if out.len() >= want {
            break;
        }
        let candidates: Vec<CivilDate> = match rule.freq {
            RRuleFreq::Daily => {
                let Some(date) = start.date.add_days(period * interval) else {
                    break;
                };
                if rrule_date_matches(rule, date) {
                    vec![date]
                } else {
                    Vec::new()
                }
            }
            RRuleFreq::Weekly => {
                let monday = start
                    .date
                    .add_days(-(start.date.weekday() as i64) + period * 7 * interval);
                let Some(monday) = monday else { break };
                let days: Vec<u32> = if rule.byday.is_empty() {
                    vec![start.date.weekday()]
                } else {
                    let mut d: Vec<u32> = rule.byday.iter().map(|(_, w)| *w).collect();
                    d.sort_unstable();
                    d.dedup();
                    d
                };
                days.iter()
                    .filter_map(|&w| monday.add_days(w as i64))
                    .filter(|&d| rrule_date_matches(rule, d))
                    .collect()
            }
            RRuleFreq::Monthly => {
                let Some(first) = CivilDate::new(start.date.year, start.date.month, 1)
                    .and_then(|d| d.add_months(period * interval))
                else {
                    break;
                };
                if !rule.bymonth.is_empty() && !rule.bymonth.contains(&first.month) {
                    Vec::new()
                } else {
                    rrule_month_days(rule, first.year, first.month, start.date.day)
                }
            }
            RRuleFreq::Yearly => {
                let year = start.date.year as i64 + period * interval;
                if !(1..=9999).contains(&year) {
                    break;
                }
                let year = year as i32;
                let months: Vec<u32> = if rule.bymonth.is_empty() {
                    vec![start.date.month]
                } else {
                    let mut m = rule.bymonth.clone();
                    m.sort_unstable();
                    m.dedup();
                    m
                };
                months
                    .iter()
                    .flat_map(|&m| rrule_month_days(rule, year, m, start.date.day))
                    .collect()
            }
        };
        let mut stop = false;
        for date in candidates {
            if date <= start.date {
                continue;
            }
            if !push(date, &mut out) {
                stop = true;
                break;
            }
        }
        if stop {
            break;
        }
    }
    // A COUNT that the period cap / calendar range could
    // not reach returned a silent subset (proof16).
    if rule.count.is_some() && out.len() < want {
        return Err(err("COUNT cannot be reached within the expansion range"));
    }
    Ok(out)
}
fn rrule_date_matches(rule: &RRule, date: CivilDate) -> bool {
    if !rule.bymonth.is_empty() && !rule.bymonth.contains(&date.month) {
        return false;
    }
    if !rule.bymonthday.is_empty()
        && !rule.bymonthday.iter().any(|&n| {
            let dim = days_in_month(date.year, date.month) as i32;
            let day = if n > 0 { n } else { dim + n + 1 };
            day == date.day as i32
        })
    {
        return false;
    }
    if rule.freq == RRuleFreq::Daily
        && !rule.byday.is_empty()
        && !rule.byday.iter().any(|(_, w)| *w == date.weekday())
    {
        return false;
    }
    true
}

/// Candidate days of one month for MONTHLY/YEARLY expansion.
fn rrule_month_days(rule: &RRule, year: i32, month: u32, default_day: u32) -> Vec<CivilDate> {
    let dim = days_in_month(year, month);
    let mut days: Vec<u32> = Vec::new();
    if rule.bymonthday.is_empty() && rule.byday.is_empty() {
        if default_day <= dim {
            days.push(default_day);
        }
    }
    for &n in &rule.bymonthday {
        let day = if n > 0 {
            n as u32
        } else {
            (dim as i32 + n + 1).max(0) as u32
        };
        if (1..=dim).contains(&day) {
            days.push(day);
        }
    }
    for &(ordinal, weekday) in &rule.byday {
        let Some(first) = CivilDate::new(year, month, 1) else {
            return Vec::new();
        };
        let offset = (weekday + 7 - first.weekday()) % 7;
        let mut occurrences: Vec<u32> = Vec::new();
        let mut day = 1 + offset;
        while day <= dim {
            occurrences.push(day);
            day += 7;
        }
        match ordinal {
            None => days.extend(occurrences),
            Some(n) if n > 0 => {
                if let Some(&d) = occurrences.get((n - 1) as usize) {
                    days.push(d);
                }
            }
            Some(n) => {
                let idx = occurrences.len() as i32 + n;
                if idx >= 0 {
                    if let Some(&d) = occurrences.get(idx as usize) {
                        days.push(d);
                    }
                }
            }
        }
    }
    days.sort_unstable();
    days.dedup();
    days.into_iter()
        .filter_map(|d| CivilDate::new(year, month, d))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn get<'a>(v: &'a JsonValue, key: &str) -> &'a JsonValue {
        v.get(key)
            .unwrap_or_else(|| panic!("missing {key} in {v:?}"))
    }
    fn s(v: &JsonValue) -> &str {
        v.as_str().expect("string")
    }
    #[test]
    fn toml_full_document() {
        let doc = parse_toml(
            "title = \"demo\"\ncount = 0x10\nratio = 1.5e2\nwhen = 2026-12-19 02:52:00Z\n\
             tags = [\"a\", 'b',]\n[owner]\nname = \"Remy\"\n\
             [deps]\nserde = { version = \"1\", features = [\"derive\"] }\n\
             [[items]]\nid = 1\n[[items]]\nid = 2\n",
        )
        .unwrap();
        assert_eq!(s(get(&doc, "title")), "demo");
        assert_eq!(get(&doc, "count"), &JsonValue::Number("16".into()));
        assert_eq!(get(&doc, "ratio"), &JsonValue::Number("150.0".into()));
        assert_eq!(s(get(&doc, "when")), "2026-12-19T02:52:00Z");
        assert_eq!(s(get(get(&doc, "owner"), "name")), "Remy");
        let JsonValue::Array(items) = get(&doc, "items") else {
            panic!()
        };
        assert_eq!(items.len(), 2);
        assert_eq!(get(&items[1], "id"), &JsonValue::Number("2".into()));
        let doc = parse_toml(
            "a = \"x\\n\\u00e9\"\nb = 'C:\\path'\nc = \"\"\"\nline1\nline2\"\"\"\n\
             d = 1_000_000\ne = 0b101\nf = -0.0\ng = inf\nh = 07:32:00\n",
        )
        .unwrap();
        assert_eq!(s(get(&doc, "a")), "x\n\u{e9}");
        assert_eq!(s(get(&doc, "b")), "C:\\path");
        assert_eq!(s(get(&doc, "c")), "line1\nline2");
        assert_eq!(get(&doc, "d"), &JsonValue::Number("1000000".into()));
        assert_eq!(get(&doc, "e"), &JsonValue::Number("5".into()));
        assert_eq!(s(get(&doc, "g")), "+inf");
        assert_eq!(s(get(&doc, "h")), "07:32:00");
    }
    #[test]
    fn toml_rejects_duplicates_and_redefinition() {
        for bad in [
            "a = 1\na = 2\n",
            "[t]\na = 1\n[t]\nb = 2\n",
            "a.b = 1\na.c = 2\n",
            "a = {b = 1}\n[a.c]\nd = 2\n",
            "a = [1]\n[[a]]\nb = 2\n",
            "a = 01\n",
            "a = 1__2\n",
            "a = 9223372036854775808\n",
            "a = \"unterminated\n",
            "[t]\na = 2026-02-30\n",
        ] {
            assert!(parse_toml(bad).is_err(), "should reject {bad:?}");
        }
        // Super-table defined after sub-table is legal.
        assert!(parse_toml("[x.y.z]\na = 1\n[x]\nb = 2\n").is_ok());
        let src = "title = \"demo\"\nn = 3\n[owner]\nname = \"R\"\n[[items]]\nid = 1\n[[items]]\nid = 2\n";
        let value = parse_toml(src).unwrap();
        let rendered = serialize_toml(&value).unwrap();
        assert_eq!(parse_toml(&rendered).unwrap(), value);
        let with_null = JsonValue::Object(vec![("a".into(), JsonValue::Null)]);
        assert!(serialize_toml(&with_null).is_err());
    }
    #[test]
    fn yaml_block_document() {
        let doc = parse_yaml(
            "name: demo\ncount: 42\nratio: 1.5\nok: true\nmissing: ~\n\
             tags:\n  - alpha\n  - beta\nowner:\n  name: Remy\n  id: 7\n",
        )
        .unwrap();
        assert_eq!(s(get(&doc, "name")), "demo");
        assert_eq!(get(&doc, "count"), &JsonValue::Number("42".into()));
        assert_eq!(get(&doc, "ok"), &JsonValue::Bool(true));
        assert_eq!(get(&doc, "missing"), &JsonValue::Null);
        let JsonValue::Array(tags) = get(&doc, "tags") else {
            panic!()
        };
        assert_eq!(s(&tags[1]), "beta");
        assert_eq!(s(get(get(&doc, "owner"), "name")), "Remy");
        let doc = parse_yaml(
            "items:\n  - id: 1\n    name: one\n  - id: 2\n    name: two\n\
             point: {x: 1, y: [2, 3]}\nempty: []\n",
        )
        .unwrap();
        let JsonValue::Array(items) = get(&doc, "items") else {
            panic!()
        };
        assert_eq!(s(get(&items[1], "name")), "two");
        assert_eq!(get(get(&doc, "point"), "x"), &JsonValue::Number("1".into()));
    }
    #[test]
    fn yaml_anchors_merge_and_block_scalars() {
        let doc = parse_yaml(
            "base: &base\n  a: 1\n  b: 2\nderived:\n  <<: *base\n  b: 20\n\
             lit: |\n  one\n  two\nfold: >\n  one\n  two\n\n  three\n",
        )
        .unwrap();
        let derived = get(&doc, "derived");
        assert_eq!(get(derived, "a"), &JsonValue::Number("1".into()));
        assert_eq!(get(derived, "b"), &JsonValue::Number("20".into()));
        assert_eq!(s(get(&doc, "lit")), "one\ntwo\n");
        assert_eq!(s(get(&doc, "fold")), "one two\nthree\n");
        let mut src = String::from("a: &a [\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\"]\n");
        let mut prev = 'a';
        for name in 'b'..='j' {
            src.push_str(&format!(
                "{name}: &{name} [*{prev},*{prev},*{prev},*{prev},*{prev},*{prev},*{prev},*{prev}]\n"
            ));
            prev = name;
        }
        assert!(parse_yaml(&src).is_err());
    }
    #[test]
    fn yaml_rejects_and_documents() {
        assert!(parse_yaml("a: 1\na: 2\n").is_err());
        assert!(parse_yaml("a: *nope\n").is_err());
        assert!(parse_yaml("\ta: 1\n").is_err());
        let docs = parse_yaml_documents("---\na: 1\n---\nb: 2\n").unwrap();
        assert_eq!(docs.len(), 2);
        assert!(parse_yaml("---\na: 1\n---\nb: 2\n").is_err());
        let quoted = parse_yaml("a: 'it''s'\nb: \"x\\ty\"\nc: !!str 42\n").unwrap();
        assert_eq!(s(get(&quoted, "a")), "it's");
        assert_eq!(s(get(&quoted, "c")), "42");
        let value =
            parse_yaml("name: demo\nn: 3\nlist:\n  - a\n  - 'true'\nsub:\n  k: v\n").unwrap();
        let emitted = emit_yaml(&value).unwrap();
        assert_eq!(parse_yaml(&emitted).unwrap(), value, "emitted:\n{emitted}");
    }
    #[test]
    fn xml_parse_and_serialize() {
        let root = parse_xml(
            "<?xml version=\"1.0\"?><root a=\"1&amp;2\"><item id=\"x\">hi &lt;there&gt;</item>\
             <empty/><![CDATA[raw <>&]]><!-- note --></root>",
        )
        .unwrap();
        assert_eq!(root.name, "root");
        assert_eq!(root.attr("a"), Some("1&2"));
        assert_eq!(root.children.len(), 4);
        let rendered = serialize_xml(&root, false).unwrap();
        assert_eq!(parse_xml(&rendered).unwrap(), root);
        let pretty = serialize_xml(&parse_xml("<a><b>1</b><c/></a>").unwrap(), true).unwrap();
        assert!(pretty.contains("\n  <b>1</b>"));
        for bad in [
            "<!DOCTYPE r [<!ENTITY x \"y\">]><r>&x;</r>",
            "<r>&undefined;</r>",
            "<r><a></r>",
            "<r a=\"1\" a=\"2\"/>",
            "<r>&#0;</r>",
            "<r>&#xD800;</r>",
            "<a/><b/>",
            "text<r/>",
            "<r>]]></r>",
        ] {
            assert!(parse_xml(bad).is_err(), "should reject {bad:?}");
        }
        let deep = format!("{}x{}", "<a>".repeat(500), "</a>".repeat(500));
        assert!(parse_xml(&deep).is_err());
        assert_eq!(parse_xml("<r>&#65;&#x42;</r>").unwrap().text(), "AB");
    }
    #[test]
    fn xpath_lite_queries() {
        let root = parse_xml(
            "<catalog><book id=\"1\"><title>A</title></book>\
             <book id=\"2\"><title>B</title></book><mag id=\"3\"/></catalog>",
        )
        .unwrap();
        let titles = xpath_lite(&root, "/catalog/book/title/text()").unwrap();
        assert_eq!(
            titles,
            vec![XpathHit::Text("A".into()), XpathHit::Text("B".into())]
        );
        let second = xpath_lite(&root, "//book[2]/@id").unwrap();
        assert!(matches!(
            &second[..],
            [XpathHit::Attribute { value: "2", .. }]
        ));
        let by_attr = xpath_lite(&root, "//book[@id='1']/title/text()").unwrap();
        assert_eq!(by_attr, vec![XpathHit::Text("A".into())]);
        assert_eq!(xpath_lite(&root, "//book[@id]").unwrap().len(), 2);
        assert_eq!(xpath_lite(&root, "//*").unwrap().len(), 6);
        assert!(xpath_lite(&root, "/wrong/book").unwrap().is_empty());
        assert!(xpath_lite(&root, "//book[").is_err());
        let mut deep = XmlElement {
            name: "a".into(),
            attributes: vec![],
            children: vec![],
        };
        for _ in 0..500 {
            deep = XmlElement {
                name: "a".into(),
                attributes: vec![],
                children: vec![XmlNode::Element(deep)],
            };
        }
        assert!(serialize_xml(&deep, false).is_err());
        assert!(xpath_lite(&deep, "//a").is_err());
    }
    #[test]
    fn icalendar_parse_and_serialize() {
        let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:1\r\n\
                    SUMMARY:Team\\, sync\\; weekly\r\nDTSTART:20261219T120000Z\r\n\
                    DESCRIPTION:long line that is fold\r\n ed here\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let cals = parse_icalendar(text).unwrap();
        let event = &cals[0].children[0];
        assert_eq!(event.text("SUMMARY").unwrap(), "Team, sync; weekly");
        assert_eq!(
            event.text("DESCRIPTION").unwrap(),
            "long line that is folded here"
        );
        let start = parse_ical_datetime(&event.get("DTSTART").unwrap().value).unwrap();
        assert_eq!(start.offset_minutes, Some(0));
        let rendered = serialize_components(&cals).unwrap();
        assert_eq!(parse_icalendar(&rendered).unwrap(), cals);
        let long_name = "x".repeat(200);
        let card = Component {
            name: "VCARD".into(),
            properties: vec![
                ContentLine {
                    name: "FN".into(),
                    params: vec![],
                    value: text_escape(&long_name),
                },
                ContentLine {
                    name: "EMAIL".into(),
                    params: vec![("TYPE".into(), vec!["work".into(), "pref".into()])],
                    value: "a@example.com".into(),
                },
            ],
            children: vec![],
        };
        let rendered = serialize_components(&[card]).unwrap();
        assert!(rendered.lines().all(|l| l.len() <= 75));
        let parsed = parse_vcards(&rendered).unwrap();
        assert_eq!(parsed[0].text("FN").unwrap(), long_name);
        let email = parsed[0].get("EMAIL").unwrap();
        assert_eq!(email.param("TYPE").unwrap(), ["work", "pref"]);
        assert!(parse_vcards("BEGIN:VCARD\r\nFN:x\r\n").is_err());
        assert!(parse_icalendar("BEGIN:VCARD\r\nEND:VCARD\r\n").is_err());
    }
    #[test]
    fn rrule_expansion() {
        let start = parse_datetime("2026-12-19T12:00:00Z").unwrap(); // Saturday
        let weekly = parse_rrule("FREQ=WEEKLY;BYDAY=MO,WE;COUNT=4").unwrap();
        let dates: Vec<String> = expand_rrule(start, &weekly, 100)
            .unwrap()
            .iter()
            .map(|d| d.date.to_string())
            .collect();
        assert_eq!(
            dates,
            ["2026-12-19", "2026-12-21", "2026-12-23", "2026-12-28"]
        );
        let monthly = parse_rrule("FREQ=MONTHLY;BYDAY=2TU;COUNT=3").unwrap();
        let jan = parse_datetime("2027-01-12T09:00:00").unwrap();
        let dates: Vec<String> = expand_rrule(jan, &monthly, 100)
            .unwrap()
            .iter()
            .map(|d| d.date.to_string())
            .collect();
        assert_eq!(dates, ["2027-01-12", "2027-02-09", "2027-03-09"]);
        let daily = parse_rrule("FREQ=DAILY;INTERVAL=2;UNTIL=20261225").unwrap();
        assert_eq!(expand_rrule(start, &daily, 100).unwrap().len(), 4);
        assert!(parse_rrule("FREQ=HOURLY").is_err());
        assert!(parse_rrule("FREQ=DAILY;BYHOUR=3").is_err());
        assert!(parse_rrule("COUNT=3").is_err());
    }
    #[test]
    fn civil_date_arithmetic() {
        let d = parse_date("2026-12-19").unwrap();
        assert_eq!(d.weekday(), 5); // Saturday, Monday=0
        assert_eq!(d.add_days(13).unwrap().to_string(), "2027-01-01");
        assert_eq!(parse_date("2024-02-29").unwrap().day_of_year(), 60);
        assert!(parse_date("2026-02-29").is_none());
        assert!(parse_date("2026-13-01").is_none());
        assert_eq!(
            parse_date("2026-01-31")
                .unwrap()
                .add_months(1)
                .unwrap()
                .to_string(),
            "2026-02-28"
        );
        assert_eq!(
            parse_date("2027-01-01").unwrap().iso_week_date(),
            (2026, 53, 5)
        );
        assert_eq!(d.diff_days(parse_date("2026-12-01").unwrap()), Some(18));
        assert_eq!(
            CivilDate::from_days_from_epoch(0).unwrap().to_string(),
            "1970-01-01"
        );
        let dt = parse_datetime("2026-12-19T02:52:00-05:00").unwrap();
        assert_eq!(dt.offset_minutes, Some(-300));
        assert_eq!(dt.to_string(), "2026-12-19T02:52:00-05:00");
        let utc = parse_datetime("2026-12-19T07:52:00Z").unwrap();
        assert_eq!(dt.unix_seconds(), utc.unix_seconds());
        let back =
            CivilDateTime::from_unix_seconds(utc.unix_seconds().unwrap(), Some(-300)).unwrap();
        assert_eq!(back.to_string(), "2026-12-19T02:52:00-05:00");
        assert!(parse_datetime("2026-12-19T25:00:00").is_none());
        assert!(parse_datetime("2026-12-19T12:00:00+15:00").is_none());
        let frac = parse_datetime("2026-12-19 12:00:00.5").unwrap();
        assert_eq!(frac.time.nanos, 500_000_000);
        let dur = parse_duration("P1Y2M3DT4H5M6.5S").unwrap();
        assert_eq!((dur.years, dur.months, dur.days), (1, 2, 3));
        assert_eq!(dur.seconds, 4 * 3600 + 5 * 60 + 6);
        assert_eq!(dur.nanos, 500_000_000);
        assert_eq!(parse_duration("P2W").unwrap().weeks, 2);
        assert!(parse_duration("P").is_none());
        assert!(parse_duration("P1D2Y").is_none());
        assert!(parse_duration("PT").is_none());
        let start = parse_datetime("2026-01-31T12:00:00Z").unwrap();
        let moved = add_duration_to(start, parse_duration("P1M").unwrap()).unwrap();
        assert_eq!(moved.date.to_string(), "2026-02-28");
        let back = add_duration_to(start, parse_duration("-P1DT2H").unwrap()).unwrap();
        assert_eq!(back.to_string(), "2026-01-30T10:00:00Z");
    }
    #[test]
    fn hostile_inputs_do_not_panic() {
        let big = "x".repeat(MAX_LEAP18_BYTES + 1);
        assert!(parse_toml(&big).is_err());
        assert!(parse_yaml(&big).is_err());
        assert!(parse_xml(&big).is_err());
        assert!(parse_icalendar(&big).is_err());
        // Deep nesting in every recursive parser.
        assert!(parse_toml(&format!("a = {}", "[".repeat(500))).is_err());
        assert!(parse_yaml(&format!("a: {}", "[".repeat(500))).is_err());
        // Multibyte content round-trips.
        let doc = parse_yaml("emoji: \"\u{1f600}\"\n").unwrap();
        assert_eq!(s(get(&doc, "emoji")), "\u{1f600}");
        let root = parse_xml("<r a=\"\u{1f600}\">\u{1f600}</r>").unwrap();
        assert_eq!(root.text(), "\u{1f600}");
        // Extreme forged values.
        let bad_date = CivilDate {
            year: i32::MAX,
            month: 99,
            day: 99,
        };
        assert!(bad_date.add_days(1).is_none());
        assert!(parse_duration("P999999999999999999Y").is_none());
    }
    #[test]
    fn proof8_yaml_alias_charges_scalar_bytes() {
        // Alias expansion charged node count only: a 400KB
        // anchored scalar aliased 50k times cloned ~20GB
        // inside the 1MiB input cap.
        let yaml = format!(
            "a: &a \"{}\"\nb: [{}]\n",
            "x".repeat(400_000),
            vec!["*a"; 50_000].join(",")
        );
        assert!(parse_yaml(&yaml).is_err());
        // Ordinary aliases still work.
        let v = parse_yaml("a: &a hello\nb: *a\n").unwrap();
        assert_eq!(v.get("b").and_then(|v| v.as_str()), Some("hello"));
    }
    #[test]
    fn proof9_radix_sign_and_underscore_laxity() {
        // A sign after the radix prefix is not a number in
        // TOML or YAML; Rust's from_str_radix accepts one.
        for bad in [
            "a = 0x-1\n",
            "a = 0b-1\n",
            "a = 0o+17\n",
            "a = 1_e2\n",
            "a = 0x_ff\n",
        ] {
            assert!(parse_toml(bad).is_err(), "{bad:?} accepted");
        }
        assert!(parse_toml("a = 0xff\n").is_ok());
        assert!(parse_toml("a = 1_000\n").is_ok());
        for (doc, want) in [
            ("a: 0x-1\n", "0x-1"),
            ("a: 0x+ff\n", "0x+ff"),
            ("a: _1\n", "_1"),
            ("a: 1__2\n", "1__2"),
            ("a: 1_\n", "1_"),
            ("a: +12\n", "+12"),
        ] {
            let v = parse_yaml(doc).unwrap();
            assert_eq!(v.get("a").and_then(|v| v.as_str()), Some(want), "{doc:?}");
        }
        let v = parse_yaml("a: 0xff\n").unwrap();
        assert_eq!(v.get("a").and_then(|v| v.as_f64()), Some(255.0));
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_yaml_empty_root_containers_roundtrip() {
        for value in [JsonValue::Object(vec![]), JsonValue::Array(vec![])] {
            let text = emit_yaml(&value).unwrap();
            assert_eq!(parse_yaml(&text).unwrap(), value, "emitted {text:?}");
        }
    }
}
