//! Leap-17 depth: six subsystems earlier leaps did not grow.
//!
//! `structured.rs` validates/renders JSON but has no value model
//! callers can address or patch; `editorconfig.rs` has a section
//! glob but no standalone extglob/brace-range engine; templates,
//! URI resolution, INI/dotenv and identifier checksums did not
//! exist at all. This module adds, as pure logic:
//!
//! 1. **JSON value model + Pointer/Patch** — bounded RFC 8259
//!    parse/serialize, RFC 6901 pointers, RFC 6902 patch
//!    (add/remove/replace/move/copy/test), RFC 7396 merge patch,
//!    and a structural diff that emits a patch.
//! 2. **Mustache templates** — escaped/unescaped variables,
//!    sections, inverted sections, comments, partials (with
//!    standalone-line stripping and indentation), delimiter
//!    changes and dotted names over the JSON value model.
//! 3. **Glob + brace expansion** — `**`, `*`, `?`, character
//!    and POSIX classes, extglob `@() ?() *() +() !()`, and
//!    bash-style brace expansion incl. numeric/alpha ranges.
//! 4. **URI (RFC 3986)** — parse, validate, normalize,
//!    strict relative resolution, dot-segment removal and
//!    form-urlencoded query pairs.
//! 5. **INI + dotenv** — sections/keys with diagnostics,
//!    `${...}` interpolation with cycle detection, dotenv
//!    quoting/escapes/multiline values, and a required-key audit.
//! 6. **Identifier checksums** — Luhn, ISBN-10/13, ISSN,
//!    EAN-13/UPC-A, IBAN mod-97, card-brand detection, and a
//!    text scan that finds candidate identifiers with ranges.
//!
//! Hostile-input rules, matching the rest of the crate — and the
//! specific failure shapes these subsystems invite:
//! - Forged public-field values (`JsonValue`, `Uri`,
//!   `IniDocument`, option structs, partial lists) are
//!   re-validated before use; validation walks iteratively so a
//!   hand-built 10,000-deep value errors instead of overflowing
//!   the stack, and only then may bounded recursion run.
//! - Expansion loops carry compile-step-style budgets: template
//!   section/partial expansion, brace products, glob extglob
//!   repetition, JSON patch op×document-node work and INI
//!   interpolation all charge a step counter and fail closed
//!   with a budget error rather than expanding forever.
//! - Slicing is char-boundary safe (offsets snap or are only
//!   ever taken from `char_indices`), arithmetic hostile input
//!   can inflate is checked/saturating, and every scan, result
//!   list and output is capped with truncation reported.

use std::collections::{HashMap, HashSet};
use std::fmt;

macro_rules! simple_error {
    ($name:ident, $make:ident) => {
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct $name {
            pub message: String,
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.message)
            }
        }
        impl std::error::Error for $name {}
        fn $make(message: impl Into<String>) -> $name {
            $name {
                message: message.into(),
            }
        }
    };
}

/// Cap on bytes one Leap-17 text input (JSON/INI/dotenv/scan)
/// will examine.
pub const MAX_LEAP17_BYTES: usize = 1024 * 1024;
/// Cap on lines one INI/dotenv parse will examine.
pub const MAX_LEAP17_LINES: usize = 100_000;

// =====================================================================
// 1. JSON value model, RFC 6901 Pointer, RFC 6902 Patch, RFC 7396
// =====================================================================

/// Deepest JSON nesting accepted, parsed or forged.
pub const MAX_JSON_DEPTH: usize = 128;
/// Most JSON nodes (values + object members) in one value.
pub const MAX_JSON_NODES: usize = 100_000;
/// Most operations in one JSON Patch document.
pub const MAX_PATCH_OPS: usize = 4_096;
/// Work budget for one patch/merge/diff: charged per operation
/// against the document node count, so `ops × nodes` products
/// (a small patch repeatedly copying a huge subtree) fail closed.
pub const MAX_PATCH_WORK: u64 = 8_000_000;

/// A JSON value. Numbers keep their source text so round-trips
/// are exact; use [`JsonValue::as_f64`] for arithmetic.
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    /// Members in insertion order; keys are unique in values
    /// produced by the parser (later duplicates replace).
    Object(Vec<(String, JsonValue)>),
}

// Manual Clone/PartialEq/Debug/Drop (proof21): the derived
// impls recursed once per nesting level, overflowing the
// stack on a forged deep tree even though validation
// refused it (an older test mem::forget the value to dodge
// the drop). Mirrors structured::JsonValue.
impl Clone for JsonValue {
    fn clone(&self) -> JsonValue {
        let mut stack: Vec<(&JsonValue, bool)> = vec![(self, false)];
        let mut done: Vec<JsonValue> = Vec::new();
        while let Some((value, visited)) = stack.pop() {
            match value {
                JsonValue::Null => done.push(JsonValue::Null),
                JsonValue::Bool(b) => done.push(JsonValue::Bool(*b)),
                JsonValue::Number(n) => done.push(JsonValue::Number(n.clone())),
                JsonValue::String(v) => done.push(JsonValue::String(v.clone())),
                JsonValue::Array(items) => {
                    if visited {
                        let children = done.split_off(done.len() - items.len());
                        done.push(JsonValue::Array(children));
                    } else {
                        stack.push((value, true));
                        for item in items.iter().rev() {
                            stack.push((item, false));
                        }
                    }
                }
                JsonValue::Object(entries) => {
                    if visited {
                        let values = done.split_off(done.len() - entries.len());
                        let cloned = entries.iter().map(|(k, _)| k.clone()).zip(values).collect();
                        done.push(JsonValue::Object(cloned));
                    } else {
                        stack.push((value, true));
                        for (_, item) in entries.iter().rev() {
                            stack.push((item, false));
                        }
                    }
                }
            }
        }
        done.pop().unwrap_or(JsonValue::Null)
    }
}

impl PartialEq for JsonValue {
    fn eq(&self, other: &JsonValue) -> bool {
        let mut stack: Vec<(&JsonValue, &JsonValue)> = vec![(self, other)];
        while let Some((a, b)) = stack.pop() {
            match (a, b) {
                (JsonValue::Null, JsonValue::Null) => {}
                (JsonValue::Bool(x), JsonValue::Bool(y)) if x == y => {}
                (JsonValue::Number(x), JsonValue::Number(y)) if x == y => {}
                (JsonValue::String(x), JsonValue::String(y)) if x == y => {}
                (JsonValue::Array(xs), JsonValue::Array(ys)) if xs.len() == ys.len() => {
                    stack.extend(xs.iter().zip(ys.iter()));
                }
                (JsonValue::Object(xs), JsonValue::Object(ys)) if xs.len() == ys.len() => {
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

impl std::fmt::Debug for JsonValue {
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
            JsonValue::Null => f.write_str("Null"),
            JsonValue::Bool(b) => f.debug_tuple("Bool").field(b).finish(),
            JsonValue::Number(n) => f.debug_tuple("Number").field(n).finish(),
            JsonValue::String(v) => f.debug_tuple("String").field(v).finish(),
            JsonValue::Array(items) => f.debug_tuple("Array").field(items).finish(),
            JsonValue::Object(entries) => f.debug_tuple("Object").field(entries).finish(),
        }
    }
}

impl Drop for JsonValue {
    fn drop(&mut self) {
        let mut stack: Vec<JsonValue> = Vec::new();
        match self {
            JsonValue::Array(items) => stack.append(items),
            JsonValue::Object(entries) => {
                stack.extend(entries.drain(..).map(|(_, v)| v));
            }
            _ => {}
        }
        while let Some(mut child) = stack.pop() {
            match &mut child {
                JsonValue::Array(items) => stack.append(items),
                JsonValue::Object(entries) => {
                    stack.extend(entries.drain(..).map(|(_, v)| v));
                }
                _ => {}
            }
        }
    }
}

impl JsonValue {
    pub fn type_name(&self) -> &'static str {
        match self {
            JsonValue::Null => "null",
            JsonValue::Bool(_) => "boolean",
            JsonValue::Number(_) => "number",
            JsonValue::String(_) => "string",
            JsonValue::Array(_) => "array",
            JsonValue::Object(_) => "object",
        }
    }
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            // A forged lexeme (`+1`, `01`, `NaN`) is not a
            // number just because Rust's float parser is lax.
            JsonValue::Number(raw) if valid_json_number(raw) => {
                raw.parse::<f64>().ok().filter(|v| v.is_finite())
            }
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s),
            _ => None,
        }
    }
    /// Object member lookup (first match; parser keeps keys unique).
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    /// Structural equality with numeric comparison for numbers,
    /// as RFC 6902 `test` requires (`1` equals `1.0`).
    pub fn json_eq(&self, other: &JsonValue) -> bool {
        self.json_eq_depth(other, 0)
    }

    fn json_eq_depth(&self, other: &JsonValue, depth: usize) -> bool {
        // Fail closed past a depth no validated value can
        // reach (proof21: direct forged-deep calls recursed
        // to stack overflow).
        if depth > MAX_JSON_DEPTH {
            return false;
        }
        match (self, other) {
            (JsonValue::Number(a), JsonValue::Number(b)) => {
                // Exact decimal comparison (proof16: the f64
                // funnel made 9007199254740993 equal to
                // 9007199254740992 and 1e-999 equal to 0, so
                // a patch `test` could false-pass on
                // big-integer IDs).
                match cmp_json_numbers(a, b) {
                    Some(order) => order == std::cmp::Ordering::Equal,
                    None => a == b,
                }
            }
            (JsonValue::Array(a), JsonValue::Array(b)) => {
                a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.json_eq_depth(y, depth + 1))
            }
            (JsonValue::Object(a), JsonValue::Object(b)) => {
                // Distinct-entry matching (proof9): first-match
                // lookup made equality asymmetric on duplicate
                // keys, so a JSON-Patch `test` could false-pass
                // in one direction. Each entry of `a` must pair
                // with a distinct equal entry of `b`.
                if a.len() != b.len() {
                    return false;
                }
                // Index b by key (proof17: the all-pairs scan
                // was quadratic on wide objects).
                let mut by_key: HashMap<&str, Vec<usize>> = HashMap::new();
                for (idx, (k2, _)) in b.iter().enumerate() {
                    by_key.entry(k2.as_str()).or_default().push(idx);
                }
                let mut used = vec![false; b.len()];
                a.iter().all(|(k, v)| {
                    by_key.get(k.as_str()).is_some_and(|candidates| {
                        candidates.iter().any(|&idx| {
                            if !used[idx] && v.json_eq_depth(&b[idx].1, depth + 1) {
                                used[idx] = true;
                                true
                            } else {
                                false
                            }
                        })
                    })
                })
            }
            _ => self == other,
        }
    }
    fn is_truthy(&self) -> bool {
        !matches!(self, JsonValue::Null | JsonValue::Bool(false))
            && !matches!(self, JsonValue::Array(a) if a.is_empty())
    }
}

/// Exact decimal view of a JSON number lexeme:
/// `sign * digits * 10^(adj_exp - digits.len())`, where
/// `digits` has no leading/trailing zeros and `adj_exp`
/// (the decimal-point position) is a signed big decimal
/// `(sign, magnitude digits)` so absurd exponents in
/// forged lexemes compare exactly instead of saturating.
pub(crate) struct Decimal {
    sign: i8,
    digits: String,
    adj_exp: (i8, String),
}

fn add_small_to_big(sign: i8, mag: &str, delta: i64) -> (i8, String) {
    if delta == 0 {
        return (sign, mag.to_string());
    }
    if sign == 0 {
        return (delta.signum() as i8, delta.unsigned_abs().to_string());
    }
    let d = delta.unsigned_abs();
    if sign == delta.signum() as i8 {
        // mag + d
        let mut out: Vec<u8> = mag.bytes().collect();
        let mut carry = d;
        let mut i = out.len();
        while carry > 0 {
            if i == 0 {
                out.insert(0, b'0');
                i = 1;
            }
            i -= 1;
            let sum = (out[i] - b'0') as u64 + carry % 10;
            out[i] = b'0' + (sum % 10) as u8;
            carry = carry / 10 + sum / 10;
        }
        (sign, String::from_utf8(out).unwrap())
    } else if mag.len() > d.to_string().len()
        || (mag.len() == d.to_string().len() && mag > d.to_string().as_str())
    {
        // mag - d, keeping sign
        let mut out: Vec<u8> = mag.bytes().collect();
        let mut sub = d;
        let mut i = out.len();
        while sub > 0 {
            i -= 1;
            let digit = (out[i] - b'0') as i64 - (sub % 10) as i64;
            if digit < 0 {
                out[i] = b'0' + (digit + 10) as u8;
                sub = sub / 10 + 1;
            } else {
                out[i] = b'0' + digit as u8;
                sub /= 10;
            }
        }
        let text = String::from_utf8(out).unwrap();
        let trimmed = text.trim_start_matches('0');
        if trimmed.is_empty() {
            (0, "0".into())
        } else {
            (sign, trimmed.to_string())
        }
    } else {
        let mag_val: u64 = mag.parse().unwrap_or(0);
        if mag_val == d {
            (0, "0".into())
        } else {
            (delta.signum() as i8, (d - mag_val).to_string())
        }
    }
}

pub(crate) fn parse_decimal(raw: &str) -> Option<Decimal> {
    if !valid_json_number(raw) {
        return None;
    }
    let (sign, rest) = match raw.strip_prefix('-') {
        Some(r) => (-1i8, r),
        None => (1i8, raw),
    };
    let (mantissa, exp_part) = match rest.find(['e', 'E']) {
        Some(i) => (&rest[..i], Some(&rest[i + 1..])),
        None => (rest, None),
    };
    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((i, f)) => (i, f),
        None => (mantissa, ""),
    };
    let all = format!("{int_part}{frac_part}");
    let no_lead = all.trim_start_matches('0');
    if no_lead.is_empty() {
        return Some(Decimal {
            sign: 0,
            digits: String::new(),
            adj_exp: (0, "0".into()),
        });
    }
    let digits = no_lead.trim_end_matches('0');
    let trailing = (no_lead.len() - digits.len()) as i64;
    let (exp_sign, exp_mag) = match exp_part {
        None => (0i8, "0".to_string()),
        Some(e) => {
            let (s, digits) = match e.strip_prefix('-') {
                Some(d) => (-1i8, d),
                None => (1i8, e.strip_prefix('+').unwrap_or(e)),
            };
            let mag = digits.trim_start_matches('0');
            if mag.is_empty() {
                (0, "0".into())
            } else {
                (s, mag.to_string())
            }
        }
    };
    // adj_exp = exp - frac_len + trailing + digits.len()
    let delta = trailing - frac_part.len() as i64 + digits.len() as i64;
    Some(Decimal {
        sign,
        digits: digits.to_string(),
        adj_exp: add_small_to_big(exp_sign, &exp_mag, delta),
    })
}

fn cmp_big(sign_a: i8, mag_a: &str, sign_b: i8, mag_b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match sign_a.cmp(&sign_b) {
        Ordering::Equal => {}
        other => return other,
    }
    if sign_a == 0 {
        return Ordering::Equal;
    }
    let mag = mag_a.len().cmp(&mag_b.len()).then_with(|| mag_a.cmp(mag_b));
    if sign_a > 0 {
        mag
    } else {
        mag.reverse()
    }
}

/// Exact ordering of two JSON number lexemes; `None` when
/// either is not a valid JSON number.
pub(crate) fn cmp_json_numbers(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    use std::cmp::Ordering;
    let (a, b) = (parse_decimal(a)?, parse_decimal(b)?);
    match a.sign.cmp(&b.sign) {
        Ordering::Equal => {}
        other => return Some(other),
    }
    if a.sign == 0 {
        return Some(Ordering::Equal);
    }
    let adj = cmp_big(a.adj_exp.0, &a.adj_exp.1, b.adj_exp.0, &b.adj_exp.1);
    let order = match adj {
        Ordering::Equal => {
            let len = a.digits.len().max(b.digits.len());
            let da = a.digits.bytes().chain(std::iter::repeat(b'0')).take(len);
            let db = b.digits.bytes().chain(std::iter::repeat(b'0')).take(len);
            da.cmp(db)
        }
        other => other,
    };
    Some(if a.sign > 0 { order } else { order.reverse() })
}

/// Exact `n` is a multiple of `d` when both fit the i128
/// scaled-integer path; `None` to fall back to floats.
pub(crate) fn json_number_multiple(n: &str, d: &str) -> Option<bool> {
    let (n, d) = (parse_decimal(n)?, parse_decimal(d)?);
    if d.sign == 0 {
        return None;
    }
    if n.sign == 0 {
        return Some(true);
    }
    let coeff = |dec: &Decimal| -> Option<(i128, i64)> {
        if dec.digits.len() > 38 || dec.adj_exp.1.len() > 6 {
            return None;
        }
        let adj: i64 = dec.adj_exp.1.parse().ok()?;
        let adj = adj * dec.adj_exp.0 as i64;
        Some((
            dec.digits.parse::<i128>().ok()?,
            adj - dec.digits.len() as i64,
        ))
    };
    let (cn, en) = coeff(&n)?;
    let (cd, ed) = coeff(&d)?;
    let diff = en - ed;
    let pow10 = |e: i64| -> Option<i128> {
        if !(0..=38).contains(&e) {
            return None;
        }
        10i128.checked_pow(e as u32)
    };
    let (num, den) = if diff >= 0 {
        (cn.checked_mul(pow10(diff)?)?, cd)
    } else {
        (cn, cd.checked_mul(pow10(-diff)?)?)
    };
    Some(num % den == 0)
}

/// A JSON parse/validation/patch error with a byte offset where
/// one is meaningful (`usize::MAX` when not position-bound).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonError {
    pub offset: usize,
    pub message: String,
}

impl JsonError {
    fn at(offset: usize, message: impl Into<String>) -> Self {
        JsonError {
            offset,
            message: message.into(),
        }
    }
    fn plain(message: impl Into<String>) -> Self {
        JsonError::at(usize::MAX, message)
    }
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.offset == usize::MAX {
            write!(f, "{}", self.message)
        } else {
            write!(f, "{} (at byte {})", self.message, self.offset)
        }
    }
}
impl std::error::Error for JsonError {}

/// Validate a (possibly forged) value: depth, node count,
/// number grammar, duplicate-free objects, string sizes.
/// Iterative, so depth itself cannot overflow the stack.
/// Returns the node count.
pub fn validate_json_value(value: &JsonValue) -> Result<usize, JsonError> {
    // Nodes are charged when pushed, not when popped: a
    // forged root array with tens of millions of children
    // otherwise materialised the whole stack before the
    // node cap ever tripped.
    let mut nodes: usize = 1;
    let mut stack: Vec<(&JsonValue, usize)> = vec![(value, 1)];
    while let Some((v, depth)) = stack.pop() {
        if depth > MAX_JSON_DEPTH {
            return Err(JsonError::plain("JSON nesting too deep"));
        }
        match v {
            JsonValue::Number(raw) => {
                // Lexeme cap (proof20: strings/keys were
                // capped, a 100 MB number validated Ok and
                // an invalid one echoed whole into errors).
                if raw.len() > MAX_LEAP17_BYTES {
                    return Err(JsonError::plain("JSON number exceeds cap"));
                }
                if !valid_json_number(raw) {
                    return Err(JsonError::plain("invalid JSON number"));
                }
            }
            JsonValue::String(s) => {
                if s.len() > MAX_LEAP17_BYTES {
                    return Err(JsonError::plain("JSON string exceeds cap"));
                }
            }
            JsonValue::Array(items) => {
                nodes = nodes.saturating_add(items.len());
                if nodes > MAX_JSON_NODES {
                    return Err(JsonError::plain("JSON node count exceeds cap"));
                }
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            JsonValue::Object(members) => {
                // Member values plus one node per key.
                nodes = nodes.saturating_add(members.len().saturating_mul(2));
                if nodes > MAX_JSON_NODES {
                    return Err(JsonError::plain("JSON node count exceeds cap"));
                }
                // Duplicate keys refused (proof16: the parser
                // never produces them, and patch remove/
                // replace on a forged duplicate left a value
                // behind that re-parsed to a different doc).
                let mut seen: std::collections::HashSet<&str> =
                    std::collections::HashSet::with_capacity(members.len());
                for (k, _) in members {
                    if !seen.insert(k.as_str()) {
                        return Err(JsonError::plain("duplicate object key"));
                    }
                }
                for (k, member) in members {
                    if k.len() > MAX_LEAP17_BYTES {
                        return Err(JsonError::plain("JSON key exceeds cap"));
                    }
                    stack.push((member, depth + 1));
                }
            }
            JsonValue::Null | JsonValue::Bool(_) => {}
        }
    }
    Ok(nodes)
}

pub(crate) fn valid_json_number(raw: &str) -> bool {
    let b = raw.as_bytes();
    let mut i = 0;
    if i < b.len() && b[i] == b'-' {
        i += 1;
    }
    if i >= b.len() {
        return false;
    }
    if b[i] == b'0' {
        i += 1;
    } else if b[i].is_ascii_digit() {
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
    } else {
        return false;
    }
    if i < b.len() && b[i] == b'.' {
        i += 1;
        if i >= b.len() || !b[i].is_ascii_digit() {
            return false;
        }
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        i += 1;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            i += 1;
        }
        if i >= b.len() || !b[i].is_ascii_digit() {
            return false;
        }
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
    }
    i == b.len()
}

struct JsonParser<'a> {
    text: &'a str,
    pos: usize,
    nodes: usize,
}

impl<'a> JsonParser<'a> {
    fn err(&self, message: &str) -> JsonError {
        JsonError::at(self.pos, message)
    }
    fn peek(&self) -> Option<char> {
        self.text[self.pos..].chars().next()
    }
    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            self.pos += 1;
        }
    }
    fn expect(&mut self, want: char) -> Result<(), JsonError> {
        self.skip_ws();
        if self.bump() == Some(want) {
            Ok(())
        } else {
            Err(self.err(&format!("expected {want:?}")))
        }
    }
    fn value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > MAX_JSON_DEPTH {
            return Err(self.err("JSON nesting too deep"));
        }
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > MAX_JSON_NODES {
            return Err(self.err("JSON node count exceeds cap"));
        }
        self.skip_ws();
        match self.peek() {
            Some('{') => {
                self.pos += 1;
                let mut members: Vec<(String, JsonValue)> = Vec::new();
                // Duplicate-key index (proof17: linear find
                // per member was quadratic on wide objects).
                let mut index: HashMap<String, usize> = HashMap::new();
                self.skip_ws();
                if self.peek() == Some('}') {
                    self.pos += 1;
                    return Ok(JsonValue::Object(members));
                }
                loop {
                    self.skip_ws();
                    if self.peek() != Some('"') {
                        return Err(self.err("expected object key string"));
                    }
                    let key = self.string()?;
                    self.expect(':')?;
                    let member = self.value(depth + 1)?;
                    // Duplicate keys: later wins, first position kept.
                    if let Some(&slot) = index.get(&key) {
                        members[slot].1 = member;
                    } else {
                        index.insert(key.clone(), members.len());
                        members.push((key, member));
                    }
                    self.skip_ws();
                    match self.bump() {
                        Some(',') => continue,
                        Some('}') => break,
                        _ => return Err(self.err("expected ',' or '}' in object")),
                    }
                }
                Ok(JsonValue::Object(members))
            }
            Some('[') => {
                self.pos += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek() == Some(']') {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.skip_ws();
                    match self.bump() {
                        Some(',') => continue,
                        Some(']') => break,
                        _ => return Err(self.err("expected ',' or ']' in array")),
                    }
                }
                Ok(JsonValue::Array(items))
            }
            Some('"') => Ok(JsonValue::String(self.string()?)),
            Some('t') => self.literal("true", JsonValue::Bool(true)),
            Some('f') => self.literal("false", JsonValue::Bool(false)),
            Some('n') => self.literal("null", JsonValue::Null),
            Some(c) if c == '-' || c.is_ascii_digit() => self.number(),
            _ => Err(self.err("unexpected character")),
        }
    }
    fn literal(&mut self, word: &str, value: JsonValue) -> Result<JsonValue, JsonError> {
        if self.text[self.pos..].starts_with(word) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(self.err("invalid literal"))
        }
    }
    fn number(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        while matches!(self.peek(), Some(c) if c.is_ascii_digit() || matches!(c, '-' | '+' | '.' | 'e' | 'E'))
        {
            self.pos += 1;
        }
        let raw = &self.text[start..self.pos];
        if valid_json_number(raw) {
            Ok(JsonValue::Number(raw.to_string()))
        } else {
            Err(JsonError::at(start, "invalid number"))
        }
    }
    fn hex4(&mut self) -> Result<u32, JsonError> {
        let mut value: u32 = 0;
        for _ in 0..4 {
            let c = self
                .bump()
                .ok_or_else(|| self.err("truncated \\u escape"))?;
            let digit = c
                .to_digit(16)
                .ok_or_else(|| self.err("invalid hex in \\u escape"))?;
            value = value * 16 + digit;
        }
        Ok(value)
    }
    fn string(&mut self) -> Result<String, JsonError> {
        // Caller verified the opening quote.
        self.pos += 1;
        let mut out = String::new();
        loop {
            let c = self.bump().ok_or_else(|| self.err("unterminated string"))?;
            match c {
                '"' => break,
                '\\' => {
                    let esc = self.bump().ok_or_else(|| self.err("unterminated escape"))?;
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let first = self.hex4()?;
                            if (0xD800..0xDC00).contains(&first) {
                                // High surrogate: a low one must follow.
                                if self.bump() != Some('\\') || self.bump() != Some('u') {
                                    return Err(self.err("lone high surrogate"));
                                }
                                let second = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&second) {
                                    return Err(self.err("invalid low surrogate"));
                                }
                                let scalar = 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00);
                                out.push(
                                    char::from_u32(scalar)
                                        .ok_or_else(|| self.err("invalid scalar"))?,
                                );
                            } else if (0xDC00..0xE000).contains(&first) {
                                return Err(self.err("lone low surrogate"));
                            } else {
                                out.push(
                                    char::from_u32(first)
                                        .ok_or_else(|| self.err("invalid scalar"))?,
                                );
                            }
                        }
                        _ => return Err(self.err("invalid escape")),
                    }
                }
                c if (c as u32) < 0x20 => {
                    return Err(self.err("control character in string"));
                }
                c => out.push(c),
            }
            if out.len() > MAX_LEAP17_BYTES {
                return Err(self.err("string exceeds cap"));
            }
        }
        Ok(out)
    }
}

/// Parse JSON text into a value. Input, depth and node caps apply.
pub fn parse_json(text: &str) -> Result<JsonValue, JsonError> {
    if text.len() > MAX_LEAP17_BYTES {
        return Err(JsonError::plain("JSON input exceeds cap"));
    }
    let mut parser = JsonParser {
        text,
        pos: 0,
        nodes: 0,
    };
    let value = parser.value(1)?;
    parser.skip_ws();
    if parser.pos != text.len() {
        return Err(parser.err("trailing characters after JSON value"));
    }
    Ok(value)
}

fn write_json_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_json(out: &mut String, value: &JsonValue, pretty: bool, depth: usize) {
    // Depth was validated <= MAX_JSON_DEPTH before this runs.
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonValue::Number(raw) => out.push_str(raw),
        JsonValue::String(s) => write_json_string(out, s),
        JsonValue::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                if pretty {
                    out.push('\n');
                    out.push_str(&"  ".repeat(depth + 1));
                }
                write_json(out, item, pretty, depth + 1);
            }
            if pretty {
                out.push('\n');
                out.push_str(&"  ".repeat(depth));
            }
            out.push(']');
        }
        JsonValue::Object(members) => {
            if members.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push('{');
            for (i, (k, v)) in members.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                if pretty {
                    out.push('\n');
                    out.push_str(&"  ".repeat(depth + 1));
                }
                write_json_string(out, k);
                out.push(':');
                if pretty {
                    out.push(' ');
                }
                write_json(out, v, pretty, depth + 1);
            }
            if pretty {
                out.push('\n');
                out.push_str(&"  ".repeat(depth));
            }
            out.push('}');
        }
    }
}

/// Total scalar (string/key/number) bytes in a validated
/// value, saturating. Serializers check this *before*
/// writing: per-string and node caps alone let a forged
/// value expand to nodes x string-cap bytes of output
/// before a post-write cap check could refuse it.
pub fn json_scalar_bytes(value: &JsonValue) -> usize {
    let mut total = 0usize;
    let mut stack: Vec<&JsonValue> = vec![value];
    while let Some(v) = stack.pop() {
        match v {
            JsonValue::Number(raw) => total = total.saturating_add(raw.len()),
            JsonValue::String(s) => total = total.saturating_add(s.len()),
            JsonValue::Array(items) => stack.extend(items.iter()),
            JsonValue::Object(members) => {
                for (k, member) in members {
                    total = total.saturating_add(k.len());
                    stack.push(member);
                }
            }
            JsonValue::Null | JsonValue::Bool(_) => {}
        }
    }
    total
}

/// Serialize a value (validating forged values first). Output is
/// capped; pretty uses two-space indent.
pub fn serialize_json(value: &JsonValue, pretty: bool) -> Result<String, JsonError> {
    validate_json_value(value)?;
    if json_scalar_bytes(value) > MAX_LEAP17_BYTES.saturating_mul(4) {
        return Err(JsonError::plain("serialized JSON exceeds cap"));
    }
    let mut out = String::new();
    write_json(&mut out, value, pretty, 0);
    if out.len() > MAX_LEAP17_BYTES.saturating_mul(4) {
        return Err(JsonError::plain("serialized JSON exceeds cap"));
    }
    Ok(out)
}

/// Escape one reference token for an RFC 6901 pointer.
pub fn pointer_escape(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

fn pointer_tokens(pointer: &str) -> Result<Vec<String>, JsonError> {
    if pointer.is_empty() {
        return Ok(Vec::new());
    }
    if !pointer.starts_with('/') {
        return Err(JsonError::plain(
            "JSON pointer must be empty or start with '/'",
        ));
    }
    if pointer.len() > MAX_LEAP17_BYTES {
        return Err(JsonError::plain("JSON pointer exceeds cap"));
    }
    let mut tokens = Vec::new();
    for raw in pointer[1..].split('/') {
        // Validate escapes before unescaping: '~' only as ~0/~1.
        let mut token = String::with_capacity(raw.len());
        let mut chars = raw.chars();
        while let Some(c) = chars.next() {
            if c == '~' {
                match chars.next() {
                    Some('0') => token.push('~'),
                    Some('1') => token.push('/'),
                    _ => return Err(JsonError::plain("invalid '~' escape in pointer")),
                }
            } else {
                token.push(c);
            }
        }
        tokens.push(token);
        if tokens.len() > MAX_JSON_DEPTH {
            return Err(JsonError::plain("JSON pointer too deep"));
        }
    }
    Ok(tokens)
}

fn array_index(token: &str, len: usize, allow_end: bool) -> Result<usize, JsonError> {
    if token == "-" {
        if allow_end {
            return Ok(len);
        }
        return Err(JsonError::plain("'-' does not name an existing element"));
    }
    if token.is_empty()
        || !token.bytes().all(|b| b.is_ascii_digit())
        || (token.len() > 1 && token.starts_with('0'))
    {
        return Err(JsonError::plain(format!("invalid array index {token:?}")));
    }
    let index: usize = token
        .parse()
        .map_err(|_| JsonError::plain("array index overflow"))?;
    let limit = if allow_end {
        len
    } else {
        len.saturating_sub(1)
    };
    if len == 0 && !allow_end || index > limit {
        return Err(JsonError::plain("array index out of bounds"));
    }
    Ok(index)
}

/// Resolve an RFC 6901 pointer. `Ok(None)` = path does not exist;
/// malformed pointers and type mismatches are errors.
pub fn json_pointer_get<'a>(
    value: &'a JsonValue,
    pointer: &str,
) -> Result<Option<&'a JsonValue>, JsonError> {
    validate_json_value(value)?;
    let mut current = value;
    for token in pointer_tokens(pointer)? {
        match current {
            JsonValue::Object(_) => match current.get(&token) {
                Some(next) => current = next,
                None => return Ok(None),
            },
            JsonValue::Array(items) => {
                let index = array_index(&token, items.len(), false)?;
                current = &items[index];
            }
            _ => return Err(JsonError::plain("pointer descends into a scalar")),
        }
    }
    Ok(Some(current))
}

fn pointer_parent_mut<'a>(
    root: &'a mut JsonValue,
    tokens: &[String],
) -> Result<&'a mut JsonValue, JsonError> {
    let mut current = root;
    for token in tokens {
        current = match current {
            JsonValue::Object(members) => members
                .iter_mut()
                .find(|(k, _)| k == token)
                .map(|(_, v)| v)
                .ok_or_else(|| JsonError::plain("patch path does not exist"))?,
            JsonValue::Array(items) => {
                let index = array_index(token, items.len(), false)?;
                &mut items[index]
            }
            _ => return Err(JsonError::plain("patch path descends into a scalar")),
        };
    }
    Ok(current)
}

fn patch_add(root: &mut JsonValue, tokens: &[String], value: JsonValue) -> Result<(), JsonError> {
    let Some((last, parents)) = tokens.split_last() else {
        *root = value;
        return Ok(());
    };
    let parent = pointer_parent_mut(root, parents)?;
    match parent {
        JsonValue::Object(members) => {
            if let Some(slot) = members.iter_mut().find(|(k, _)| k == last) {
                slot.1 = value;
            } else {
                members.push((last.clone(), value));
            }
            Ok(())
        }
        JsonValue::Array(items) => {
            let index = array_index(last, items.len(), true)?;
            items.insert(index, value);
            Ok(())
        }
        _ => Err(JsonError::plain("patch 'add' parent is not a container")),
    }
}

fn patch_remove(root: &mut JsonValue, tokens: &[String]) -> Result<JsonValue, JsonError> {
    let Some((last, parents)) = tokens.split_last() else {
        return Ok(std::mem::replace(root, JsonValue::Null));
    };
    let parent = pointer_parent_mut(root, parents)?;
    match parent {
        JsonValue::Object(members) => {
            let pos = members
                .iter()
                .position(|(k, _)| k == last)
                .ok_or_else(|| JsonError::plain("patch 'remove' target missing"))?;
            Ok(members.remove(pos).1)
        }
        JsonValue::Array(items) => {
            let index = array_index(last, items.len(), false)?;
            Ok(items.remove(index))
        }
        _ => Err(JsonError::plain("patch 'remove' parent is not a container")),
    }
}

/// Apply an RFC 6902 patch. The document is not mutated; the
/// patched clone is returned. Any failing operation fails the
/// whole patch (no partial result). Work is budgeted as
/// operations × document nodes plus copied-subtree sizes.
pub fn apply_json_patch(document: &JsonValue, patch: &JsonValue) -> Result<JsonValue, JsonError> {
    let doc_nodes = validate_json_value(document)? as u64;
    validate_json_value(patch)?;
    let JsonValue::Array(ops) = patch else {
        return Err(JsonError::plain("JSON patch must be an array"));
    };
    if ops.len() > MAX_PATCH_OPS {
        return Err(JsonError::plain("JSON patch exceeds operation cap"));
    }
    let mut work: u64 = 0;
    let mut charge = |amount: u64| -> Result<(), JsonError> {
        work = work.saturating_add(amount);
        if work > MAX_PATCH_WORK {
            return Err(JsonError::plain("JSON patch work budget exceeded"));
        }
        Ok(())
    };
    // Charge the initial clone's scalar bytes (proof18:
    // an empty patch cloned the whole document uncharged,
    // unlike merge_patch).
    charge(json_scalar_bytes(document) as u64 + json_scalar_bytes(patch) as u64)?;
    let mut root = document.clone();
    for op in ops {
        charge(doc_nodes.max(1))?;
        let JsonValue::Object(_) = op else {
            return Err(JsonError::plain("patch operation must be an object"));
        };
        let name = op
            .get("op")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| JsonError::plain("patch operation missing 'op'"))?;
        let path = op
            .get("path")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| JsonError::plain("patch operation missing 'path'"))?;
        let tokens = pointer_tokens(path)?;
        match name {
            "add" | "replace" | "test" => {
                let value = op
                    .get("value")
                    .ok_or_else(|| JsonError::plain("patch operation missing 'value'"))?;
                // Charge scalar bytes, not just nodes
                // (proof16: copying a 1 MB string charged
                // ~6 work units, so 64 copies cloned 64 MB
                // inside the 8M budget).
                charge(validate_json_value(value)? as u64 + json_scalar_bytes(value) as u64)?;
                match name {
                    "add" => patch_add(&mut root, &tokens, value.clone())?,
                    "replace" => {
                        // Target must exist first.
                        if json_pointer_get(&root, path)?.is_none() {
                            return Err(JsonError::plain("patch 'replace' target missing"));
                        }
                        if tokens.is_empty() {
                            root = value.clone();
                        } else {
                            let (last, parents) = tokens.split_last().unwrap();
                            let parent = pointer_parent_mut(&mut root, parents)?;
                            match parent {
                                JsonValue::Object(members) => {
                                    if let Some(slot) = members.iter_mut().find(|(k, _)| k == last)
                                    {
                                        slot.1 = value.clone();
                                    }
                                }
                                JsonValue::Array(items) => {
                                    let index = array_index(last, items.len(), false)?;
                                    items[index] = value.clone();
                                }
                                _ => {
                                    return Err(JsonError::plain(
                                        "patch 'replace' parent is not a container",
                                    ));
                                }
                            }
                        }
                    }
                    _ => {
                        let actual = json_pointer_get(&root, path)?
                            .ok_or_else(|| JsonError::plain("patch 'test' target missing"))?;
                        if !actual.json_eq(value) {
                            return Err(JsonError::plain("patch 'test' failed"));
                        }
                    }
                }
            }
            "remove" => {
                if tokens.is_empty() {
                    return Err(JsonError::plain("cannot remove the document root"));
                }
                patch_remove(&mut root, &tokens)?;
            }
            "move" | "copy" => {
                let from = op
                    .get("from")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| JsonError::plain("patch operation missing 'from'"))?;
                let from_tokens = pointer_tokens(from)?;
                if name == "move"
                    && tokens.len() > from_tokens.len()
                    && tokens[..from_tokens.len()] == from_tokens[..]
                {
                    return Err(JsonError::plain("cannot move a value into its own child"));
                }
                let source = json_pointer_get(&root, from)?
                    .ok_or_else(|| JsonError::plain("patch source missing"))?;
                // Charge before cloning (see add above).
                charge(validate_json_value(source)? as u64 + json_scalar_bytes(source) as u64)?;
                let value = source.clone();
                if name == "move" {
                    if tokens == from_tokens {
                        continue;
                    }
                    patch_remove(&mut root, &from_tokens)?;
                }
                patch_add(&mut root, &tokens, value)?;
            }
            other => {
                return Err(JsonError::plain(format!("unknown patch op {other:?}")));
            }
        }
        // Re-validate growth so a patch cannot inflate past
        // caps, charging its cost (proof21: validation
        // rehashed every key after every op, uncharged, so
        // ops x key-bytes escaped the work budget).
        charge(json_scalar_bytes(&root) as u64 + doc_nodes)?;
        validate_json_value(&root)?;
    }
    Ok(root)
}

/// RFC 7396 JSON Merge Patch.
pub fn merge_patch(target: &JsonValue, patch: &JsonValue) -> Result<JsonValue, JsonError> {
    validate_json_value(target)?;
    validate_json_value(patch)?;
    // Scalar bytes cloned by the merge count against the
    // same budget as patch copies (proof16).
    let mut work: u64 = json_scalar_bytes(target) as u64 + json_scalar_bytes(patch) as u64;
    if work > MAX_PATCH_WORK {
        return Err(JsonError::plain("merge patch work budget exceeded"));
    }
    fn merge(
        target: &JsonValue,
        patch: &JsonValue,
        depth: usize,
        work: &mut u64,
    ) -> Result<JsonValue, JsonError> {
        if depth > MAX_JSON_DEPTH {
            return Err(JsonError::plain("merge patch nesting too deep"));
        }
        *work = work.saturating_add(1);
        if *work > MAX_PATCH_WORK {
            return Err(JsonError::plain("merge patch work budget exceeded"));
        }
        let JsonValue::Object(patch_members) = patch else {
            return Ok(patch.clone());
        };
        // Indexed members (proof18: retain/find per patch
        // key was quadratic on wide objects). Tombstones
        // preserve member order for null deletions.
        // Charge the level clone (proof21: every level
        // cloned all members incl. the nested subtree,
        // scalar bytes charged only once overall).
        *work = work.saturating_add(json_scalar_bytes(target) as u64);
        if *work > MAX_PATCH_WORK {
            return Err(JsonError::plain("merge patch work budget exceeded"));
        }
        let mut members: Vec<Option<(String, JsonValue)>> = match target {
            JsonValue::Object(existing) => existing.iter().cloned().map(Some).collect(),
            _ => Vec::new(),
        };
        let mut index: std::collections::HashMap<String, usize> = members
            .iter()
            .enumerate()
            .filter_map(|(pos, m)| m.as_ref().map(|(k, _)| (k.clone(), pos)))
            .collect();
        for (key, patch_value) in patch_members {
            if matches!(patch_value, JsonValue::Null) {
                if let Some(pos) = index.remove(key) {
                    members[pos] = None;
                }
            } else {
                let current = index
                    .get(key)
                    .and_then(|&pos| members[pos].as_ref())
                    .map(|(_, v)| v.clone())
                    .unwrap_or(JsonValue::Null);
                let merged = merge(&current, patch_value, depth + 1, work)?;
                match index.get(key) {
                    Some(&pos) => members[pos] = Some((key.clone(), merged)),
                    None => {
                        index.insert(key.clone(), members.len());
                        members.push(Some((key.clone(), merged)));
                    }
                }
            }
        }
        let members: Vec<(String, JsonValue)> = members.into_iter().flatten().collect();
        Ok(JsonValue::Object(members))
    }
    let result = merge(target, patch, 1, &mut work)?;
    validate_json_value(&result)?;
    Ok(result)
}

/// Structural diff emitting an RFC 6902 patch that turns `before`
/// into `after`. Objects diff per key; arrays diff index-wise
/// (extra tail elements added/removed) — honest, not minimal.
pub fn diff_json_patch(before: &JsonValue, after: &JsonValue) -> Result<JsonValue, JsonError> {
    validate_json_value(before)?;
    validate_json_value(after)?;
    fn op(name: &str, path: &str, value: Option<&JsonValue>) -> JsonValue {
        let mut members = vec![
            ("op".to_string(), JsonValue::String(name.to_string())),
            ("path".to_string(), JsonValue::String(path.to_string())),
        ];
        if let Some(v) = value {
            members.push(("value".to_string(), v.clone()));
        }
        JsonValue::Object(members)
    }
    fn walk(
        before: &JsonValue,
        after: &JsonValue,
        path: &str,
        ops: &mut Vec<JsonValue>,
        depth: usize,
    ) -> Result<(), JsonError> {
        if depth > MAX_JSON_DEPTH || ops.len() > MAX_PATCH_OPS {
            return Err(JsonError::plain("diff exceeds caps"));
        }
        // No whole-subtree json_eq pre-check (proof21: it
        // rehashed every nested key at every ancestor,
        // depth^2 work). Structural recursion finds
        // equality; scalars compare in the fallthrough.
        match (before, after) {
            (JsonValue::Object(a), JsonValue::Object(b)) => {
                // Indexed lookups (proof18: find/any per key
                // was quadratic on wide objects).
                let b_index: std::collections::HashMap<&str, &JsonValue> =
                    b.iter().map(|(k, v)| (k.as_str(), v)).collect();
                let a_keys: std::collections::HashSet<&str> =
                    a.iter().map(|(k, _)| k.as_str()).collect();
                for (k, v) in a {
                    let child = format!("{path}/{}", pointer_escape(k));
                    match b_index.get(k.as_str()) {
                        Some(v2) => walk(v, v2, &child, ops, depth + 1)?,
                        None => ops.push(op("remove", &child, None)),
                    }
                }
                for (k, v) in b {
                    if !a_keys.contains(k.as_str()) {
                        let child = format!("{path}/{}", pointer_escape(k));
                        ops.push(op("add", &child, Some(v)));
                    }
                }
                Ok(())
            }
            (JsonValue::Array(a), JsonValue::Array(b)) => {
                let common = a.len().min(b.len());
                for i in 0..common {
                    walk(&a[i], &b[i], &format!("{path}/{i}"), ops, depth + 1)?;
                }
                // Remove tail high-to-low so indices stay valid.
                for i in (b.len()..a.len()).rev() {
                    ops.push(op("remove", &format!("{path}/{i}"), None));
                }
                for (i, v) in b.iter().enumerate().skip(a.len()) {
                    ops.push(op("add", &format!("{path}/{i}"), Some(v)));
                }
                Ok(())
            }
            _ => {
                if !before.json_eq(after) {
                    ops.push(op("replace", path, Some(after)));
                }
                Ok(())
            }
        }
    }
    let mut ops = Vec::new();
    walk(before, after, "", &mut ops, 1)?;
    if ops.len() > MAX_PATCH_OPS {
        return Err(JsonError::plain("diff exceeds operation cap"));
    }
    Ok(JsonValue::Array(ops))
}

// =====================================================================
// 2. Mustache templates over the JSON value model
// =====================================================================

/// Cap on one template (and each partial), in bytes.
pub const MAX_TEMPLATE_BYTES: usize = 256 * 1024;
/// Deepest section/partial nesting.
pub const MAX_TEMPLATE_DEPTH: usize = 64;
/// Most partials accepted.
pub const MAX_PARTIALS: usize = 256;
/// Render work budget: one step per node visit, per section
/// iteration and per 64 output bytes. A section over a huge
/// array, or partials including each other, charge against it
/// and fail closed instead of expanding without bound.
pub const MAX_TEMPLATE_WORK: u64 = 2_000_000;
/// Cap on rendered output bytes.
pub const MAX_TEMPLATE_OUTPUT: usize = 1024 * 1024;

simple_error!(TemplateError, terr);

#[derive(Clone, Debug)]
enum TNode {
    Text(String),
    Var {
        name: String,
        escaped: bool,
    },
    Section {
        name: String,
        inverted: bool,
        children: Vec<TNode>,
    },
    Partial {
        name: String,
        indent: String,
    },
}

/// Compile a template to nodes. `delims` changes are compile-time.
fn compile_template(source: &str) -> Result<Vec<TNode>, TemplateError> {
    if source.len() > MAX_TEMPLATE_BYTES {
        return Err(terr("template exceeds cap"));
    }
    // Stack of (section name, inverted, nodes); root has empty name.
    let mut stack: Vec<(String, bool, Vec<TNode>)> = vec![(String::new(), false, Vec::new())];
    let mut open = "{{".to_string();
    let mut close = "}}".to_string();
    let mut rest = source;
    let mut node_count: usize = 0;
    let push_node = |stack: &mut Vec<(String, bool, Vec<TNode>)>, node: TNode| {
        if let Some(top) = stack.last_mut() {
            top.2.push(node);
        }
    };
    while let Some(start) = rest.find(&open) {
        node_count = node_count.saturating_add(1);
        if node_count > 100_000 {
            return Err(terr("template node count exceeds cap"));
        }
        let before = &rest[..start];
        let after_open = &rest[start + open.len()..];
        // Triple mustache only with default delimiters.
        // `consumed` = bytes of `after_open` the whole tag takes.
        let (raw_tag, consumed, triple) = if open == "{{" && after_open.starts_with('{') {
            match after_open.find("}}}") {
                Some(end) => (&after_open[1..end], end + 3, true),
                None => return Err(terr("unclosed {{{ tag")),
            }
        } else {
            match after_open.find(&close) {
                Some(end) => (&after_open[..end], end + close.len(), false),
                None => return Err(terr("unclosed template tag")),
            }
        };
        let tag = raw_tag.trim();
        let sigil = tag.chars().next().unwrap_or(' ');
        let standalone_kind = matches!(sigil, '#' | '^' | '/' | '!' | '>' | '=');
        // Standalone line: only whitespace before on the line and
        // only whitespace + newline after the tag.
        let line_start = before.rfind('\n').map(|i| i + 1).unwrap_or(0);
        let indent = &before[line_start..];
        let after_tag = &after_open[consumed..];
        let standalone =
            standalone_kind && !triple && indent.chars().all(|c| c == ' ' || c == '\t') && {
                let trimmed = after_tag.trim_start_matches([' ', '\t']);
                trimmed.starts_with('\n') || trimmed.starts_with("\r\n") || trimmed.is_empty()
            };
        if standalone {
            let text = &before[..line_start];
            if !text.is_empty() {
                push_node(&mut stack, TNode::Text(text.to_string()));
            }
            let trimmed = after_tag.trim_start_matches([' ', '\t']);
            rest = if let Some(stripped) = trimmed.strip_prefix("\r\n") {
                stripped
            } else if let Some(stripped) = trimmed.strip_prefix('\n') {
                stripped
            } else {
                trimmed
            };
        } else {
            if !before.is_empty() {
                push_node(&mut stack, TNode::Text(before.to_string()));
            }
            rest = after_tag;
        }
        // Strip the sigil by char, not byte: tag[1..] panicked
        // on empty tags and multibyte-leading names (proof14).
        if tag.is_empty() {
            return Err(terr("empty template tag"));
        }
        let name = if matches!(sigil, '#' | '^' | '/' | '!' | '>' | '=' | '&') {
            tag[sigil.len_utf8()..].trim().to_string()
        } else {
            tag.to_string()
        };
        // proof17: a 255 KB tag name made one compiled node
        // cost ~510 KB to clone per partial inclusion while
        // charging 1 work unit.
        if name.len() > 4_096 {
            return Err(terr("template tag name exceeds cap"));
        }
        match sigil {
            '!' => {}
            '#' | '^' => {
                if name.is_empty() {
                    return Err(terr("section with empty name"));
                }
                if stack.len() > MAX_TEMPLATE_DEPTH {
                    return Err(terr("template section nesting too deep"));
                }
                stack.push((name, sigil == '^', Vec::new()));
            }
            '/' => {
                if stack.len() <= 1 {
                    return Err(terr(format!("closing unopened section {name:?}")));
                }
                let (section_name, inverted, children) = stack.pop().unwrap_or_default();
                if section_name != name {
                    return Err(terr(format!("section {section_name:?} closed by {name:?}")));
                }
                push_node(
                    &mut stack,
                    TNode::Section {
                        name: section_name,
                        inverted,
                        children,
                    },
                );
            }
            '>' => {
                if name.is_empty() {
                    return Err(terr("partial with empty name"));
                }
                push_node(
                    &mut stack,
                    TNode::Partial {
                        name,
                        indent: if standalone {
                            indent.to_string()
                        } else {
                            String::new()
                        },
                    },
                );
            }
            '=' => {
                // {{=<% %>=}} — tag body ends with '='.
                let body = name.as_str();
                let Some(body) = body.strip_suffix('=') else {
                    return Err(terr("malformed delimiter-change tag"));
                };
                let parts: Vec<&str> = body.trim().split_whitespace().collect();
                if parts.len() != 2 || parts.iter().any(|p| p.is_empty() || p.contains('=')) {
                    return Err(terr("delimiter change needs two delimiters"));
                }
                open = parts[0].to_string();
                close = parts[1].to_string();
            }
            '&' => {
                if name.is_empty() {
                    return Err(terr("variable with empty name"));
                }
                push_node(
                    &mut stack,
                    TNode::Var {
                        name,
                        escaped: false,
                    },
                )
            }
            _ => push_node(
                &mut stack,
                TNode::Var {
                    name: tag.to_string(),
                    escaped: !triple,
                },
            ),
        }
    }
    if !rest.is_empty() {
        push_node(&mut stack, TNode::Text(rest.to_string()));
    }
    if stack.len() != 1 {
        let name = stack.last().map(|(n, _, _)| n.clone()).unwrap_or_default();
        return Err(terr(format!("unclosed section {name:?}")));
    }
    Ok(stack.pop().map(|(_, _, nodes)| nodes).unwrap_or_default())
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '/' => out.push_str("&#x2F;"),
            c => out.push(c),
        }
    }
    out
}

fn lookup<'a>(stack: &[&'a JsonValue], name: &str, scanned: &mut u64) -> Option<&'a JsonValue> {
    // Charge members scanned (proof17: context x vars
    // product escaped the work budget).
    fn get_charged<'a>(
        value: &'a JsonValue,
        key: &str,
        scanned: &mut u64,
    ) -> Option<&'a JsonValue> {
        match value {
            JsonValue::Object(members) => {
                for (k, v) in members {
                    *scanned = scanned.saturating_add(1);
                    if k == key {
                        return Some(v);
                    }
                }
                None
            }
            _ => None,
        }
    }
    if name == "." {
        return stack.last().copied();
    }
    let mut parts = name.split('.');
    let first = parts.next()?;
    // First segment resolves up the context stack; the rest
    // descend strictly (Mustache dotted-name rule).
    let mut current: Option<&JsonValue> = None;
    for context in stack.iter().rev() {
        if let Some(found) = get_charged(context, first, scanned) {
            current = Some(found);
            break;
        }
    }
    let mut current = current?;
    for part in parts {
        current = get_charged(current, part, scanned)?;
    }
    Some(current)
}

fn render_scalar(value: &JsonValue) -> String {
    match value {
        JsonValue::Null => String::new(),
        JsonValue::Bool(b) => b.to_string(),
        JsonValue::Number(raw) => raw.clone(),
        JsonValue::String(s) => s.clone(),
        JsonValue::Array(_) | JsonValue::Object(_) => String::new(),
    }
}

struct Renderer<'a> {
    partials: &'a [(String, String)],
    compiled: HashMap<String, std::rc::Rc<Vec<TNode>>>,
    work: u64,
    out: String,
}

impl<'a> Renderer<'a> {
    fn charge(&mut self, amount: u64) -> Result<(), TemplateError> {
        self.work = self.work.saturating_add(amount);
        if self.work > MAX_TEMPLATE_WORK {
            return Err(terr("template render work budget exceeded"));
        }
        Ok(())
    }
    fn emit(&mut self, text: &str) -> Result<(), TemplateError> {
        self.charge((text.len() as u64) / 64 + 1)?;
        if self.out.len().saturating_add(text.len()) > MAX_TEMPLATE_OUTPUT {
            return Err(terr("template output exceeds cap"));
        }
        self.out.push_str(text);
        Ok(())
    }
    fn render_nodes(
        &mut self,
        nodes: &[TNode],
        stack: &mut Vec<&'a JsonValue>,
        depth: usize,
    ) -> Result<(), TemplateError> {
        if depth > MAX_TEMPLATE_DEPTH {
            return Err(terr("template expansion too deep"));
        }
        for node in nodes {
            self.charge(1)?;
            match node {
                TNode::Text(text) => self.emit(text)?,
                TNode::Var { name, escaped } => {
                    let mut scanned = 0u64;
                    let found = lookup(stack, name, &mut scanned);
                    self.charge(scanned)?;
                    if let Some(value) = found {
                        let rendered = render_scalar(value);
                        if *escaped {
                            let safe = escape_html(&rendered);
                            self.emit(&safe)?;
                        } else {
                            self.emit(&rendered)?;
                        }
                    }
                }
                TNode::Section {
                    name,
                    inverted,
                    children,
                } => {
                    let mut scanned = 0u64;
                    let value = lookup(stack, name, &mut scanned);
                    self.charge(scanned)?;
                    let truthy = value.is_some_and(|v| v.is_truthy());
                    if *inverted {
                        if !truthy {
                            self.render_nodes(children, stack, depth + 1)?;
                        }
                        continue;
                    }
                    match value {
                        Some(JsonValue::Array(items)) => {
                            for item in items {
                                // Charge per iteration: array length
                                // × subtree is the expansion product.
                                self.charge(1 + children.len() as u64)?;
                                stack.push(item);
                                let result = self.render_nodes(children, stack, depth + 1);
                                stack.pop();
                                result?;
                            }
                        }
                        Some(object @ JsonValue::Object(_)) => {
                            stack.push(object);
                            let result = self.render_nodes(children, stack, depth + 1);
                            stack.pop();
                            result?;
                        }
                        Some(scalar) if scalar.is_truthy() => {
                            stack.push(scalar);
                            let result = self.render_nodes(children, stack, depth + 1);
                            stack.pop();
                            result?;
                        }
                        _ => {}
                    }
                }
                TNode::Partial { name, indent } => {
                    // Borrow the source and share compiled
                    // nodes via Rc (proof17: source + nodes
                    // were deep-cloned per inclusion).
                    let source: &'a str = self
                        .partials
                        .iter()
                        .find(|(n, _)| n == name)
                        .map(|(_, s)| s.as_str())
                        .ok_or_else(|| terr(format!("unknown partial {name:?}")))?;
                    if !self.compiled.contains_key(name) {
                        let nodes = compile_template(source)?;
                        self.compiled.insert(name.clone(), std::rc::Rc::new(nodes));
                    }
                    let nodes = self
                        .compiled
                        .get(name)
                        .cloned()
                        .unwrap_or_else(|| std::rc::Rc::new(Vec::new()));
                    self.charge(nodes.len() as u64 + (source.len() as u64) / 64)?;
                    if indent.is_empty() {
                        self.render_nodes(&nodes, stack, depth + 1)?;
                    } else {
                        // Render aside, then re-indent every line.
                        let saved = std::mem::take(&mut self.out);
                        let result = self.render_nodes(&nodes, stack, depth + 1);
                        let rendered = std::mem::replace(&mut self.out, saved);
                        result?;
                        let mut first = true;
                        for line in rendered.split_inclusive('\n') {
                            if first || !line.is_empty() {
                                self.emit(indent)?;
                            }
                            first = false;
                            self.emit(line)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// Render a Mustache template against a JSON context. Partials
/// are `(name, source)` pairs; forged context/partial lists are
/// validated and capped before any expansion.
pub fn render_template(
    template: &str,
    context: &JsonValue,
    partials: &[(String, String)],
) -> Result<String, TemplateError> {
    validate_json_value(context).map_err(|e| terr(e.message))?;
    if partials.len() > MAX_PARTIALS {
        return Err(terr("too many partials"));
    }
    let mut partial_bytes: usize = 0;
    for (name, source) in partials {
        if name.is_empty() || name.len() > 256 {
            return Err(terr("invalid partial name"));
        }
        partial_bytes = partial_bytes.saturating_add(source.len());
        if source.len() > MAX_TEMPLATE_BYTES || partial_bytes > MAX_TEMPLATE_BYTES * 4 {
            return Err(terr("partials exceed cap"));
        }
    }
    let nodes = compile_template(template)?;
    let mut renderer = Renderer {
        partials,
        compiled: HashMap::new(),
        work: 0,
        out: String::new(),
    };
    let mut stack = vec![context];
    renderer.render_nodes(&nodes, &mut stack, 0)?;
    Ok(renderer.out)
}

// =====================================================================
// 3. Glob (extglob) + brace expansion
// =====================================================================

/// Cap on one glob pattern / brace pattern, in bytes.
pub const MAX_GLOB_BYTES: usize = 8_192;
/// Cap on one path matched, in bytes.
pub const MAX_GLOB_PATH_BYTES: usize = 8_192;
/// Match step budget (extglob repetition is the blow-up risk).
pub const MAX_GLOB_WORK: u64 = 500_000;
/// Aggregate work budget for one `glob_filter` call
/// (proof18: the per-match budget reset per path).
pub const MAX_GLOB_FILTER_WORK: u64 = 2_000_000;
/// Cap on brace-expansion results.
pub const MAX_BRACE_RESULTS: usize = 4_096;
/// Cap on total brace-expansion output bytes (the product cap).
pub const MAX_BRACE_BYTES: usize = 1024 * 1024;
/// Cap on paths one filter call decides.
pub const MAX_GLOB_FILTER_PATHS: usize = 100_000;

/// Glob matching options (plain bools; nothing to forge beyond
/// choosing semantics).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GlobOptions {
    /// `*`/`?`/classes/extglob do not cross `/` (default true).
    pub literal_separator: bool,
    /// ASCII+simple-Unicode case folding (default false).
    pub case_insensitive: bool,
    /// A leading `.` in a path segment must be matched by an
    /// explicit `.` in the pattern (default true).
    pub dot: bool,
}

impl Default for GlobOptions {
    fn default() -> Self {
        GlobOptions {
            literal_separator: true,
            case_insensitive: false,
            dot: true,
        }
    }
}

simple_error!(GlobError, gerr);

#[derive(Clone, Debug)]
enum GToken {
    Lit(char),
    Star,
    Quest,
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
        posix: Vec<&'static str>,
    },
    /// `**` alone: any chars including `/`.
    GlobStar,
    /// Leading `**/`: empty, or anything ending in `/`.
    GlobStarSlash,
    /// Trailing `/**`: empty, or `/` + anything.
    SlashGlobStar,
    /// Middle `/**/`: `/`, or `/` + anything + `/`.
    SlashGlobStarSlash,
    Extglob {
        kind: char, // @ ? * + !
        alts: Vec<Vec<GToken>>,
    },
}

fn parse_class(chars: &[char], start: usize) -> Result<(GToken, usize), GlobError> {
    // chars[start] == '['; returns token and index past ']'.
    let mut i = start + 1;
    let mut negated = false;
    if i < chars.len() && (chars[i] == '!' || chars[i] == '^') {
        negated = true;
        i += 1;
    }
    let mut ranges: Vec<(char, char)> = Vec::new();
    let mut posix: Vec<&'static str> = Vec::new();
    let mut first = true;
    loop {
        if i >= chars.len() {
            return Err(gerr("unterminated character class"));
        }
        if chars[i] == ']' && !first {
            return Ok((
                GToken::Class {
                    negated,
                    ranges,
                    posix,
                },
                i + 1,
            ));
        }
        first = false;
        // POSIX class [:alpha:] etc.
        if chars[i] == '[' && i + 1 < chars.len() && chars[i + 1] == ':' {
            let mut j = i + 2;
            let mut name = String::new();
            while j + 1 < chars.len() && !(chars[j] == ':' && chars[j + 1] == ']') {
                name.push(chars[j]);
                j += 1;
                if name.len() > 16 {
                    return Err(gerr("POSIX class name too long"));
                }
            }
            if j + 1 >= chars.len() {
                return Err(gerr("unterminated POSIX class"));
            }
            let known: &'static str = match name.as_str() {
                "alpha" => "alpha",
                "digit" => "digit",
                "alnum" => "alnum",
                "space" => "space",
                "upper" => "upper",
                "lower" => "lower",
                "punct" => "punct",
                "xdigit" => "xdigit",
                "cntrl" => "cntrl",
                "print" => "print",
                "graph" => "graph",
                "blank" => "blank",
                _ => return Err(gerr(format!("unknown POSIX class {name:?}"))),
            };
            posix.push(known);
            i = j + 2;
            continue;
        }
        let lo = if chars[i] == '\\' && i + 1 < chars.len() {
            i += 1;
            chars[i]
        } else {
            chars[i]
        };
        i += 1;
        if i + 1 < chars.len() && chars[i] == '-' && chars[i + 1] != ']' {
            let hi = if chars[i + 1] == '\\' && i + 2 < chars.len() {
                let c = chars[i + 2];
                i += 3;
                c
            } else {
                let c = chars[i + 1];
                i += 2;
                c
            };
            if hi < lo {
                return Err(gerr("reversed range in character class"));
            }
            ranges.push((lo, hi));
        } else {
            ranges.push((lo, lo));
        }
        if ranges.len() + posix.len() > 512 {
            return Err(gerr("character class too large"));
        }
    }
}

/// Split extglob alternatives at top-level `|`, honouring
/// nesting, classes and escapes. `chars[start]` is just past `(`.
fn split_extglob(chars: &[char], start: usize) -> Result<(Vec<String>, usize), GlobError> {
    let mut alts = Vec::new();
    let mut current = String::new();
    let mut depth: usize = 1;
    let mut i = start;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '\\' if i + 1 < chars.len() => {
                current.push(c);
                current.push(chars[i + 1]);
                i += 2;
            }
            '[' => {
                // Copy the class verbatim (it may contain | or ().
                let (_, next) = parse_class(chars, i)?;
                for ch in &chars[i..next] {
                    current.push(*ch);
                }
                i = next;
            }
            '(' => {
                depth += 1;
                if depth > 32 {
                    return Err(gerr("extglob nesting too deep"));
                }
                current.push(c);
                i += 1;
            }
            ')' => {
                depth -= 1;
                if depth == 0 {
                    alts.push(current);
                    if alts.len() > 64 {
                        return Err(gerr("too many extglob alternatives"));
                    }
                    return Ok((alts, i + 1));
                }
                current.push(c);
                i += 1;
            }
            '|' if depth == 1 => {
                alts.push(std::mem::take(&mut current));
                if alts.len() > 64 {
                    return Err(gerr("too many extglob alternatives"));
                }
                i += 1;
            }
            c => {
                current.push(c);
                i += 1;
            }
        }
    }
    Err(gerr("unterminated extglob group"))
}

fn parse_glob(pattern: &str, depth: usize) -> Result<Vec<GToken>, GlobError> {
    if pattern.len() > MAX_GLOB_BYTES {
        return Err(gerr("glob pattern exceeds cap"));
    }
    if depth > 16 {
        return Err(gerr("glob nesting too deep"));
    }
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        // Extglob: one of @ ? * + ! immediately followed by '('.
        if matches!(c, '@' | '?' | '*' | '+' | '!') && i + 1 < chars.len() && chars[i + 1] == '(' {
            let (alts, next) = split_extglob(&chars, i + 2)?;
            let mut parsed = Vec::new();
            for alt in alts {
                parsed.push(parse_glob(&alt, depth + 1)?);
            }
            tokens.push(GToken::Extglob {
                kind: c,
                alts: parsed,
            });
            i = next;
            continue;
        }
        match c {
            '*' => {
                if i + 1 < chars.len() && chars[i + 1] == '*' {
                    // Collapse a run of stars; ** is special only
                    // as a whole path segment.
                    let mut j = i;
                    while j < chars.len() && chars[j] == '*' {
                        j += 1;
                    }
                    let before_ok = i == 0 || chars[i - 1] == '/';
                    let after_ok = j >= chars.len() || chars[j] == '/';
                    if j - i >= 2 && before_ok && after_ok {
                        // Absorb surrounding slashes into the token.
                        let had_slash_before = matches!(tokens.last(), Some(GToken::Lit('/')));
                        if had_slash_before {
                            tokens.pop();
                        }
                        if j < chars.len() && chars[j] == '/' {
                            j += 1;
                            tokens.push(if had_slash_before {
                                GToken::SlashGlobStarSlash
                            } else {
                                GToken::GlobStarSlash
                            });
                        } else if had_slash_before {
                            tokens.push(GToken::SlashGlobStar);
                        } else {
                            tokens.push(GToken::GlobStar);
                        }
                        i = j;
                        continue;
                    }
                    tokens.push(GToken::Star);
                    i = j;
                } else {
                    tokens.push(GToken::Star);
                    i += 1;
                }
            }
            '?' => {
                tokens.push(GToken::Quest);
                i += 1;
            }
            '[' => {
                let (token, next) = parse_class(&chars, i)?;
                tokens.push(token);
                i = next;
            }
            '\\' if i + 1 < chars.len() => {
                tokens.push(GToken::Lit(chars[i + 1]));
                i += 2;
            }
            c => {
                tokens.push(GToken::Lit(c));
                i += 1;
            }
        }
        if tokens.len() > 4_096 {
            return Err(gerr("glob pattern has too many tokens"));
        }
    }
    Ok(tokens)
}

fn fold(c: char, insensitive: bool) -> char {
    if insensitive {
        c.to_lowercase().next().unwrap_or(c)
    } else {
        c
    }
}

fn posix_matches(name: &str, c: char) -> bool {
    match name {
        "alpha" => c.is_alphabetic(),
        "digit" => c.is_ascii_digit(),
        "alnum" => c.is_alphanumeric(),
        "space" => c.is_whitespace(),
        "upper" => c.is_uppercase(),
        "lower" => c.is_lowercase(),
        "punct" => c.is_ascii_punctuation(),
        "xdigit" => c.is_ascii_hexdigit(),
        "cntrl" => c.is_control(),
        "print" => !c.is_control(),
        "graph" => !c.is_control() && !c.is_whitespace(),
        "blank" => c == ' ' || c == '\t',
        _ => false,
    }
}

struct GlobMatcher {
    path: Vec<char>,
    options: GlobOptions,
    work: u64,
    limit: u64,
}

impl GlobMatcher {
    fn charge(&mut self) -> Result<(), GlobError> {
        self.work = self.work.saturating_add(1);
        if self.work > self.limit {
            return Err(gerr("glob match work budget exceeded"));
        }
        Ok(())
    }
    fn lit_eq(&self, a: char, b: char) -> bool {
        fold(a, self.options.case_insensitive) == fold(b, self.options.case_insensitive)
    }
    /// Match `tokens[ti..]` against `path[pi..]` exactly to the end.
    /// `seg_start` tracks whether pi is at a segment start (dot rule).
    fn matches(
        &mut self,
        tokens: &[GToken],
        ti: usize,
        pi: usize,
        seg_start: bool,
    ) -> Result<bool, GlobError> {
        self.charge()?;
        if ti >= tokens.len() {
            return Ok(pi >= self.path.len());
        }
        match &tokens[ti] {
            GToken::Lit(want) => {
                if pi < self.path.len() && self.lit_eq(*want, self.path[pi]) {
                    let next_seg = self.path[pi] == '/';
                    self.matches(tokens, ti + 1, pi + 1, next_seg)
                } else {
                    Ok(false)
                }
            }
            GToken::Quest => {
                if pi < self.path.len()
                    && !(self.options.literal_separator && self.path[pi] == '/')
                    && !(self.options.dot && seg_start && self.path[pi] == '.')
                {
                    self.matches(tokens, ti + 1, pi + 1, false)
                } else {
                    Ok(false)
                }
            }
            GToken::Class {
                negated,
                ranges,
                posix,
            } => {
                if pi >= self.path.len()
                    || (self.options.literal_separator && self.path[pi] == '/')
                    || (self.options.dot && seg_start && self.path[pi] == '.')
                {
                    return Ok(false);
                }
                let c = self.path[pi];
                let folded = fold(c, self.options.case_insensitive);
                let mut inside = ranges.iter().any(|(lo, hi)| {
                    let (lo, hi) = (
                        fold(*lo, self.options.case_insensitive),
                        fold(*hi, self.options.case_insensitive),
                    );
                    lo <= folded && folded <= hi
                }) || posix.iter().any(|name| posix_matches(name, c));
                if *negated {
                    inside = !inside;
                }
                if inside {
                    self.matches(tokens, ti + 1, pi + 1, false)
                } else {
                    Ok(false)
                }
            }
            GToken::Star => {
                // Try every consumption length; the work
                // budget bounds pathological star chains.
                let mut end = pi;
                loop {
                    if self.matches(tokens, ti + 1, end, seg_start && end == pi)? {
                        return Ok(true);
                    }
                    if end >= self.path.len() {
                        return Ok(false);
                    }
                    let c = self.path[end];
                    if self.options.literal_separator && c == '/' {
                        return Ok(false);
                    }
                    if self.options.dot && end == pi && seg_start && c == '.' {
                        return Ok(false);
                    }
                    end += 1;
                    self.charge()?;
                }
            }
            GToken::GlobStar => {
                let mut end = pi;
                loop {
                    if self.matches(tokens, ti + 1, end, end == pi && seg_start)? {
                        return Ok(true);
                    }
                    if end >= self.path.len() {
                        return Ok(false);
                    }
                    end += 1;
                    self.charge()?;
                }
            }
            GToken::GlobStarSlash => {
                // Empty, or consume up to and including a '/'.
                if self.matches(tokens, ti + 1, pi, seg_start)? {
                    return Ok(true);
                }
                let mut end = pi;
                while end < self.path.len() {
                    let is_slash = self.path[end] == '/';
                    end += 1;
                    self.charge()?;
                    if is_slash && self.matches(tokens, ti + 1, end, true)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            GToken::SlashGlobStar => {
                if pi >= self.path.len() {
                    return self.matches(tokens, ti + 1, pi, seg_start);
                }
                if self.path[pi] != '/' {
                    return Ok(false);
                }
                let mut end = pi + 1;
                loop {
                    if self.matches(tokens, ti + 1, end, false)? {
                        return Ok(true);
                    }
                    if end >= self.path.len() {
                        return Ok(false);
                    }
                    end += 1;
                    self.charge()?;
                }
            }
            GToken::SlashGlobStarSlash => {
                // Just "/", or "/" ... "/".
                if pi < self.path.len()
                    && self.path[pi] == '/'
                    && self.matches(tokens, ti + 1, pi + 1, true)?
                {
                    return Ok(true);
                }
                if pi >= self.path.len() || self.path[pi] != '/' {
                    return Ok(false);
                }
                let mut end = pi + 1;
                while end < self.path.len() {
                    let is_slash = self.path[end] == '/';
                    end += 1;
                    self.charge()?;
                    if is_slash && self.matches(tokens, ti + 1, end, true)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            GToken::Extglob { kind, alts } => {
                let kind = *kind;
                let alts = alts.clone();
                self.match_extglob(tokens, ti, pi, seg_start, kind, &alts)
            }
        }
    }
    /// All end positions an alternative can reach from `pi`
    /// (matching the alternative exactly, not to end-of-path).
    fn alt_ends(
        &mut self,
        alt: &[GToken],
        ti: usize,
        pi: usize,
        seg_start: bool,
        out: &mut Vec<usize>,
    ) -> Result<(), GlobError> {
        self.charge()?;
        if ti >= alt.len() {
            if !out.contains(&pi) {
                out.push(pi);
            }
            return Ok(());
        }
        // Reuse the main matcher against a sentinel: try every
        // end and test exact alt match via a bounded sub-match.
        // Simpler: structural recursion mirroring `matches`.
        match &alt[ti] {
            GToken::Lit(want) => {
                if pi < self.path.len() && self.lit_eq(*want, self.path[pi]) {
                    let next_seg = self.path[pi] == '/';
                    self.alt_ends(alt, ti + 1, pi + 1, next_seg, out)?;
                }
            }
            GToken::Quest | GToken::Class { .. } => {
                // Delegate single-char test to `matches` on a
                // one-token slice ending at pi+1 via ends trick:
                // check conditions directly.
                if pi < self.path.len() {
                    let c = self.path[pi];
                    let ok = match &alt[ti] {
                        GToken::Quest => {
                            !(self.options.literal_separator && c == '/')
                                && !(self.options.dot && seg_start && c == '.')
                        }
                        GToken::Class {
                            negated,
                            ranges,
                            posix,
                        } => {
                            if (self.options.literal_separator && c == '/')
                                || (self.options.dot && seg_start && c == '.')
                            {
                                false
                            } else {
                                let folded = fold(c, self.options.case_insensitive);
                                let mut inside = ranges.iter().any(|(lo, hi)| {
                                    fold(*lo, self.options.case_insensitive) <= folded
                                        && folded <= fold(*hi, self.options.case_insensitive)
                                }) || posix.iter().any(|n| posix_matches(n, c));
                                if *negated {
                                    inside = !inside;
                                }
                                inside
                            }
                        }
                        _ => false,
                    };
                    if ok {
                        self.alt_ends(alt, ti + 1, pi + 1, false, out)?;
                    }
                }
            }
            GToken::Star | GToken::GlobStar => {
                let cross = matches!(alt[ti], GToken::GlobStar);
                let mut end = pi;
                loop {
                    self.alt_ends(alt, ti + 1, end, seg_start && end == pi, out)?;
                    if end >= self.path.len() {
                        break;
                    }
                    let c = self.path[end];
                    if !cross && self.options.literal_separator && c == '/' {
                        break;
                    }
                    if self.options.dot && end == pi && seg_start && c == '.' {
                        break;
                    }
                    end += 1;
                    self.charge()?;
                }
            }
            GToken::Extglob { kind, alts } => {
                let (kind, alts) = (*kind, alts.clone());
                // Ends reachable by this extglob, then continue.
                let mut mids = Vec::new();
                self.extglob_ends(pi, seg_start, kind, &alts, &mut mids)?;
                for mid in mids {
                    self.alt_ends(alt, ti + 1, mid, false, out)?;
                }
            }
            // Slash-globstar forms inside extglob alternatives
            // are treated as plain GlobStar (documented subset).
            GToken::GlobStarSlash | GToken::SlashGlobStar | GToken::SlashGlobStarSlash => {
                let mut end = pi;
                loop {
                    self.alt_ends(alt, ti + 1, end, false, out)?;
                    if end >= self.path.len() {
                        break;
                    }
                    end += 1;
                    self.charge()?;
                }
            }
        }
        Ok(())
    }
    fn extglob_ends(
        &mut self,
        pi: usize,
        seg_start: bool,
        kind: char,
        alts: &[Vec<GToken>],
        out: &mut Vec<usize>,
    ) -> Result<(), GlobError> {
        self.charge()?;
        let mut once: Vec<usize> = Vec::new();
        for alt in alts {
            self.alt_ends(alt, 0, pi, seg_start, &mut once)?;
        }
        match kind {
            '@' => {
                for end in once {
                    if !out.contains(&end) {
                        out.push(end);
                    }
                }
            }
            '?' => {
                if !out.contains(&pi) {
                    out.push(pi);
                }
                for end in once {
                    if !out.contains(&end) {
                        out.push(end);
                    }
                }
            }
            '*' | '+' => {
                if kind == '*' && !out.contains(&pi) {
                    out.push(pi);
                }
                // BFS over repetitions; empty matches do not
                // advance, which is what stops the loop.
                let mut frontier: Vec<usize> = once
                    .into_iter()
                    .filter(|end| *end > pi || kind == '+')
                    .collect();
                let mut seen: HashSet<usize> = HashSet::new();
                while let Some(pos) = frontier.pop() {
                    self.charge()?;
                    if !seen.insert(pos) {
                        continue;
                    }
                    if !out.contains(&pos) {
                        out.push(pos);
                    }
                    if pos == pi {
                        continue;
                    }
                    for alt in alts {
                        let mut next = Vec::new();
                        self.alt_ends(alt, 0, pos, false, &mut next)?;
                        for end in next {
                            if end > pos && !seen.contains(&end) {
                                frontier.push(end);
                            }
                        }
                    }
                }
            }
            '!' => {
                // Any end (not crossing '/' when literal_separator)
                // whose substring no alternative matches exactly.
                let mut end = pi;
                loop {
                    let mut bad = false;
                    for alt in alts {
                        let mut ends = Vec::new();
                        self.alt_ends(alt, 0, pi, seg_start, &mut ends)?;
                        if ends.contains(&end) {
                            bad = true;
                            break;
                        }
                    }
                    if !bad && !out.contains(&end) {
                        out.push(end);
                    }
                    if end >= self.path.len() {
                        break;
                    }
                    if self.options.literal_separator && self.path[end] == '/' {
                        break;
                    }
                    end += 1;
                    self.charge()?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    fn match_extglob(
        &mut self,
        tokens: &[GToken],
        ti: usize,
        pi: usize,
        seg_start: bool,
        kind: char,
        alts: &[Vec<GToken>],
    ) -> Result<bool, GlobError> {
        let mut ends = Vec::new();
        self.extglob_ends(pi, seg_start, kind, alts, &mut ends)?;
        // Longest first finds matches sooner on greedy patterns.
        ends.sort_unstable_by(|a, b| b.cmp(a));
        for end in ends {
            if self.matches(tokens, ti + 1, end, end == pi && seg_start)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Match a glob pattern against a path. Malformed patterns and
/// work-budget exhaustion are errors, never silent `false`.
pub fn glob_match_with(pattern: &str, path: &str, options: GlobOptions) -> Result<bool, GlobError> {
    if path.len() > MAX_GLOB_PATH_BYTES {
        return Err(gerr("path exceeds cap"));
    }
    let tokens = parse_glob(pattern, 0)?;
    let mut matcher = GlobMatcher {
        path: path.chars().collect(),
        options,
        work: 0,
        limit: MAX_GLOB_WORK,
    };
    matcher.matches(&tokens, 0, 0, true)
}

/// Match with default options.
pub fn glob_match(pattern: &str, path: &str) -> Result<bool, GlobError> {
    glob_match_with(pattern, path, GlobOptions::default())
}

/// Result of filtering a path list through a glob.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlobFilter {
    pub matched: Vec<String>,
    /// Paths examined (capped).
    pub examined: usize,
    pub truncated: bool,
}

pub fn glob_filter(
    pattern: &str,
    paths: &[String],
    options: GlobOptions,
) -> Result<GlobFilter, GlobError> {
    let tokens = parse_glob(pattern, 0)?;
    let mut truncated = paths.len() > MAX_GLOB_FILTER_PATHS;
    let mut matched = Vec::new();
    let mut examined = 0;
    // One shared budget across the filter (proof18).
    let mut shared = MAX_GLOB_FILTER_WORK;
    for path in paths.iter().take(MAX_GLOB_FILTER_PATHS) {
        examined += 1;
        if path.len() > MAX_GLOB_PATH_BYTES {
            // Skipped, not examined-and-absent (proof20).
            truncated = true;
            continue;
        }
        let mut matcher = GlobMatcher {
            path: path.chars().collect(),
            options,
            work: 0,
            limit: shared.min(MAX_GLOB_WORK),
        };
        let hit = matcher.matches(&tokens, 0, 0, true)?;
        shared = shared.saturating_sub(matcher.work);
        if hit {
            matched.push(path.clone());
        }
    }
    Ok(GlobFilter {
        matched,
        examined,
        truncated,
    })
}

/// Find the first unescaped `{...}` group with a top-level comma
/// or a range, returning (byte start, byte end past `}`, inner).
fn find_brace_group(pattern: &str) -> Option<(usize, usize, String)> {
    let bytes: Vec<(usize, char)> = pattern.char_indices().collect();
    let mut i = 0;
    while i < bytes.len() {
        let (byte_pos, c) = bytes[i];
        if c == '\\' {
            i += 2;
            continue;
        }
        if c != '{' {
            i += 1;
            continue;
        }
        // Scan for matching close, tracking nesting/escapes.
        let mut depth = 1usize;
        let mut j = i + 1;
        let mut has_comma = false;
        while j < bytes.len() {
            let cj = bytes[j].1;
            if cj == '\\' {
                j += 2;
                continue;
            }
            match cj {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                ',' if depth == 1 => has_comma = true,
                _ => {}
            }
            j += 1;
        }
        if j >= bytes.len() {
            return None; // Unterminated: literal.
        }
        let inner: String = bytes[i + 1..j].iter().map(|(_, c)| c).collect();
        if has_comma || parse_brace_range(&inner).is_some() {
            let end_byte = bytes[j].0 + 1;
            return Some((byte_pos, end_byte, inner));
        }
        // No comma/range: literal braces (bash rule); keep looking.
        i = j + 1;
    }
    None
}

/// Parse `{1..10}`, `{01..10..2}`, `{a..z}` inners.
fn parse_brace_range(inner: &str) -> Option<Vec<String>> {
    let parts: Vec<&str> = inner.split("..").collect();
    if parts.len() != 2 && parts.len() != 3 {
        return None;
    }
    // Step grammar matches the endpoints (proof9): optional
    // '-', digits, no '+' and no leading zeros — bash leaves
    // `{1..5..+2}`/`{1..5..002}` literal. Magnitude is u128:
    // `step as i64` overflowed/wrapped at the i64 extremes
    // (debug panic, release cycle, wrong members).
    let step: u128 = if parts.len() == 3 {
        let digits = parts[2].strip_prefix('-').unwrap_or(parts[2]);
        if digits.is_empty()
            || !digits.bytes().all(|b| b.is_ascii_digit())
            || digits.starts_with('0')
        {
            return None;
        }
        digits.parse().ok()?
    } else {
        1
    };
    // Numeric range?
    if let (Ok(lo), Ok(hi)) = (parts[0].parse::<i64>(), parts[1].parse::<i64>()) {
        // Reject things like {1..x} already handled; also reject
        // '+'-signed or spaced forms bash would not expand.
        let clean = |s: &str| {
            let digits = s.strip_prefix('-').unwrap_or(s);
            !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
        };
        if !clean(parts[0]) || !clean(parts[1]) {
            return None;
        }
        let count = (hi as i128 - lo as i128).unsigned_abs() / step + 1;
        if count > MAX_BRACE_RESULTS as u128 {
            // Still a range; expansion will hit the product cap.
            return Some(Vec::new());
        }
        let pad = [parts[0], parts[1]]
            .iter()
            .any(|s| {
                let d = s.strip_prefix('-').unwrap_or(s);
                d.len() > 1 && d.starts_with('0')
            })
            .then(|| {
                [parts[0], parts[1]]
                    .iter()
                    .map(|s| s.strip_prefix('-').unwrap_or(s).len())
                    .max()
                    .unwrap_or(0)
            });
        let mut out = Vec::new();
        let mut value = lo as i128;
        let (lo128, hi128) = (lo as i128, hi as i128);
        // Step >= 2^127 overflowed the i128 cast (proof20);
        // a step past the span yields just the first member.
        let step = step.min((hi128 - lo128).unsigned_abs() + 1) as i128;
        loop {
            out.push(match pad {
                Some(width) if value >= 0 => format!("{value:0width$}"),
                Some(width) => format!("-{:0width$}", value.unsigned_abs()),
                None => value.to_string(),
            });
            if value == hi128 {
                break;
            }
            let next = if lo128 <= hi128 {
                value + step
            } else {
                value - step
            };
            if (lo128 <= hi128 && next <= hi128) || (lo128 > hi128 && next >= hi128) {
                value = next;
            } else {
                break;
            }
            if out.len() > MAX_BRACE_RESULTS {
                break;
            }
        }
        return Some(out);
    }
    // Single-char alpha range.
    let mut lo_chars = parts[0].chars();
    let mut hi_chars = parts[1].chars();
    if let (Some(lo), None, Some(hi), None) = (
        lo_chars.next(),
        lo_chars.next(),
        hi_chars.next(),
        hi_chars.next(),
    ) {
        if lo.is_alphabetic() && hi.is_alphabetic() {
            let (lo, hi) = (lo as i128, hi as i128);
            let count = (hi - lo).unsigned_abs() / step + 1;
            if count > MAX_BRACE_RESULTS as u128 {
                return Some(Vec::new());
            }
            let mut out = Vec::new();
            let mut value = lo;
            let step = step.min((hi - lo).unsigned_abs() + 1) as i128;
            loop {
                if let Some(c) = u32::try_from(value).ok().and_then(char::from_u32) {
                    out.push(c.to_string());
                }
                if value == hi {
                    break;
                }
                value += if lo <= hi { step } else { -step };
                if (lo <= hi && value > hi) || (lo > hi && value < hi) {
                    break;
                }
            }
            return Some(out);
        }
    }
    None
}

fn split_brace_alts(inner: &str) -> Vec<String> {
    let mut alts = Vec::new();
    let mut current = String::new();
    let mut depth = 0usize;
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                current.push(c);
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            '{' => {
                depth += 1;
                current.push(c);
            }
            '}' => {
                depth = depth.saturating_sub(1);
                current.push(c);
            }
            ',' if depth == 0 => alts.push(std::mem::take(&mut current)),
            c => current.push(c),
        }
    }
    alts.push(current);
    alts
}

fn unescape_braces(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(next @ ('{' | '}' | ',' | '\\')) => out.push(next),
                Some(next) => {
                    out.push('\\');
                    out.push(next);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Bash-style brace expansion. The product of alternatives is
/// charged against result-count and total-byte caps *before*
/// materialising each level, so `{a,b}{a,b}…` bombs fail closed.
pub fn expand_braces(pattern: &str) -> Result<Vec<String>, GlobError> {
    if pattern.len() > MAX_GLOB_BYTES {
        return Err(gerr("brace pattern exceeds cap"));
    }
    fn expand(pattern: &str, depth: usize, work: &mut u64) -> Result<Vec<String>, GlobError> {
        if depth > 32 {
            return Err(gerr("brace nesting too deep"));
        }
        *work = work.saturating_add(pattern.len() as u64 + 1);
        if *work > MAX_BRACE_BYTES as u64 {
            return Err(gerr("brace expansion work budget exceeded"));
        }
        let Some((start, end, inner)) = find_brace_group(pattern) else {
            return Ok(vec![unescape_braces(pattern)]);
        };
        let prefix = &pattern[..start];
        let suffix = &pattern[end..];
        let alts = match parse_brace_range(&inner) {
            Some(range) => {
                if range.is_empty() {
                    return Err(gerr("brace range exceeds result cap"));
                }
                range
            }
            None => split_brace_alts(&inner),
        };
        // Expand suffix once; the product is alts × suffixes.
        let suffixes = expand(suffix, depth + 1, work)?;
        let product = alts
            .len()
            .checked_mul(suffixes.len())
            .ok_or_else(|| gerr("brace expansion product overflow"))?;
        if product > MAX_BRACE_RESULTS {
            return Err(gerr("brace expansion exceeds result cap"));
        }
        let mut out = Vec::with_capacity(product);
        let mut total_bytes: usize = 0;
        for alt in &alts {
            let expanded_alts = expand(alt, depth + 1, work)?;
            if expanded_alts
                .len()
                .checked_mul(suffixes.len())
                .is_none_or(|p| p > MAX_BRACE_RESULTS)
            {
                return Err(gerr("brace expansion exceeds result cap"));
            }
            for expanded in &expanded_alts {
                for suffix in &suffixes {
                    let mut item =
                        String::with_capacity(prefix.len() + expanded.len() + suffix.len());
                    item.push_str(&unescape_braces(prefix));
                    item.push_str(expanded);
                    item.push_str(suffix);
                    total_bytes = total_bytes.saturating_add(item.len());
                    if total_bytes > MAX_BRACE_BYTES || out.len() >= MAX_BRACE_RESULTS {
                        return Err(gerr("brace expansion exceeds output cap"));
                    }
                    *work = work.saturating_add(item.len() as u64);
                    if *work > MAX_BRACE_BYTES as u64 {
                        return Err(gerr("brace expansion work budget exceeded"));
                    }
                    out.push(item);
                }
            }
        }
        Ok(out)
    }
    let mut work: u64 = 0;
    expand(pattern, 0, &mut work)
}

// =====================================================================
// 4. URI (RFC 3986): parse, validate, normalize, resolve
// =====================================================================

/// Cap on one URI, in bytes.
pub const MAX_URI_BYTES: usize = 8_192;
/// Cap on query pairs decoded/encoded in one call.
pub const MAX_QUERY_PAIRS: usize = 1_024;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UriAuthority {
    pub userinfo: Option<String>,
    /// Host as written: reg-name, IPv4, or `[IPv6]` with brackets.
    pub host: String,
    pub port: Option<u16>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Uri {
    pub scheme: Option<String>,
    pub authority: Option<UriAuthority>,
    pub path: String,
    pub query: Option<String>,
    pub fragment: Option<String>,
}

simple_error!(UriError, uerr);

fn is_unreserved(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~')
}
fn is_sub_delim(c: char) -> bool {
    matches!(
        c,
        '!' | '$' | '&' | '\'' | '(' | ')' | '*' | '+' | ',' | ';' | '='
    )
}
fn valid_pct(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() || !b[i + 1].is_ascii_hexdigit() || !b[i + 2].is_ascii_hexdigit() {
                return false;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    true
}
fn component_ok(s: &str, extra: &str) -> bool {
    valid_pct(s)
        && s.chars()
            .all(|c| is_unreserved(c) || is_sub_delim(c) || extra.contains(c) || c == '%')
}

fn valid_scheme(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

fn valid_ipv6(inner: &str) -> bool {
    if inner.is_empty() || inner.len() > 45 {
        return false;
    }
    // Split on "::" at most once.
    let halves: Vec<&str> = inner.split("::").collect();
    if halves.len() > 2 {
        return false;
    }
    let count_groups = |part: &str| -> Option<usize> {
        if part.is_empty() {
            return Some(0);
        }
        let mut groups = 0;
        for piece in part.split(':') {
            if piece.contains('.') {
                // Embedded IPv4 counts as two groups, last only.
                let octets: Vec<&str> = piece.split('.').collect();
                if octets.len() != 4
                    || octets.iter().any(|o| {
                        o.is_empty()
                            || o.len() > 3
                            || !o.bytes().all(|b| b.is_ascii_digit())
                            || o.parse::<u32>().is_ok_and(|v| v > 255)
                            || (o.len() > 1 && o.starts_with('0'))
                    })
                {
                    return None;
                }
                groups += 2;
            } else {
                if piece.is_empty()
                    || piece.len() > 4
                    || !piece.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return None;
                }
                groups += 1;
            }
        }
        Some(groups)
    };
    if halves.len() == 2 {
        match (count_groups(halves[0]), count_groups(halves[1])) {
            (Some(a), Some(b)) => a + b < 8,
            _ => false,
        }
    } else {
        count_groups(inner) == Some(8)
    }
}

fn valid_host(host: &str) -> bool {
    if host.is_empty() {
        return true; // e.g. file:/// — authority with empty host.
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return valid_ipv6(inner);
    }
    if host.contains(['[', ']']) {
        return false;
    }
    // Reg-name / IPv4: unreserved, sub-delims, percent-encoded.
    component_ok(host, "") && !host.starts_with('.') && !host.contains("..")
}

/// Validate a (possibly forged) URI struct before use.
pub fn validate_uri(uri: &Uri) -> Result<(), UriError> {
    let total = uri.path.len()
        + uri.scheme.as_ref().map_or(0, |s| s.len())
        + uri.query.as_ref().map_or(0, |s| s.len())
        + uri.fragment.as_ref().map_or(0, |s| s.len())
        + uri.authority.as_ref().map_or(0, |a| {
            a.host.len() + a.userinfo.as_ref().map_or(0, |u| u.len())
        });
    if total > MAX_URI_BYTES {
        return Err(uerr("URI exceeds cap"));
    }
    if let Some(scheme) = &uri.scheme {
        if !valid_scheme(scheme) {
            return Err(uerr(format!("invalid URI scheme {scheme:?}")));
        }
    }
    if let Some(authority) = &uri.authority {
        if let Some(userinfo) = &authority.userinfo {
            if !component_ok(userinfo, ":") {
                return Err(uerr("invalid URI userinfo"));
            }
        }
        if !valid_host(&authority.host) {
            return Err(uerr(format!("invalid URI host {:?}", authority.host)));
        }
        // Path must be empty or absolute when authority present.
        if !uri.path.is_empty() && !uri.path.starts_with('/') {
            return Err(uerr("URI path with authority must start with '/'"));
        }
    }
    if !component_ok(&uri.path, ":@/") {
        return Err(uerr("invalid characters in URI path"));
    }
    // A relative path's first segment may not contain ':'.
    if uri.scheme.is_none() && uri.authority.is_none() {
        let first = uri.path.split('/').next().unwrap_or("");
        if first.contains(':') {
            return Err(uerr("relative URI first segment contains ':'"));
        }
    }
    if let Some(query) = &uri.query {
        if !component_ok(query, ":@/?") {
            return Err(uerr("invalid characters in URI query"));
        }
    }
    if let Some(fragment) = &uri.fragment {
        if !component_ok(fragment, ":@/?") {
            return Err(uerr("invalid characters in URI fragment"));
        }
    }
    Ok(())
}

/// Parse a URI or URI-reference. Non-ASCII must be
/// percent-encoded by the caller (IRI is out of scope and
/// rejected rather than silently mangled).
pub fn parse_uri_reference(text: &str) -> Result<Uri, UriError> {
    if text.len() > MAX_URI_BYTES {
        return Err(uerr("URI exceeds cap"));
    }
    if text
        .chars()
        .any(|c| c.is_control() || c == ' ' || !c.is_ascii())
    {
        return Err(uerr("URI contains spaces, controls or non-ASCII"));
    }
    let (rest, fragment) = match text.split_once('#') {
        Some((before, frag)) => (before, Some(frag.to_string())),
        None => (text, None),
    };
    // Scheme: ALPHA *(...) ':' before any '/', '?'.
    let mut scheme = None;
    let mut rest = rest;
    if let Some(colon) = rest.find(':') {
        let candidate = &rest[..colon];
        let boundary = rest.find(['/', '?']).unwrap_or(rest.len());
        if colon < boundary {
            if !valid_scheme(candidate) {
                return Err(uerr(format!("invalid URI scheme {candidate:?}")));
            }
            scheme = Some(candidate.to_string());
            rest = &rest[colon + 1..];
        }
    }
    let mut authority = None;
    if let Some(after) = rest.strip_prefix("//") {
        let end = after.find(['/', '?']).unwrap_or(after.len());
        let authority_text = &after[..end];
        rest = &after[end..];
        let (userinfo, hostport) = match authority_text.rsplit_once('@') {
            Some((user, hp)) => (Some(user.to_string()), hp),
            None => (None, authority_text),
        };
        let (host, port) = if hostport.starts_with('[') {
            match hostport.find(']') {
                Some(close) => {
                    let host = &hostport[..=close];
                    let tail = &hostport[close + 1..];
                    if tail.is_empty() {
                        (host.to_string(), None)
                    } else if let Some(digits) = tail.strip_prefix(':') {
                        (host.to_string(), Some(parse_port(digits)?))
                    } else {
                        return Err(uerr("junk after IPv6 host"));
                    }
                }
                None => return Err(uerr("unterminated IPv6 host")),
            }
        } else if let Some((host, digits)) = hostport.rsplit_once(':') {
            if host.contains(':') {
                return Err(uerr("unbracketed IPv6 host"));
            }
            (host.to_string(), Some(parse_port(digits)?))
        } else {
            (hostport.to_string(), None)
        };
        authority = Some(UriAuthority {
            userinfo,
            host,
            port,
        });
    }
    let (path, query) = match rest.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (rest.to_string(), None),
    };
    let uri = Uri {
        scheme,
        authority,
        path,
        query,
        fragment,
    };
    validate_uri(&uri)?;
    Ok(uri)
}

fn parse_port(digits: &str) -> Result<u16, UriError> {
    if digits.is_empty() {
        return Err(uerr("empty URI port"));
    }
    if digits.len() > 5 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(uerr(format!("invalid URI port {digits:?}")));
    }
    // Checked: 99999 must error, not wrap.
    let value: u32 = digits.parse().map_err(|_| uerr("URI port overflow"))?;
    u16::try_from(value).map_err(|_| uerr("URI port out of range"))
}

/// Parse an absolute URI (scheme required).
pub fn parse_uri(text: &str) -> Result<Uri, UriError> {
    let uri = parse_uri_reference(text)?;
    if uri.scheme.is_none() {
        return Err(uerr("absolute URI needs a scheme"));
    }
    Ok(uri)
}

/// Serialize after validating forged structs.
pub fn serialize_uri(uri: &Uri) -> Result<String, UriError> {
    validate_uri(uri)?;
    let mut out = String::new();
    if let Some(scheme) = &uri.scheme {
        out.push_str(scheme);
        out.push(':');
    }
    if let Some(authority) = &uri.authority {
        out.push_str("//");
        if let Some(userinfo) = &authority.userinfo {
            out.push_str(userinfo);
            out.push('@');
        }
        out.push_str(&authority.host);
        if let Some(port) = authority.port {
            out.push(':');
            out.push_str(&port.to_string());
        }
    }
    out.push_str(&uri.path);
    if let Some(query) = &uri.query {
        out.push('?');
        out.push_str(query);
    }
    if let Some(fragment) = &uri.fragment {
        out.push('#');
        out.push_str(fragment);
    }
    Ok(out)
}

/// RFC 3986 §5.2.4 dot-segment removal.
pub fn remove_dot_segments(path: &str) -> String {
    // Index scan over the whole input (proof20: input was
    // silently cut to 8,192 chars and each pass rebuilt
    // the remaining string, O(n^2) copying).
    let mut input = path;
    let mut output = String::with_capacity(path.len());
    // A slash owed by a /./ or /../ replacement, emitted
    // before the next segment (or at end).
    let mut pending_slash = false;
    while !input.is_empty() {
        if pending_slash {
            // Virtual '/' prefix: `../` here is `/../`, etc.
            if let Some(rest) = input.strip_prefix("../") {
                pop_last_segment(&mut output);
                input = rest;
                continue;
            }
            if let Some(rest) = input.strip_prefix("./") {
                input = rest;
                continue;
            }
            if input == ".." {
                pop_last_segment(&mut output);
                break;
            }
            if input == "." {
                break;
            }
            if input.starts_with('/') {
                output.push('/');
                pending_slash = false;
                continue;
            }
            // Plain segment: emit owed slash + segment.
            let end = input.find('/').unwrap_or(input.len());
            output.push('/');
            pending_slash = false;
            output.push_str(&input[..end]);
            input = &input[end..];
            continue;
        }
        if let Some(rest) = input.strip_prefix("../") {
            input = rest;
        } else if let Some(rest) = input.strip_prefix("./") {
            input = rest;
        } else if let Some(rest) = input.strip_prefix("/./") {
            pending_slash = true;
            input = rest;
        } else if input == "/." {
            pending_slash = true;
            break;
        } else if let Some(rest) = input.strip_prefix("/../") {
            pop_last_segment(&mut output);
            pending_slash = true;
            input = rest;
        } else if input == "/.." {
            pop_last_segment(&mut output);
            pending_slash = true;
            break;
        } else if input == "." || input == ".." {
            break;
        } else {
            let start = usize::from(input.starts_with('/'));
            let end = input[start..]
                .find('/')
                .map(|i| start + i)
                .unwrap_or(input.len());
            output.push_str(&input[..end]);
            input = &input[end..];
        }
    }
    if pending_slash {
        output.push('/');
    }
    output
}

fn pop_last_segment(output: &mut String) {
    if let Some(pos) = output.rfind('/') {
        output.truncate(pos);
    } else {
        output.clear();
    }
}

fn normalize_pct(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = &s[i + 1..i + 3];
            if let Ok(value) = u8::from_str_radix(hex, 16) {
                let c = value as char;
                if is_unreserved(c) {
                    out.push(c);
                } else {
                    out.push('%');
                    out.push_str(&hex.to_ascii_uppercase());
                }
                i += 3;
                continue;
            }
        }
        // Byte-wise is safe here: validated URIs are ASCII.
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        "ftp" => Some(21),
        "ssh" => Some(22),
        _ => None,
    }
}

/// Syntax-based normalization (§6.2.2): scheme/host case,
/// percent-encoding, default port, dot segments, empty path
/// with authority becomes `/`.
pub fn normalize_uri(uri: &Uri) -> Result<Uri, UriError> {
    validate_uri(uri)?;
    let mut out = uri.clone();
    if let Some(scheme) = &mut out.scheme {
        *scheme = scheme.to_ascii_lowercase();
    }
    if let Some(authority) = &mut out.authority {
        authority.host = normalize_pct(&authority.host.to_ascii_lowercase());
        if let Some(userinfo) = &mut authority.userinfo {
            *userinfo = normalize_pct(userinfo);
        }
        if let (Some(scheme), Some(port)) = (&out.scheme, authority.port) {
            if default_port(scheme) == Some(port) {
                authority.port = None;
            }
        }
    }
    out.path = remove_dot_segments(&normalize_pct(&out.path));
    if out.authority.is_some() && out.path.is_empty() {
        out.path = "/".to_string();
    }
    if let Some(query) = &mut out.query {
        *query = normalize_pct(query);
    }
    if let Some(fragment) = &mut out.fragment {
        *fragment = normalize_pct(fragment);
    }
    Ok(out)
}

fn merge_paths(base: &Uri, relative_path: &str) -> String {
    if base.authority.is_some() && base.path.is_empty() {
        return format!("/{relative_path}");
    }
    match base.path.rfind('/') {
        Some(pos) => format!("{}{relative_path}", &base.path[..=pos]),
        None => relative_path.to_string(),
    }
}

/// Strict RFC 3986 §5.2.2 relative resolution.
pub fn resolve_uri(base: &Uri, reference: &Uri) -> Result<Uri, UriError> {
    validate_uri(base)?;
    validate_uri(reference)?;
    if base.scheme.is_none() {
        return Err(uerr("base URI must be absolute"));
    }
    let mut target = Uri {
        fragment: reference.fragment.clone(),
        ..Uri::default()
    };
    if reference.scheme.is_some() {
        target.scheme = reference.scheme.clone();
        target.authority = reference.authority.clone();
        target.path = remove_dot_segments(&reference.path);
        target.query = reference.query.clone();
        return Ok(target);
    }
    target.scheme = base.scheme.clone();
    if reference.authority.is_some() {
        target.authority = reference.authority.clone();
        target.path = remove_dot_segments(&reference.path);
        target.query = reference.query.clone();
        return Ok(target);
    }
    target.authority = base.authority.clone();
    if reference.path.is_empty() {
        target.path = base.path.clone();
        target.query = reference.query.clone().or_else(|| base.query.clone());
    } else if reference.path.starts_with('/') {
        target.path = remove_dot_segments(&reference.path);
        target.query = reference.query.clone();
    } else {
        target.path = remove_dot_segments(&merge_paths(base, &reference.path));
        target.query = reference.query.clone();
    }
    Ok(target)
}

fn pct_decode(s: &str, plus_as_space: bool) -> Result<String, UriError> {
    if s.len() > MAX_URI_BYTES {
        return Err(uerr("percent-encoded input exceeds cap"));
    }
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(uerr("truncated percent escape"));
                }
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                    .map_err(|_| uerr("invalid percent escape"))?;
                let value =
                    u8::from_str_radix(hex, 16).map_err(|_| uerr("invalid percent escape"))?;
                out.push(value);
                i += 3;
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| uerr("percent-decoded bytes are not UTF-8"))
}

fn pct_encode(s: &str, space_as_plus: bool) -> String {
    let mut out = String::new();
    for &b in s.as_bytes() {
        let c = b as char;
        if is_unreserved(c) {
            out.push(c);
        } else if b == b' ' && space_as_plus {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Decode an `application/x-www-form-urlencoded` query string.
pub fn query_pairs(query: &str) -> Result<Vec<(String, String)>, UriError> {
    if query.len() > MAX_URI_BYTES {
        return Err(uerr("query exceeds cap"));
    }
    let mut pairs = Vec::new();
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        if pairs.len() >= MAX_QUERY_PAIRS {
            return Err(uerr("too many query pairs"));
        }
        let (key, value) = match part.split_once('=') {
            Some((k, v)) => (k, v),
            None => (part, ""),
        };
        pairs.push((pct_decode(key, true)?, pct_decode(value, true)?));
    }
    Ok(pairs)
}

/// Encode query pairs form-urlencoded style.
pub fn build_query(pairs: &[(String, String)]) -> Result<String, UriError> {
    if pairs.len() > MAX_QUERY_PAIRS {
        return Err(uerr("too many query pairs"));
    }
    let mut total: usize = 0;
    let mut parts = Vec::with_capacity(pairs.len());
    for (key, value) in pairs {
        total = total.saturating_add(key.len()).saturating_add(value.len());
        if total > MAX_URI_BYTES {
            return Err(uerr("query exceeds cap"));
        }
        parts.push(format!(
            "{}={}",
            pct_encode(key, true),
            pct_encode(value, true)
        ));
    }
    Ok(parts.join("&"))
}

// =====================================================================
// 5. INI + dotenv, with budgeted ${...} interpolation
// =====================================================================

/// Most sections / entries kept.
pub const MAX_INI_SECTIONS: usize = 4_096;
pub const MAX_INI_ENTRIES: usize = 65_536;
/// Interpolation work budget: charged per reference hop and per
/// output byte, so `${a}${a}` doubling chains fail closed.
pub const MAX_INTERPOLATE_WORK: u64 = 1_000_000;
/// Cap on one interpolated value.
pub const MAX_INTERPOLATE_OUTPUT: usize = 256 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IniEntry {
    pub key: String,
    pub value: String,
    pub line: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IniSection {
    pub name: String,
    pub entries: Vec<IniEntry>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IniDocument {
    pub sections: Vec<IniSection>,
    pub diagnostics: Vec<String>,
    pub truncated: bool,
}

simple_error!(IniError, ierr);

/// Validate a (possibly forged) INI document before lookups.
pub fn validate_ini(doc: &IniDocument) -> Result<(), IniError> {
    if doc.sections.len() > MAX_INI_SECTIONS {
        return Err(ierr("INI section count exceeds cap"));
    }
    let mut entries: usize = 0;
    for section in &doc.sections {
        if section.name.len() > 1_024 {
            return Err(ierr("INI section name exceeds cap"));
        }
        entries = entries.saturating_add(section.entries.len());
        if entries > MAX_INI_ENTRIES {
            return Err(ierr("INI entry count exceeds cap"));
        }
        for entry in &section.entries {
            if entry.key.len() > 1_024 || entry.value.len() > MAX_LEAP17_BYTES {
                return Err(ierr("INI entry exceeds cap"));
            }
        }
    }
    if doc.diagnostics.len() > 10_000 {
        return Err(ierr("INI diagnostics exceed cap"));
    }
    Ok(())
}

/// Parse-local INI index (proof17: duplicate-find per entry
/// and a total-entries rescan per call were quadratic).
#[derive(Default)]
struct IniParseIndex {
    sections: HashMap<String, usize>,
    entries: HashMap<(usize, String), usize>,
    total_entries: usize,
}

/// Cap retained INI/dotenv diagnostics (proof21: they were
/// unbounded, one String per malformed/duplicate line up
/// to the 100k line cap). Overflow sets truncated.
fn push_capped_diag(diagnostics: &mut Vec<String>, truncated: &mut bool, msg: String) {
    const MAX_RETAINED_DIAGNOSTICS: usize = 200;
    if diagnostics.len() < MAX_RETAINED_DIAGNOSTICS {
        diagnostics.push(msg);
    } else {
        *truncated = true;
    }
}

fn ini_set(
    doc: &mut IniDocument,
    index: &mut IniParseIndex,
    section_name: &str,
    key: &str,
    value: &str,
    line: usize,
) {
    let section_idx = match index.sections.get(&section_name.to_ascii_lowercase()) {
        Some(&i) => i,
        None => {
            if doc.sections.len() >= MAX_INI_SECTIONS {
                doc.truncated = true;
                return;
            }
            doc.sections.push(IniSection {
                name: section_name.to_string(),
                entries: Vec::new(),
            });
            let i = doc.sections.len() - 1;
            index.sections.insert(section_name.to_ascii_lowercase(), i);
            i
        }
    };
    let entry_key = (section_idx, key.to_ascii_lowercase());
    if let Some(&entry_idx) = index.entries.get(&entry_key) {
        // No raw key/section names in diagnostics
        // (proof21: they echoed verbatim into logs).
        push_capped_diag(
            &mut doc.diagnostics,
            &mut doc.truncated,
            format!("line {line}: duplicate key in section (later value wins)"),
        );
        let existing = &mut doc.sections[section_idx].entries[entry_idx];
        existing.value = value.to_string();
        existing.line = line;
        return;
    }
    if index.total_entries >= MAX_INI_ENTRIES {
        doc.truncated = true;
        return;
    }
    index.total_entries += 1;
    index
        .entries
        .insert(entry_key, doc.sections[section_idx].entries.len());
    doc.sections[section_idx].entries.push(IniEntry {
        key: key.to_string(),
        value: value.to_string(),
        line,
    });
}

fn strip_inline_comment(value: &str) -> &str {
    // ` ;` / ` #` start a comment only when preceded by space,
    // so values like `a;b` or URLs with # survive.
    let bytes = value.as_bytes();
    let mut i = 1;
    while i < bytes.len() {
        if (bytes[i] == b';' || bytes[i] == b'#') && bytes[i - 1].is_ascii_whitespace() {
            return value[..i].trim_end();
        }
        i += 1;
    }
    value
}

/// Parse INI text: `[section]`, `key = value` / `key: value`,
/// `;`/`#` comments, quoted values, duplicate diagnostics.
/// Malformed lines are diagnostics, never panics or hard errors.
pub fn parse_ini(text: &str) -> IniDocument {
    let mut doc = IniDocument::default();
    if text.len() > MAX_LEAP17_BYTES {
        doc.truncated = true;
    }
    let mut end = text.len().min(MAX_LEAP17_BYTES);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut current_section = String::new();
    let mut seen_sections: HashSet<String> = HashSet::new();
    let mut ini_index = IniParseIndex::default();
    for (index, raw_line) in text[..end].lines().enumerate() {
        if index >= MAX_LEAP17_LINES {
            doc.truncated = true;
            break;
        }
        let line_no = index + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            match rest.split_once(']') {
                Some((name, tail)) => {
                    let name = name.trim();
                    if name.is_empty() {
                        push_capped_diag(
                            &mut doc.diagnostics,
                            &mut doc.truncated,
                            format!("line {line_no}: empty section name"),
                        );
                        continue;
                    }
                    if !tail.trim().is_empty() && !tail.trim().starts_with([';', '#']) {
                        push_capped_diag(
                            &mut doc.diagnostics,
                            &mut doc.truncated,
                            format!("line {line_no}: junk after section header"),
                        );
                    }
                    if !seen_sections.insert(name.to_ascii_lowercase()) {
                        push_capped_diag(
                            &mut doc.diagnostics,
                            &mut doc.truncated,
                            format!("line {line_no}: section repeated (merged)"),
                        );
                    }
                    current_section = name.to_string();
                }
                None => push_capped_diag(
                    &mut doc.diagnostics,
                    &mut doc.truncated,
                    format!("line {line_no}: unterminated section header"),
                ),
            }
            continue;
        }
        // key = value | key: value | bare key (empty value)
        let split = line.find(['=', ':']);
        if split.is_none() && line.contains(char::is_whitespace) {
            push_capped_diag(
                &mut doc.diagnostics,
                &mut doc.truncated,
                format!("line {line_no}: expected key = value"),
            );
            continue;
        }
        let (key, raw_value) = match split {
            Some(pos) => (line[..pos].trim(), line[pos + 1..].trim()),
            None => (line, ""),
        };
        if key.is_empty() {
            push_capped_diag(
                &mut doc.diagnostics,
                &mut doc.truncated,
                format!("line {line_no}: empty key"),
            );
            continue;
        }
        let value = if raw_value.len() >= 2
            && ((raw_value.starts_with('"') && raw_value.ends_with('"'))
                || (raw_value.starts_with('\'') && raw_value.ends_with('\'')))
        {
            // Quoted: content verbatim (char-boundary safe: the
            // quotes are ASCII, slicing between them is safe).
            &raw_value[1..raw_value.len() - 1]
        } else {
            strip_inline_comment(raw_value)
        };
        ini_set(
            &mut doc,
            &mut ini_index,
            &current_section,
            key,
            value,
            line_no,
        );
    }
    doc
}

impl IniDocument {
    /// Case-insensitive section/key lookup (INI convention).
    pub fn get(&self, section: &str, key: &str) -> Option<&str> {
        self.sections
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(section))?
            .entries
            .iter()
            .find(|e| e.key.eq_ignore_ascii_case(key))
            .map(|e| e.value.as_str())
    }
}

/// Resolve `${key}` / `${section.key}` references in one value.
/// Cycles, missing keys and expansion bombs are errors.
pub fn interpolate_ini(doc: &IniDocument, section: &str, key: &str) -> Result<String, IniError> {
    validate_ini(doc)?;
    // Lookup index built once (proof17: per-reference linear
    // scans made refs x entries escape the work budget).
    // First section/entry wins, matching IniDocument::get.
    let mut index: HashMap<(String, String), &str> = HashMap::new();
    for sec in &doc.sections {
        for entry in &sec.entries {
            index
                .entry((
                    sec.name.to_ascii_lowercase(),
                    entry.key.to_ascii_lowercase(),
                ))
                .or_insert(entry.value.as_str());
        }
    }
    let raw = index
        .get(&(section.to_ascii_lowercase(), key.to_ascii_lowercase()))
        .copied()
        .ok_or_else(|| ierr(format!("no such key {section}.{key}")))?;
    let mut work: u64 = 0;
    fn expand(
        index: &HashMap<(String, String), &str>,
        section: &str,
        value: &str,
        stack: &mut Vec<String>,
        work: &mut u64,
    ) -> Result<String, IniError> {
        if stack.len() > 64 {
            return Err(ierr("interpolation nesting too deep"));
        }
        let mut out = String::new();
        let mut rest = value;
        while let Some(start) = rest.find("${") {
            out.push_str(&rest[..start]);
            let after = &rest[start + 2..];
            let Some(close) = after.find('}') else {
                return Err(ierr("unterminated ${...} reference"));
            };
            let reference = after[..close].trim();
            let (ref_section, ref_key) = match reference.split_once('.') {
                Some((s, k)) => (s, k),
                None => (section, reference),
            };
            if ref_key.is_empty() {
                return Err(ierr("empty interpolation reference"));
            }
            let identity = format!(
                "{}.{}",
                ref_section.to_ascii_lowercase(),
                ref_key.to_ascii_lowercase()
            );
            if stack.contains(&identity) {
                return Err(ierr(format!("interpolation cycle at {reference:?}")));
            }
            let target = index
                .get(&(
                    ref_section.to_ascii_lowercase(),
                    ref_key.to_ascii_lowercase(),
                ))
                .copied()
                .ok_or_else(|| ierr(format!("interpolation references missing {reference:?}")))?;
            *work = work.saturating_add(1 + target.len() as u64);
            if *work > MAX_INTERPOLATE_WORK {
                return Err(ierr("interpolation work budget exceeded"));
            }
            stack.push(identity);
            let expanded = expand(index, ref_section, target, stack, work)?;
            stack.pop();
            out.push_str(&expanded);
            if out.len() > MAX_INTERPOLATE_OUTPUT {
                return Err(ierr("interpolated value exceeds cap"));
            }
            rest = &after[close + 1..];
            *work = work.saturating_add(out.len() as u64);
            if *work > MAX_INTERPOLATE_WORK {
                return Err(ierr("interpolation work budget exceeded"));
            }
        }
        out.push_str(rest);
        if out.len() > MAX_INTERPOLATE_OUTPUT {
            return Err(ierr("interpolated value exceeds cap"));
        }
        Ok(out)
    }
    let mut stack = vec![format!(
        "{}.{}",
        section.to_ascii_lowercase(),
        key.to_ascii_lowercase()
    )];
    expand(&index, section, raw, &mut stack, &mut work)
}

/// One dotenv entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvEntry {
    pub key: String,
    pub value: String,
    pub line: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnvDocument {
    pub entries: Vec<EnvEntry>,
    pub diagnostics: Vec<String>,
    pub truncated: bool,
}

fn valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn unescape_double_quoted(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Parse dotenv text: `export KEY=value`, single quotes literal,
/// double quotes with escapes and multiline, `#` comments,
/// duplicate/invalid diagnostics. `${VAR}` expansion against
/// earlier entries is available via [`expand_env_value`].
pub fn parse_dotenv(text: &str) -> EnvDocument {
    let mut doc = EnvDocument::default();
    if text.len() > MAX_LEAP17_BYTES {
        doc.truncated = true;
    }
    let mut end = text.len().min(MAX_LEAP17_BYTES);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let lines: Vec<&str> = text[..end].lines().collect();
    // Duplicate-key index (proof17: linear find per entry).
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut i = 0;
    while i < lines.len() {
        if i >= MAX_LEAP17_LINES {
            doc.truncated = true;
            break;
        }
        let line_no = i + 1;
        let mut line = lines[i].trim();
        i += 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("export ") {
            line = rest.trim_start();
        }
        let Some(eq) = line.find('=') else {
            push_capped_diag(
                &mut doc.diagnostics,
                &mut doc.truncated,
                format!("line {line_no}: expected KEY=value"),
            );
            continue;
        };
        let key = line[..eq].trim();
        if !valid_env_key(key) {
            push_capped_diag(
                &mut doc.diagnostics,
                &mut doc.truncated,
                format!("line {line_no}: invalid variable name"),
            );
            continue;
        }
        let mut raw_value = line[eq + 1..].trim().to_string();
        // Multiline double-quoted value: keep consuming lines
        // until the closing quote (bounded by the line cap).
        if raw_value.starts_with('"') && !(raw_value.len() >= 2 && raw_value[1..].contains('"')) {
            let mut closed = false;
            while i < lines.len() && i < MAX_LEAP17_LINES {
                raw_value.push('\n');
                raw_value.push_str(lines[i]);
                i += 1;
                if lines[i - 1].contains('"') {
                    closed = true;
                    break;
                }
            }
            if !closed {
                push_capped_diag(
                    &mut doc.diagnostics,
                    &mut doc.truncated,
                    format!("line {line_no}: unterminated quoted value"),
                );
            }
        }
        let value =
            if raw_value.len() >= 2 && raw_value.starts_with('\'') && raw_value.ends_with('\'') {
                raw_value[1..raw_value.len() - 1].to_string()
            } else if raw_value.len() >= 2 && raw_value.starts_with('"') && raw_value.ends_with('"')
            {
                unescape_double_quoted(&raw_value[1..raw_value.len() - 1])
            } else {
                // Unquoted: trailing ` #comment` is stripped.
                strip_inline_comment(&raw_value).trim().to_string()
            };
        if let Some(&existing_idx) = index.get(key) {
            push_capped_diag(
                &mut doc.diagnostics,
                &mut doc.truncated,
                format!("line {line_no}: duplicate variable (later value wins)"),
            );
            doc.entries[existing_idx].value = value;
            doc.entries[existing_idx].line = line_no;
        } else if doc.entries.len() >= MAX_INI_ENTRIES {
            doc.truncated = true;
        } else {
            index.insert(key.to_string(), doc.entries.len());
            doc.entries.push(EnvEntry {
                key: key.to_string(),
                value,
                line: line_no,
            });
        }
    }
    doc
}

impl EnvDocument {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|e| e.key == key)
            .map(|e| e.value.as_str())
    }
    /// Audit against required keys: returns human-readable
    /// problems (missing, empty). Forged docs are capped first.
    pub fn audit_required(&self, required: &[&str]) -> Result<Vec<String>, IniError> {
        if self.entries.len() > MAX_INI_ENTRIES || required.len() > MAX_INI_ENTRIES {
            return Err(ierr("env audit exceeds cap"));
        }
        // Index once (proof17: required x entries scans).
        let mut index: HashMap<&str, &str> = HashMap::new();
        for entry in &self.entries {
            index
                .entry(entry.key.as_str())
                .or_insert(entry.value.as_str());
        }
        let mut problems = Vec::new();
        for key in required {
            match index.get(key).copied() {
                None => problems.push(format!("missing required variable {key}")),
                Some(value) if value.is_empty() => {
                    problems.push(format!("required variable {key} is empty"));
                }
                Some(_) => {}
            }
        }
        Ok(problems)
    }
}

/// Expand `${VAR}` / `$VAR` in a value against the document,
/// with cycle detection and the interpolation work budget.
pub fn expand_env_value(doc: &EnvDocument, value: &str) -> Result<String, IniError> {
    if doc.entries.len() > MAX_INI_ENTRIES || value.len() > MAX_LEAP17_BYTES {
        return Err(ierr("env expansion input exceeds cap"));
    }
    let mut index: HashMap<&str, &str> = HashMap::new();
    for entry in &doc.entries {
        index
            .entry(entry.key.as_str())
            .or_insert(entry.value.as_str());
    }
    fn expand(
        index: &HashMap<&str, &str>,
        value: &str,
        stack: &mut Vec<String>,
        work: &mut u64,
    ) -> Result<String, IniError> {
        if stack.len() > 64 {
            return Err(ierr("env expansion nesting too deep"));
        }
        let mut out = String::new();
        let mut chars = value.char_indices().peekable();
        while let Some((pos, c)) = chars.next() {
            if c != '$' {
                out.push(c);
                continue;
            }
            // Escaped \$ stays literal.
            if value[..pos].ends_with('\\') {
                out.pop();
                out.push('$');
                continue;
            }
            let name: String = match chars.peek() {
                Some((_, '{')) => {
                    chars.next();
                    let mut name = String::new();
                    let mut closed = false;
                    for (_, ch) in chars.by_ref() {
                        if ch == '}' {
                            closed = true;
                            break;
                        }
                        name.push(ch);
                        if name.len() > 1_024 {
                            return Err(ierr("env reference name too long"));
                        }
                    }
                    if !closed {
                        return Err(ierr("unterminated ${...} reference"));
                    }
                    name
                }
                Some((_, ch)) if ch.is_ascii_alphabetic() || *ch == '_' => {
                    let mut name = String::new();
                    while let Some((_, ch)) = chars.peek() {
                        if ch.is_ascii_alphanumeric() || *ch == '_' {
                            name.push(*ch);
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    name
                }
                _ => {
                    out.push('$');
                    continue;
                }
            };
            if stack.contains(&name) {
                return Err(ierr(format!("env expansion cycle at {name:?}")));
            }
            let target = index.get(name.as_str()).copied().unwrap_or("");
            *work = work.saturating_add(1 + target.len() as u64 + out.len() as u64);
            if *work > MAX_INTERPOLATE_WORK {
                return Err(ierr("env expansion work budget exceeded"));
            }
            stack.push(name);
            let expanded = expand(index, target, stack, work)?;
            stack.pop();
            out.push_str(&expanded);
            if out.len() > MAX_INTERPOLATE_OUTPUT {
                return Err(ierr("expanded env value exceeds cap"));
            }
        }
        // Literal-only values never hit the in-loop check
        // (proof20: 500 KB literal returned Ok).
        if out.len() > MAX_INTERPOLATE_OUTPUT {
            return Err(ierr("expanded env value exceeds cap"));
        }
        Ok(out)
    }
    let mut work: u64 = 0;
    expand(&index, value, &mut Vec::new(), &mut work)
}

// =====================================================================
// 6. Identifier checksums: Luhn, ISBN, ISSN, EAN/UPC, IBAN, cards
// =====================================================================

/// Cap on identifier-scan results.
pub const MAX_ID_SCAN_RESULTS: usize = 1_000;

fn digits_only(s: &str) -> Option<Vec<u32>> {
    // Scan cap (proof20): separator floods scanned whole.
    if s.len() > 4_096 {
        return None;
    }
    let mut out = Vec::new();
    for c in s.chars() {
        match c {
            '0'..='9' => out.push(c as u32 - '0' as u32),
            '-' | ' ' => {}
            _ => return None,
        }
        if out.len() > 64 {
            return None;
        }
    }
    Some(out)
}

/// Luhn check over a digit string (spaces/hyphens ignored).
pub fn luhn_valid(s: &str) -> bool {
    let Some(digits) = digits_only(s) else {
        return false;
    };
    if digits.len() < 2 {
        return false;
    }
    let mut sum: u32 = 0;
    for (i, digit) in digits.iter().rev().enumerate() {
        let mut value = *digit;
        if i % 2 == 1 {
            value *= 2;
            if value > 9 {
                value -= 9;
            }
        }
        sum = sum.saturating_add(value);
    }
    sum % 10 == 0
}

/// ISBN-10 validity (check digit may be `X`).
pub fn isbn10_valid(s: &str) -> bool {
    // Bail during the scan (proof20: whole input was
    // collected before the length check).
    let mut chars: Vec<char> = Vec::new();
    for c in s.chars() {
        if matches!(c, '-' | ' ') {
            continue;
        }
        chars.push(c);
        if chars.len() > 10 {
            return false;
        }
    }
    if chars.len() != 10 {
        return false;
    }
    let mut sum: u32 = 0;
    for (i, c) in chars.iter().enumerate() {
        let value = match c {
            '0'..='9' => *c as u32 - '0' as u32,
            'X' | 'x' if i == 9 => 10,
            _ => return false,
        };
        sum = sum.saturating_add(value * (10 - i as u32));
    }
    sum % 11 == 0
}

/// ISBN-13 validity (978/979 prefix required).
pub fn isbn13_valid(s: &str) -> bool {
    let Some(digits) = digits_only(s) else {
        return false;
    };
    if digits.len() != 13 || !(digits.starts_with(&[9, 7, 8]) || digits.starts_with(&[9, 7, 9])) {
        return false;
    }
    ean13_checksum_ok(&digits)
}

fn ean13_checksum_ok(digits: &[u32]) -> bool {
    if digits.len() != 13 {
        return false;
    }
    let mut sum: u32 = 0;
    for (i, digit) in digits.iter().enumerate() {
        sum = sum.saturating_add(digit * if i % 2 == 0 { 1 } else { 3 });
    }
    sum % 10 == 0
}

/// EAN-13 validity (any prefix).
pub fn ean13_valid(s: &str) -> bool {
    digits_only(s).is_some_and(|d| ean13_checksum_ok(&d))
}

/// UPC-A validity (12 digits).
pub fn upca_valid(s: &str) -> bool {
    let Some(digits) = digits_only(s) else {
        return false;
    };
    if digits.len() != 12 {
        return false;
    }
    let mut sum: u32 = 0;
    for (i, digit) in digits.iter().enumerate() {
        sum = sum.saturating_add(digit * if i % 2 == 0 { 3 } else { 1 });
    }
    sum % 10 == 0
}

/// Convert a valid ISBN-10 to ISBN-13 (978 prefix, new check).
pub fn isbn10_to_13(s: &str) -> Option<String> {
    if !isbn10_valid(s) {
        return None;
    }
    let cleaned: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
    let core = format!("978{}", &cleaned[..9]);
    let mut sum: u32 = 0;
    for (i, c) in core.chars().enumerate() {
        let digit = c as u32 - '0' as u32;
        sum += digit * if i % 2 == 0 { 1 } else { 3 };
    }
    let check = (10 - sum % 10) % 10;
    Some(format!("{core}{check}"))
}

/// ISSN validity (8 chars, check may be `X`).
pub fn issn_valid(s: &str) -> bool {
    // Bail during the scan (proof20: whole input was
    // collected before the length check).
    let mut chars: Vec<char> = Vec::new();
    for c in s.chars() {
        if matches!(c, '-' | ' ') {
            continue;
        }
        chars.push(c);
        if chars.len() > 8 {
            return false;
        }
    }
    if chars.len() != 8 {
        return false;
    }
    let mut sum: u32 = 0;
    for (i, c) in chars.iter().enumerate() {
        let value = match c {
            '0'..='9' => *c as u32 - '0' as u32,
            'X' | 'x' if i == 7 => 10,
            _ => return false,
        };
        sum = sum.saturating_add(value * (8 - i as u32));
    }
    sum % 11 == 0
}

/// Known IBAN lengths by country (subset; unknown countries
/// fall back to the ISO 15..=34 range and still get mod-97).
fn iban_country_len(country: &str) -> Option<usize> {
    Some(match country {
        "DE" => 22,
        "GB" => 22,
        "FR" => 27,
        "ES" => 24,
        "IT" => 27,
        "NL" => 18,
        "BE" => 16,
        "CH" => 21,
        "AT" => 20,
        "PL" => 28,
        "SE" => 24,
        "NO" => 15,
        "DK" => 18,
        "FI" => 18,
        "IE" => 22,
        "PT" => 25,
        "CZ" => 24,
        "HU" => 28,
        "GR" => 27,
        "TR" => 26,
        _ => return None,
    })
}

/// IBAN validity: structure, country length, mod-97 == 1.
/// The remainder is folded digit-by-digit (checked, no bignum).
pub fn iban_valid(s: &str) -> bool {
    let mut chars: Vec<char> = Vec::new();
    for c in s.chars() {
        if c.is_whitespace() {
            continue;
        }
        chars.push(c.to_ascii_uppercase());
        if chars.len() > 34 {
            return false;
        }
    }
    if !(15..=34).contains(&chars.len()) {
        return false;
    }
    if !chars[0].is_ascii_alphabetic()
        || !chars[1].is_ascii_alphabetic()
        || !chars[2].is_ascii_digit()
        || !chars[3].is_ascii_digit()
        || !chars.iter().all(|c| c.is_ascii_alphanumeric())
    {
        return false;
    }
    let country: String = chars[..2].iter().collect();
    if let Some(expected) = iban_country_len(&country) {
        if chars.len() != expected {
            return false;
        }
    }
    // Rearranged: BBAN + country + check digits, letters A=10..Z=35.
    let mut remainder: u32 = 0;
    for c in chars[4..].iter().chain(chars[..4].iter()) {
        if c.is_ascii_digit() {
            remainder = (remainder * 10 + (*c as u32 - '0' as u32)) % 97;
        } else {
            let value = *c as u32 - 'A' as u32 + 10;
            remainder = (remainder * 10 + value / 10) % 97;
            remainder = (remainder * 10 + value % 10) % 97;
        }
    }
    remainder == 1
}

/// Payment-card brand from prefix/length (Luhn checked by caller
/// via [`card_valid`]; brand alone does not imply validity).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardBrand {
    Visa,
    Mastercard,
    Amex,
    Discover,
    Unknown,
}

pub fn card_brand(s: &str) -> CardBrand {
    let Some(digits) = digits_only(s) else {
        return CardBrand::Unknown;
    };
    let prefix = |n: usize| -> u32 { digits.iter().take(n).fold(0, |acc, d| acc * 10 + d) };
    match digits.len() {
        13 | 16 | 19 if digits.first() == Some(&4) => CardBrand::Visa,
        16 if (51..=55).contains(&prefix(2)) || (2221..=2720).contains(&prefix(4)) => {
            CardBrand::Mastercard
        }
        15 if prefix(2) == 34 || prefix(2) == 37 => CardBrand::Amex,
        16 | 19
            if prefix(4) == 6011
                || prefix(2) == 65
                || (644..=649).contains(&prefix(3))
                || (622126..=622925).contains(&prefix(6)) =>
        {
            CardBrand::Discover
        }
        _ => CardBrand::Unknown,
    }
}

/// Card number validity: known brand, right length, Luhn ok.
pub fn card_valid(s: &str) -> bool {
    card_brand(s) != CardBrand::Unknown && luhn_valid(s)
}

/// A candidate identifier found in text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdCandidate {
    pub kind: &'static str,
    pub text: String,
    /// Byte range in the scanned text (char-boundary safe).
    pub start: usize,
    pub end: usize,
    pub valid: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdScan {
    pub candidates: Vec<IdCandidate>,
    pub truncated: bool,
}

/// Scan text for identifier-shaped tokens (digit runs with
/// hyphens, ISBN/ISSN with X, IBAN-shaped alphanumerics) and
/// report each with its checksum verdict. Non-ASCII text is a
/// separator; offsets always land on char boundaries.
pub fn scan_identifiers(text: &str) -> IdScan {
    let mut scan = IdScan::default();
    let mut end = text.len().min(MAX_LEAP17_BYTES);
    if end < text.len() {
        scan.truncated = true;
    }
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let text = &text[..end];
    let mut token_start: Option<usize> = None;
    let classify = |scan: &mut IdScan, start: usize, stop: usize| {
        let token = &text[start..stop];
        let trimmed = token.trim_matches('-');
        if trimmed.len() < 8 || trimmed.len() > 34 {
            return;
        }
        let lead = token.len() - token.trim_start_matches('-').len();
        let start = start + lead;
        let stop = start + trimmed.len();
        let digit_count = trimmed.chars().filter(|c| c.is_ascii_digit()).count();
        let candidate = if trimmed.len() >= 15
            && trimmed.chars().take(2).all(|c| c.is_ascii_alphabetic())
            && trimmed.chars().all(|c| c.is_ascii_alphanumeric())
        {
            Some(("iban", iban_valid(trimmed)))
        } else if digit_count == 13 {
            Some(
                if isbn13_valid(trimmed) || trimmed.replace('-', "").starts_with("97") {
                    ("isbn13", isbn13_valid(trimmed))
                } else {
                    ("ean13", ean13_valid(trimmed))
                },
            )
        } else if digit_count == 12 {
            Some(("upca", upca_valid(trimmed)))
        } else if (digit_count == 10 && trimmed.contains('-'))
            || (digit_count == 9 && trimmed.ends_with(['X', 'x']))
        {
            Some(("isbn10", isbn10_valid(trimmed)))
        } else if (digit_count == 8 && trimmed.contains('-'))
            || (digit_count == 7 && trimmed.ends_with(['X', 'x']))
        {
            Some(("issn", issn_valid(trimmed)))
        } else if (13..=19).contains(&digit_count)
            && trimmed.chars().all(|c| c.is_ascii_digit() || c == '-')
        {
            Some(("card", card_valid(trimmed)))
        } else {
            None
        };
        if let Some((kind, valid)) = candidate {
            if scan.candidates.len() >= MAX_ID_SCAN_RESULTS {
                scan.truncated = true;
                return;
            }
            scan.candidates.push(IdCandidate {
                kind,
                text: trimmed.to_string(),
                start,
                end: stop,
                valid,
            });
        }
    };
    for (pos, c) in text.char_indices() {
        let in_token = c.is_ascii_alphanumeric() || c == '-';
        match (token_start, in_token) {
            (None, true) => token_start = Some(pos),
            (Some(start), false) => {
                classify(&mut scan, start, pos);
                token_start = None;
            }
            _ => {}
        }
    }
    if let Some(start) = token_start {
        classify(&mut scan, start, text.len());
    }
    scan
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json(s: &str) -> JsonValue {
        parse_json(s).unwrap()
    }

    // ---- JSON ----
    #[test]
    fn json_parse_serialize_roundtrip() {
        let v = json(r#"{"a":[1,2.5e3,true,null,"é😀\n"],"b":{"c":"x/y~z"}}"#);
        assert_eq!(v.get("a").unwrap().type_name(), "array");
        let min = serialize_json(&v, false).unwrap();
        assert_eq!(parse_json(&min).unwrap(), v);
        let pretty = serialize_json(&v, true).unwrap();
        assert!(pretty.contains("\n  \"a\": ["));
        assert_eq!(json("1").as_f64(), Some(1.0));
        assert!(json("1").json_eq(&json("1.0")));
        assert!(!json("1e999").json_eq(&json("2e999")));
        assert_eq!(json(r#"{"a":1,"a":2}"#).get("a"), Some(&json("2")));
        assert_eq!(json(r#""\ud83d\ude00""#), JsonValue::String("😀".into()));
    }
    #[test]
    fn json_parse_rejects_hostile() {
        for bad in [
            "",
            "{",
            "[1,]",
            "01",
            "1.",
            "+1",
            "'x'",
            "\"a\nb\"",
            "\"\\ud800\"",
            "\"\\udc00\"",
            "tru",
            "{} x",
            "[}",
            "NaN",
            "1e",
            "--1",
        ] {
            assert!(parse_json(bad).is_err(), "{bad:?}");
        }
        let deep = "[".repeat(500);
        assert!(parse_json(&deep).is_err());
        let huge = format!("[{}]", "1,".repeat(200_000));
        assert!(parse_json(&huge).is_err());
    }
    #[test]
    fn json_forged_values_validated_iteratively() {
        let mut deep = JsonValue::Null;
        for _ in 0..5_000 {
            deep = JsonValue::Array(vec![deep]);
        }
        assert!(validate_json_value(&deep).is_err());
        assert!(serialize_json(&deep, false).is_err());
        assert!(json_pointer_get(&deep, "/0").is_err());
        std::mem::forget(deep); // avoid recursive drop of forged depth
        let bad_num = JsonValue::Number("01; DROP".into());
        assert!(validate_json_value(&bad_num).is_err());
        let wide = JsonValue::Array(vec![JsonValue::Null; MAX_JSON_NODES + 1]);
        assert!(validate_json_value(&wide).is_err());
    }
    #[test]
    fn pointer_resolution_and_escapes() {
        let v = json(r#"{"a/b":{"~key":[10,20]},"":1}"#);
        assert_eq!(json_pointer_get(&v, "").unwrap(), Some(&v));
        assert_eq!(
            json_pointer_get(&v, "/a~1b/~0key/1").unwrap(),
            Some(&json("20"))
        );
        assert_eq!(json_pointer_get(&v, "/").unwrap(), Some(&json("1")));
        assert_eq!(json_pointer_get(&v, "/missing").unwrap(), None);
        assert!(json_pointer_get(&v, "a").is_err());
        assert!(json_pointer_get(&v, "/a~2b").is_err());
        assert!(json_pointer_get(&v, "/a~1b/~0key/01").is_err());
        assert!(json_pointer_get(&v, "/a~1b/~0key/-").is_err());
        assert!(json_pointer_get(&v, "/a~1b/~0key/99999999999999999999").is_err());
        assert_eq!(pointer_escape("a/b~c"), "a~1b~0c");
    }
    #[test]
    fn patch_all_ops() {
        let doc = json(r#"{"a":1,"list":[1,2,3],"gone":true}"#);
        let patch = json(
            r#"[
          {"op":"test","path":"/a","value":1.0},
          {"op":"replace","path":"/a","value":2},
          {"op":"add","path":"/list/-","value":4},
          {"op":"add","path":"/list/0","value":0},
          {"op":"remove","path":"/gone"},
          {"op":"copy","from":"/a","path":"/b"},
          {"op":"move","from":"/b","path":"/c"}
        ]"#,
        );
        let out = apply_json_patch(&doc, &patch).unwrap();
        assert_eq!(out, json(r#"{"a":2,"list":[0,1,2,3,4],"c":2}"#));
        assert_eq!(doc.get("a"), Some(&json("1"))); // original untouched
    }
    #[test]
    fn patch_failures_are_atomic() {
        let doc = json(r#"{"a":{"b":1}}"#);
        for patch in [
            r#"[{"op":"test","path":"/a/b","value":2}]"#,
            r#"[{"op":"remove","path":"/nope"}]"#,
            r#"[{"op":"replace","path":"/nope","value":1}]"#,
            r#"[{"op":"move","from":"/a","path":"/a/b/c"}]"#,
            r#"[{"op":"frobnicate","path":"/a"}]"#,
            r#"[{"op":"add","path":"/a/b/c","value":1}]"#,
            r#"[{"path":"/a"}]"#,
            r#"{"op":"add"}"#,
        ] {
            assert!(apply_json_patch(&doc, &json(patch)).is_err(), "{patch}");
        }
    }
    #[test]
    fn patch_work_budget_product() {
        // Many ops × a largish document must fail closed.
        let doc = JsonValue::Array(vec![JsonValue::Number("1".into()); 3_000]);
        let ops: Vec<JsonValue> = (0..3_000)
            .map(|_| json(r#"{"op":"test","path":"/0","value":1}"#))
            .collect();
        assert!(apply_json_patch(&doc, &JsonValue::Array(ops)).is_err());
    }
    #[test]
    fn merge_patch_rfc7396() {
        let target = json(r#"{"a":"b","c":{"d":"e","f":"g"}}"#);
        let patch = json(r#"{"a":"z","c":{"f":null,"h":"i"}}"#);
        assert_eq!(
            merge_patch(&target, &patch).unwrap(),
            json(r#"{"a":"z","c":{"d":"e","h":"i"}}"#)
        );
        assert_eq!(
            merge_patch(&json(r#"{"a":1}"#), &json("[1,2]")).unwrap(),
            json("[1,2]")
        );
        assert_eq!(
            merge_patch(&json("[1]"), &json(r#"{"a":1}"#)).unwrap(),
            json(r#"{"a":1}"#)
        );
    }
    #[test]
    fn diff_then_apply_roundtrip() {
        let before = json(r#"{"a":1,"b":[1,2,3],"c":{"x":1,"y":2}}"#);
        let after = json(r#"{"a":2,"b":[1,9],"c":{"x":1,"z":3},"d":true}"#);
        let patch = diff_json_patch(&before, &after).unwrap();
        assert_eq!(apply_json_patch(&before, &patch).unwrap(), after);
        assert_eq!(diff_json_patch(&before, &before).unwrap(), json("[]"));
        let scalar = diff_json_patch(&json("1"), &json(r#""é""#)).unwrap();
        assert_eq!(
            apply_json_patch(&json("1"), &scalar).unwrap(),
            json(r#""é""#)
        );
    }

    // ---- Mustache ----
    #[test]
    fn mustache_variables_and_escaping() {
        let ctx = json(r#"{"name":"<Élodie & \"co\">","raw":"<b>","n":42,"missing":null}"#);
        assert_eq!(
            render_template("Hi {{name}}!", &ctx, &[]).unwrap(),
            "Hi &lt;Élodie &amp; &quot;co&quot;&gt;!"
        );
        assert_eq!(
            render_template("{{{raw}}} {{&raw}} {{n}} {{nope}}x", &ctx, &[]).unwrap(),
            "<b> <b> 42 x"
        );
    }
    #[test]
    fn mustache_sections_inverted_dotted() {
        let ctx = json(
            r#"{"user":{"name":"Ana"},"items":[{"v":1},{"v":2}],"empty":[],"flag":true,"who":"outer"}"#,
        );
        assert_eq!(
            render_template("{{#user}}{{name}}/{{who}}{{/user}}", &ctx, &[]).unwrap(),
            "Ana/outer"
        );
        assert_eq!(
            render_template("{{#items}}{{v}};{{/items}}", &ctx, &[]).unwrap(),
            "1;2;"
        );
        assert_eq!(
            render_template("{{^empty}}none{{/empty}}{{#flag}}yes{{/flag}}", &ctx, &[]).unwrap(),
            "noneyes"
        );
        assert_eq!(render_template("{{user.name}}", &ctx, &[]).unwrap(), "Ana");
        assert_eq!(
            render_template(
                "{{#items}}{{.}}{{/items}}",
                &json(r#"{"items":["é","b"]}"#),
                &[]
            )
            .unwrap(),
            "éb"
        );
        assert_eq!(
            render_template("{{^missing}}gone{{/missing}}", &ctx, &[]).unwrap(),
            "gone"
        );
    }
    #[test]
    fn mustache_standalone_partials_delimiters() {
        let ctx = json(r#"{"items":[1,2],"name":"N"}"#);
        let tpl = "A\n{{#items}}\n- {{.}}\n{{/items}}\nB";
        assert_eq!(render_template(tpl, &ctx, &[]).unwrap(), "A\n- 1\n- 2\nB");
        let partials = vec![("row".to_string(), "one\ntwo\n".to_string())];
        assert_eq!(
            render_template("x\n  {{>row}}\ny", &ctx, &partials).unwrap(),
            "x\n  one\n  two\ny"
        );
        assert_eq!(
            render_template("{{=<% %>=}}<%name%> {{name}}", &ctx, &[]).unwrap(),
            "N {{name}}"
        );
        assert_eq!(
            render_template("a{{! comment }}b", &ctx, &[]).unwrap(),
            "ab"
        );
    }
    #[test]
    fn mustache_hostile() {
        let ctx = json("{}");
        for bad in [
            "{{#a}}x",
            "{{/a}}",
            "{{#a}}{{/b}}",
            "{{>nope}}",
            "{{name}",
            "{{{name}}",
            "{{#}}{{/}}",
        ] {
            assert!(render_template(bad, &ctx, &[]).is_err(), "{bad}");
        }
        // Self-including partial: depth/budget, not a hang.
        let partials = vec![("loop".to_string(), "{{>loop}}".to_string())];
        assert!(render_template("{{>loop}}", &ctx, &partials).is_err());
        // Section expansion product: nested arrays.
        let inner: Vec<JsonValue> = (0..1_000).map(|_| JsonValue::Number("1".into())).collect();
        let outer: Vec<JsonValue> = (0..90).map(|_| JsonValue::Array(inner.clone())).collect();
        let big = JsonValue::Object(vec![("rows".into(), JsonValue::Array(outer))]);
        assert!(render_template(
            &format!(
                "{{{{#rows}}}}{{{{#.}}}}{}{{{{/.}}}}{{{{/rows}}}}",
                "{{.}}".repeat(30)
            ),
            &big,
            &[]
        )
        .is_err());
        let forged = JsonValue::Object(vec![("x".into(), JsonValue::Number("nope".into()))]);
        assert!(render_template("{{x}}", &forged, &[]).is_err());
    }

    // ---- Glob ----
    #[test]
    fn glob_basics_and_globstar() {
        assert!(glob_match("*.rs", "main.rs").unwrap());
        assert!(!glob_match("*.rs", "src/main.rs").unwrap());
        assert!(glob_match("**/*.rs", "main.rs").unwrap());
        assert!(glob_match("**/*.rs", "a/b/main.rs").unwrap());
        assert!(glob_match("a/**/b", "a/b").unwrap());
        assert!(glob_match("a/**/b", "a/x/y/b").unwrap());
        assert!(!glob_match("a/**/b", "a/x/y/c").unwrap());
        assert!(glob_match("a/**", "a").unwrap());
        assert!(glob_match("a/**", "a/x/y").unwrap());
        assert!(glob_match("**", "any/thing.txt").unwrap());
        assert!(glob_match("file?.txt", "file1.txt").unwrap());
        assert!(!glob_match("file?.txt", "file12.txt").unwrap());
        assert!(glob_match("*.tar.gz", "x.tar.gz").unwrap());
        assert!(glob_match(r"literal\*star", "literal*star").unwrap());
        assert!(glob_match("café/*.md", "café/été.md").unwrap());
    }
    #[test]
    fn glob_classes_posix_dot_case() {
        assert!(glob_match("[a-c]x", "bx").unwrap());
        assert!(!glob_match("[!a-c]x", "bx").unwrap());
        assert!(glob_match("[[:alpha:]][[:digit:]]", "é7").unwrap());
        assert!(glob_match("[]a]", "]").unwrap());
        assert!(!glob_match("*", ".hidden").unwrap());
        assert!(glob_match(".*", ".hidden").unwrap());
        assert!(!glob_match("a/*", "a/.hidden").unwrap());
        let ci = GlobOptions {
            case_insensitive: true,
            ..Default::default()
        };
        assert!(glob_match_with("*.RS", "main.rs", ci).unwrap());
        let cross = GlobOptions {
            literal_separator: false,
            ..Default::default()
        };
        assert!(glob_match_with("*.rs", "src/main.rs", cross).unwrap());
    }
    #[test]
    fn glob_extglob() {
        assert!(glob_match("*.@(rs|toml)", "main.rs").unwrap());
        assert!(!glob_match("*.@(rs|toml)", "main.md").unwrap());
        assert!(glob_match("file?(1).txt", "file.txt").unwrap());
        assert!(glob_match("file?(1).txt", "file1.txt").unwrap());
        assert!(glob_match("a*(bc)d", "abcbcbcd").unwrap());
        assert!(glob_match("a+(bc)d", "abcd").unwrap());
        assert!(!glob_match("a+(bc)d", "ad").unwrap());
        assert!(glob_match("!(*.rs)", "main.md").unwrap());
        assert!(!glob_match("!(*.rs)", "main.rs").unwrap());
        assert!(glob_match("@(a|b)@(1|2)", "b2").unwrap());
        assert!(glob_match("*(a|b)c", "ababc").unwrap());
    }
    #[test]
    fn glob_hostile() {
        for bad in ["[abc", "[z-a]", "@(a|b", "[[:nope:]]", &"*".repeat(9_000)] {
            assert!(glob_match(bad, "x").is_err(), "{bad:.20}");
        }
        // Pathological stars terminate (budget or answer).
        let pattern = "*a*a*a*a*a*a*a*a*b";
        let path = "a".repeat(200);
        assert_eq!(glob_match(pattern, &path).unwrap_or(false), false);
        let filtered = glob_filter(
            "*.rs",
            &["a.rs".into(), "b.md".into(), "c.rs".into()],
            GlobOptions::default(),
        )
        .unwrap();
        assert_eq!(filtered.matched, vec!["a.rs", "c.rs"]);
        assert_eq!(filtered.examined, 3);
    }
    #[test]
    fn brace_expansion() {
        assert_eq!(expand_braces("a{b,c}d").unwrap(), vec!["abd", "acd"]);
        assert_eq!(
            expand_braces("{a,b}{1,2}").unwrap(),
            vec!["a1", "a2", "b1", "b2"]
        );
        assert_eq!(
            expand_braces("x{1..4}y").unwrap(),
            vec!["x1y", "x2y", "x3y", "x4y"]
        );
        assert_eq!(
            expand_braces("{01..10..3}").unwrap(),
            vec!["01", "04", "07", "10"]
        );
        assert_eq!(expand_braces("{c..a}").unwrap(), vec!["c", "b", "a"]);
        assert_eq!(expand_braces("{a,{b,c}}").unwrap(), vec!["a", "b", "c"]);
        assert_eq!(expand_braces("no-braces").unwrap(), vec!["no-braces"]);
        assert_eq!(expand_braces("{single}").unwrap(), vec!["{single}"]);
        assert_eq!(expand_braces(r"\{a,b\}").unwrap(), vec!["{a,b}"]);
        assert_eq!(expand_braces("{,x}").unwrap(), vec!["", "x"]);
        assert_eq!(expand_braces("été{a,b}").unwrap(), vec!["étéa", "étéb"]);
    }
    #[test]
    fn brace_bombs_fail_closed() {
        assert!(expand_braces(&"{a,b}".repeat(20)).is_err());
        assert!(expand_braces("{1..100000}").is_err());
        assert!(expand_braces("{a..z}{a..z}{a..z}").is_err());
        assert!(expand_braces(&"{".repeat(100)).is_ok()); // unterminated = literal
    }

    // ---- URI ----
    #[test]
    fn uri_parse_serialize() {
        let uri = parse_uri("https://user:pass@example.com:8080/a/b?x=1#frag").unwrap();
        assert_eq!(uri.scheme.as_deref(), Some("https"));
        assert_eq!(uri.authority.as_ref().unwrap().host, "example.com");
        assert_eq!(uri.authority.as_ref().unwrap().port, Some(8080));
        assert_eq!(
            serialize_uri(&uri).unwrap(),
            "https://user:pass@example.com:8080/a/b?x=1#frag"
        );
        let v6 = parse_uri("http://[2001:db8::1]:80/").unwrap();
        assert_eq!(v6.authority.unwrap().host, "[2001:db8::1]");
        assert_eq!(
            parse_uri_reference("//example.com/p")
                .unwrap()
                .authority
                .unwrap()
                .host,
            "example.com"
        );
        assert_eq!(
            parse_uri_reference("mailto:a@b.example").unwrap().path,
            "a@b.example"
        );
    }
    #[test]
    fn uri_rejects_hostile() {
        for bad in [
            "http://example.com:99999/",
            "http://example.com:12x/",
            "http://exa mple.com/",
            "http://example.com/%zz",
            "http://example.com/%1",
            "1http://x/",
            "http://[::1",
            "http://[gggg::1]/",
            "http://é.example/",
            "a b",
            "http://x/\u{7f}",
        ] {
            assert!(parse_uri(bad).is_err(), "{bad:?}");
        }
        assert!(parse_uri("/relative").is_err());
        let forged = Uri {
            scheme: Some("ht tp".into()),
            path: "/x".into(),
            ..Default::default()
        };
        assert!(serialize_uri(&forged).is_err());
        let forged2 = Uri {
            scheme: Some("http".into()),
            authority: Some(UriAuthority {
                userinfo: None,
                host: "ok.example".into(),
                port: Some(80),
            }),
            path: "relative".into(),
            ..Default::default()
        };
        assert!(validate_uri(&forged2).is_err());
    }
    #[test]
    fn uri_normalize() {
        let uri = parse_uri("HTTP://EXAMPLE.com:80/a/./b/../c/%7euser/%2f").unwrap();
        assert_eq!(
            serialize_uri(&normalize_uri(&uri).unwrap()).unwrap(),
            "http://example.com/a/c/~user/%2F"
        );
        let empty = parse_uri("https://example.com").unwrap();
        assert_eq!(
            serialize_uri(&normalize_uri(&empty).unwrap()).unwrap(),
            "https://example.com/"
        );
        assert_eq!(remove_dot_segments("/a/b/c/./../../g"), "/a/g");
        assert_eq!(remove_dot_segments("mid/content=5/../6"), "mid/6");
    }
    #[test]
    fn uri_resolve_rfc3986_examples() {
        let base = parse_uri("http://a/b/c/d;p?q").unwrap();
        let cases = [
            ("g", "http://a/b/c/g"),
            ("./g", "http://a/b/c/g"),
            ("g/", "http://a/b/c/g/"),
            ("/g", "http://a/g"),
            ("//x/y", "http://x/y"),
            ("?y", "http://a/b/c/d;p?y"),
            ("g?y", "http://a/b/c/g?y"),
            ("#s", "http://a/b/c/d;p?q#s"),
            ("g#s", "http://a/b/c/g#s"),
            (";x", "http://a/b/c/;x"),
            ("", "http://a/b/c/d;p?q"),
            (".", "http://a/b/c/"),
            ("..", "http://a/b/"),
            ("../g", "http://a/b/g"),
            ("../..", "http://a/"),
            ("../../g", "http://a/g"),
            ("../../../g", "http://a/g"),
            ("/./g", "http://a/g"),
            ("/../g", "http://a/g"),
            ("g.", "http://a/b/c/g."),
            (".g", "http://a/b/c/.g"),
            ("./../g", "http://a/b/g"),
            ("g/./h", "http://a/b/c/g/h"),
            ("g/../h", "http://a/b/c/h"),
            ("https://z/p", "https://z/p"),
        ];
        for (reference, expected) in cases {
            let resolved = resolve_uri(&base, &parse_uri_reference(reference).unwrap()).unwrap();
            assert_eq!(
                serialize_uri(&resolved).unwrap(),
                expected,
                "ref {reference:?}"
            );
        }
    }
    #[test]
    fn uri_query_pairs() {
        let pairs = query_pairs("a=1&b=hello+world&c=%C3%A9&d&e=").unwrap();
        assert_eq!(
            pairs,
            vec![
                ("a".into(), "1".into()),
                ("b".into(), "hello world".into()),
                ("c".into(), "é".into()),
                ("d".into(), "".into()),
                ("e".into(), "".into()),
            ]
        );
        assert_eq!(
            build_query(&pairs).unwrap(),
            "a=1&b=hello+world&c=%C3%A9&d=&e="
        );
        assert!(query_pairs("a=%zz").is_err());
        assert!(query_pairs("a=%ff%fe").is_err()); // not UTF-8
    }

    // ---- INI / dotenv ----
    #[test]
    fn ini_parse_lookup_diagnostics() {
        let doc = parse_ini("; comment\nroot = 1\n[Server]\nhost = example.com ; note\nport: 8080\nquoted = \"a ; b\"\nurl = http://x/#frag\n[server]\nhost = other.example\nbad line here\n= orphan\n");
        assert_eq!(doc.get("", "root"), Some("1"));
        assert_eq!(doc.get("SERVER", "HOST"), Some("other.example")); // dup merged, later wins
        assert_eq!(doc.get("server", "port"), Some("8080"));
        assert_eq!(doc.get("server", "quoted"), Some("a ; b"));
        assert_eq!(doc.get("server", "url"), Some("http://x/#frag"));
        assert!(doc.diagnostics.iter().any(|d| d.contains("duplicate key")));
        assert!(doc.diagnostics.iter().any(|d| d.contains("repeated")));
        assert!(doc.diagnostics.iter().any(|d| d.contains("empty key")));
    }
    #[test]
    fn ini_interpolation_and_bombs() {
        let doc = parse_ini(
            "[app]\nname = crab\n[paths]\nbase = /srv/${app.name}\nfull = ${base}/data\n",
        );
        assert_eq!(
            interpolate_ini(&doc, "paths", "full").unwrap(),
            "/srv/crab/data"
        );
        let cyclic = parse_ini("[s]\na = ${b}\nb = ${a}\n");
        assert!(interpolate_ini(&cyclic, "s", "a").is_err());
        let missing = parse_ini("[s]\na = ${nope}\n");
        assert!(interpolate_ini(&missing, "s", "a").is_err());
        // Doubling chain: each level doubles the expansion.
        let mut text = String::from("[s]\na0 = xxxxxxxxxx\n");
        for i in 1..30 {
            text.push_str(&format!("a{i} = ${{a{0}}}${{a{0}}}\n", i - 1));
        }
        let bomb = parse_ini(&text);
        assert!(interpolate_ini(&bomb, "s", "a29").is_err());
        let forged = IniDocument {
            sections: vec![IniSection {
                name: "s".into(),
                entries: vec![IniEntry {
                    key: "k".into(),
                    value: "v".into(),
                    line: 1,
                }],
            }],
            diagnostics: vec!["x".into(); 20_000],
            truncated: false,
        };
        assert!(interpolate_ini(&forged, "s", "k").is_err());
    }
    #[test]
    fn dotenv_parse_expand_audit() {
        let doc = parse_dotenv("# c\nexport A=1\nB='literal $A'\nC=\"line\\nbreak\"\nD=plain # note\nE=\"multi\nline\"\nBAD-NAME=x\nA=2\n");
        assert_eq!(doc.get("A"), Some("2"));
        assert_eq!(doc.get("B"), Some("literal $A"));
        assert_eq!(doc.get("C"), Some("line\nbreak"));
        assert_eq!(doc.get("D"), Some("plain"));
        assert_eq!(doc.get("E"), Some("multi\nline"));
        assert!(doc
            .diagnostics
            .iter()
            .any(|d| d.contains("invalid variable")));
        assert_eq!(expand_env_value(&doc, "a=$A b=${A}").unwrap(), "a=2 b=2");
        assert_eq!(doc.audit_required(&["A", "ZZZ"]).unwrap().len(), 1);
        let cyclic = parse_dotenv("X=${Y}\nY=${X}\n");
        assert!(expand_env_value(&cyclic, "${X}").is_err());
    }

    // ---- Identifiers ----
    #[test]
    fn identifier_checksums() {
        assert!(luhn_valid("79927398713"));
        assert!(!luhn_valid("79927398710"));
        assert!(isbn10_valid("0-306-40615-2"));
        assert!(isbn10_valid("0-8044-2957-X"));
        assert!(!isbn10_valid("0-306-40615-3"));
        assert!(isbn13_valid("978-0-306-40615-7"));
        assert_eq!(
            isbn10_to_13("0-306-40615-2").as_deref(),
            Some("9780306406157")
        );
        assert!(issn_valid("2049-3630"));
        assert!(ean13_valid("4006381333931"));
        assert!(upca_valid("036000291452"));
        assert!(!upca_valid("036000291453"));
    }
    #[test]
    fn iban_and_cards() {
        assert!(iban_valid("DE89 3704 0044 0532 0130 00"));
        assert!(iban_valid("GB29 NWBK 6016 1331 9268 19"));
        assert!(!iban_valid("DE88 3704 0044 0532 0130 00"));
        assert!(!iban_valid("DE89 3704")); // wrong country length
        assert!(!iban_valid("XX00 1234 5678 9012 3456"));
        assert_eq!(card_brand("4111 1111 1111 1111"), CardBrand::Visa);
        assert!(card_valid("4111111111111111"));
        assert_eq!(card_brand("5500 0055 5555 5559"), CardBrand::Mastercard);
        assert!(card_valid("378282246310005"));
        assert!(!card_valid("4111111111111112"));
    }
    #[test]
    fn identifier_scan_non_ascii_offsets() {
        let text = "café ☕ isbn 978-0-306-40615-7 et DE89370400440532013000 fin 12345678";
        let scan = scan_identifiers(text);
        assert_eq!(scan.candidates.len(), 2, "{:?}", scan.candidates);
        for candidate in &scan.candidates {
            assert!(text.is_char_boundary(candidate.start));
            assert_eq!(&text[candidate.start..candidate.end], candidate.text);
            assert!(candidate.valid);
        }
        assert_eq!(scan.candidates[0].kind, "isbn13");
        assert_eq!(scan.candidates[1].kind, "iban");
        let invalid = scan_identifiers("code 978-0-306-40615-8 here");
        assert_eq!(invalid.candidates.len(), 1);
        assert!(!invalid.candidates[0].valid);
        assert!(scan_identifiers(&"é".repeat(600_000)).truncated);
    }

    #[test]
    fn proof6_serialize_aggregate_scalar_cap() {
        // Per-string (1 MiB) and node (100k) caps alone let a
        // forged value write ~100 GB before the post-write
        // output cap refused it.
        let value = JsonValue::Array(vec![JsonValue::String("x".repeat(100_000)); 100]);
        assert!(validate_json_value(&value).is_ok());
        assert_eq!(json_scalar_bytes(&value), 10_000_000);
        assert!(serialize_json(&value, false).is_err());
        // Wide forged arrays are refused by node count
        // without materialising an unbounded stack.
        let wide = JsonValue::Array(vec![JsonValue::Null; MAX_JSON_NODES + 1]);
        assert!(validate_json_value(&wide).is_err());
    }
    #[test]
    fn proof9_brace_range_extreme_and_noncanonical_steps() {
        assert_eq!(expand_braces("{a..z..9223372036854775807}").unwrap(), ["a"]);
        assert_eq!(expand_braces("{z..a..9223372036854775807}").unwrap(), ["z"]);
        assert_eq!(
            expand_braces("{1..10..-9223372036854775808}").unwrap(),
            ["1"]
        );
        assert_eq!(
            expand_braces("{10..1..-9223372036854775808}").unwrap(),
            ["10"]
        );
        // Step follows the endpoint grammar: no '+' sign, no
        // leading zeros (bash treats both as literal text).
        assert_eq!(expand_braces("{1..5..+2}").unwrap(), ["{1..5..+2}"]);
        assert_eq!(expand_braces("{1..5..002}").unwrap(), ["{1..5..002}"]);
        assert_eq!(expand_braces("{1..5..2}").unwrap(), ["1", "3", "5"]);
    }

    #[test]
    fn proof9_json_eq_duplicate_keys_symmetric() {
        let a = JsonValue::Object(vec![
            ("k".into(), JsonValue::Number("1".into())),
            ("k".into(), JsonValue::Number("1".into())),
        ]);
        let b = JsonValue::Object(vec![
            ("k".into(), JsonValue::Number("1".into())),
            ("k".into(), JsonValue::Number("2".into())),
        ]);
        assert!(!a.json_eq(&b));
        assert!(!b.json_eq(&a));
        assert!(a.json_eq(&a.clone()));
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_mustache_empty_and_multibyte_tags_do_not_panic() {
        assert!(render_template("{{}}", &JsonValue::Null, &[]).is_err());
        assert!(render_template("{{&}}", &JsonValue::Null, &[]).is_err());
        assert!(render_template("{{#}}x{{/}}", &JsonValue::Null, &[]).is_err());
        // A multibyte-leading variable name is a lookup, not
        // a byte-slice panic.
        assert_eq!(
            render_template("a{{é}}b", &JsonValue::Null, &[]).unwrap(),
            "ab"
        );
    }
}
