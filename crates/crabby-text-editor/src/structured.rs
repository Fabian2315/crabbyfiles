//! Structured-data checking (Leap-8): JSON validation with
//! error positions, pretty/minify/key-sort rendering, XML
//! well-formedness checking, and a YAML-subset structure
//! audit. Pure logic, no dependencies — the editor has no
//! serde/parsers and this module does not add any.
//!
//! Honesty notes: the JSON parser is a full RFC 8259 grammar
//! check (numbers, string escapes incl. surrogate pairs,
//! duplicate-key warnings). The XML checker is
//! well-formedness only (no DTD/schema validation, no
//! namespace resolution beyond name shape). The YAML audit
//! is deliberately a subset: indentation structure,
//! duplicate mapping keys, anchors/aliases, flow balance
//! and common `key:value` mistakes — it is not a YAML
//! parser and never claims a document is valid YAML, only
//! that no audited problem was found.
//!
//! Hostile-input rules: input size, nesting depth, node
//! count and diagnostic count are all capped; every scan
//! is linear-ish and char-boundary safe; nothing panics on
//! truncated or adversarial input.

use crate::leap17::valid_json_number;

/// Most input one structured check will examine.
pub const MAX_STRUCTURED_BYTES: usize = 1024 * 1024;
/// Deepest JSON/XML nesting accepted before an error.
pub const MAX_STRUCTURED_DEPTH: usize = 128;
/// Most JSON values / XML elements one parse will build.
pub const MAX_STRUCTURED_NODES: usize = 100_000;
/// Most diagnostics one report returns.
pub const MAX_DIAGNOSTICS: usize = 200;
/// Most bytes one JSON render (pretty/minified) produces.
/// Depth x breadth pretty-printing amplified ~100 KiB of
/// input into tens of MB; renders past this are refused
/// (format/minify) or explicitly marked truncated.
pub const MAX_STRUCTURED_OUTPUT: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StructuredKind {
    Json,
    Xml,
    Yaml,
}

impl StructuredKind {
    pub fn name(self) -> &'static str {
        match self {
            StructuredKind::Json => "json",
            StructuredKind::Xml => "xml",
            StructuredKind::Yaml => "yaml",
        }
    }

    pub fn from_name(name: &str) -> Option<StructuredKind> {
        // No "jsonc"/"html" aliases (proof16): the checkers
        // are strict JSON / XML well-formedness, so aliasing
        // promised support that then rejected valid JSONC
        // (comments, trailing commas) and HTML (void
        // elements, unclosed tags). SVG/XHTML are XML.
        match name.to_ascii_lowercase().as_str() {
            "json" => Some(StructuredKind::Json),
            "xml" | "svg" | "xhtml" => Some(StructuredKind::Xml),
            "yaml" | "yml" => Some(StructuredKind::Yaml),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagKind {
    Syntax,
    DuplicateKey,
    DuplicateAttribute,
    MismatchedTag,
    UnclosedTag,
    UndefinedAlias,
    BadIndentation,
    TabIndentation,
    FlowImbalance,
    TrailingContent,
    TooDeep,
    TooLarge,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    pub kind: DiagKind,
    pub severity: Severity,
    pub message: String,
    /// Byte offset into the checked text.
    pub offset: usize,
    /// 0-based line and column-in-chars.
    pub line: usize,
    pub col: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StructuredStats {
    /// JSON values or XML elements or YAML content lines.
    pub nodes: usize,
    pub max_depth: usize,
    /// JSON object keys / XML attributes / YAML mapping keys.
    pub keys: usize,
    pub duplicate_keys: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructuredReport {
    pub kind: StructuredKind,
    /// No error-severity diagnostics. For YAML this means
    /// "no audited problem found", not "valid YAML".
    pub valid: bool,
    pub diagnostics: Vec<Diagnostic>,
    /// A cap (input size / diagnostics) stopped the check;
    /// never present a truncated report as all-clear.
    pub truncated: bool,
    pub stats: StructuredStats,
}

impl StructuredReport {
    pub fn error_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .count()
    }
    pub fn warning_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Warning)
            .count()
    }
    /// First error, if any (the one a status bar shows).
    pub fn first_error(&self) -> Option<&Diagnostic> {
        self.diagnostics
            .iter()
            .find(|d| d.severity == Severity::Error)
    }
}

fn line_col(text: &str, offset: usize) -> (usize, usize) {
    let mut line = 0usize;
    let mut col = 0usize;
    for (i, c) in text.char_indices() {
        if i >= offset {
            break;
        }
        if c == '\n' {
            line += 1;
            col = 0;
        } else {
            col += 1;
        }
    }
    (line, col)
}

fn diag(
    text: &str,
    kind: DiagKind,
    severity: Severity,
    offset: usize,
    message: impl Into<String>,
) -> Diagnostic {
    let offset = offset.min(text.len());
    let (line, col) = line_col(text, offset);
    Diagnostic {
        kind,
        severity,
        message: message.into(),
        offset,
        line,
        col,
    }
}

struct DiagSink<'a> {
    text: &'a str,
    out: Vec<Diagnostic>,
    truncated: bool,
    /// Any error seen, retained or dropped past the cap
    /// (proof21: an error after 200 warnings was dropped
    /// and the report claimed valid).
    saw_error: bool,
    /// (offset, line, col) of the last diagnostic: offsets
    /// arrive mostly in increasing order, and recomputing
    /// line/col from byte 0 per diagnostic made a report
    /// with 200 diagnostics on a 1 MiB input scan 200 MiB.
    line_col_cache: (usize, usize, usize),
}

impl<'a> DiagSink<'a> {
    fn new(text: &'a str) -> Self {
        DiagSink {
            text,
            out: Vec::new(),
            truncated: false,
            saw_error: false,
            line_col_cache: (0, 0, 0),
        }
    }
    fn push(&mut self, kind: DiagKind, severity: Severity, offset: usize, msg: impl Into<String>) {
        if severity == Severity::Error {
            self.saw_error = true;
        }
        if self.out.len() >= MAX_DIAGNOSTICS {
            self.truncated = true;
            return;
        }
        let offset = offset.min(self.text.len());
        let (mut at, mut line, mut col) = self.line_col_cache;
        if offset < at {
            at = 0;
            line = 0;
            col = 0;
        }
        // Advance char by char from the cached position;
        // `at`/`offset` may sit inside a scalar only if a
        // caller passed such an offset, in which case we
        // stop at the last boundary at or before it, as
        // `line_col` did.
        for (i, c) in self.text[at..].char_indices() {
            if at + i >= offset {
                break;
            }
            if c == '\n' {
                line += 1;
                col = 0;
            } else {
                col += 1;
            }
        }
        self.line_col_cache = (offset, line, col);
        self.out.push(Diagnostic {
            kind,
            severity,
            message: msg.into(),
            offset,
            line,
            col,
        });
    }
    fn error(&mut self, kind: DiagKind, offset: usize, msg: impl Into<String>) {
        self.push(kind, Severity::Error, offset, msg);
    }
    fn warn(&mut self, kind: DiagKind, offset: usize, msg: impl Into<String>) {
        self.push(kind, Severity::Warning, offset, msg);
    }
}

// ------------------------------------------------------------------
// JSON
// ------------------------------------------------------------------

/// A parsed JSON value. Numbers keep their source lexeme so
/// rendering never loses precision or reformats `1e2`/`1.0`
/// behind the user's back.
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

// Manual Clone/PartialEq/Debug: the derived impls recursed
// once per nesting level, overflowing the stack on a forged
// deep tree (Drop below was already iterative). Clone and
// equality are exact and iterative; Debug keeps the derived
// format but truncates past a depth cap.
impl Clone for JsonValue {
    fn clone(&self) -> JsonValue {
        let mut stack: Vec<(&JsonValue, bool)> = vec![(self, false)];
        let mut done: Vec<JsonValue> = Vec::new();
        while let Some((value, visited)) = stack.pop() {
            match value {
                JsonValue::Null => done.push(JsonValue::Null),
                JsonValue::Bool(b) => done.push(JsonValue::Bool(*b)),
                JsonValue::Number(n) => done.push(JsonValue::Number(n.clone())),
                JsonValue::String(s) => done.push(JsonValue::String(s.clone())),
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
            return f.write_str("…");
        }
        match self {
            JsonValue::Null => f.write_str("Null"),
            JsonValue::Bool(b) => f.debug_tuple("Bool").field(b).finish(),
            JsonValue::Number(n) => f.debug_tuple("Number").field(n).finish(),
            JsonValue::String(s) => f.debug_tuple("String").field(s).finish(),
            JsonValue::Array(items) => f.debug_tuple("Array").field(items).finish(),
            JsonValue::Object(entries) => f.debug_tuple("Object").field(entries).finish(),
        }
    }
}

impl Drop for JsonValue {
    /// Drain children iteratively: the derived drop recursed
    /// once per nesting level, overflowing the stack on a
    /// manually built deep tree (the parser caps its own).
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
            // `child` now holds no nested values; its own
            // drop is shallow.
        }
    }
}

impl JsonValue {
    pub fn kind_name(&self) -> &'static str {
        match self {
            JsonValue::Null => "null",
            JsonValue::Bool(_) => "boolean",
            JsonValue::Number(_) => "number",
            JsonValue::String(_) => "string",
            JsonValue::Array(_) => "array",
            JsonValue::Object(_) => "object",
        }
    }

    /// Object member lookup (last duplicate wins, matching
    /// most JSON consumers).
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(entries) => {
                entries.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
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

    /// Numeric value if the lexeme is a JSON number with a
    /// finite f64 view. A forged lexeme (`+1`, `01`, `NaN`)
    /// is not a number just because Rust's parser is lax.
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            JsonValue::Number(n) if valid_json_number(n) => {
                n.parse::<f64>().ok().filter(|v| v.is_finite())
            }
            _ => None,
        }
    }

    /// Total values in the tree, counting `self`.
    pub fn node_count(&self) -> usize {
        let mut count = 0usize;
        let mut stack: Vec<&JsonValue> = vec![self];
        while let Some(v) = stack.pop() {
            count += 1;
            match v {
                JsonValue::Array(items) => stack.extend(items.iter()),
                JsonValue::Object(entries) => stack.extend(entries.iter().map(|(_, v)| v)),
                _ => {}
            }
        }
        count
    }

    /// Nesting depth: scalars are 0, `[]` is 1, `[[]]` is 2.
    pub fn depth(&self) -> usize {
        // Iterative: the parser caps nesting, but JsonValue
        // is a public enum a host can build arbitrarily deep;
        // recursion here (and in sort/write/drop below) was
        // a stack-overflow on such a tree.
        let mut max = 0usize;
        let mut stack: Vec<(&JsonValue, usize)> = vec![(self, 0)];
        while let Some((v, d)) = stack.pop() {
            match v {
                JsonValue::Array(items) => {
                    max = max.max(d + 1);
                    stack.extend(items.iter().map(|item| (item, d + 1)));
                }
                JsonValue::Object(entries) => {
                    max = max.max(d + 1);
                    stack.extend(entries.iter().map(|(_, item)| (item, d + 1)));
                }
                _ => {}
            }
        }
        max
    }

    /// Paths of duplicate object keys, e.g. `$.a.b` (key
    /// repeated) — capped, deterministic order.
    pub fn duplicate_key_paths(&self) -> Vec<String> {
        let mut out = Vec::new();
        collect_dupes(self, &mut out);
        out
    }

    /// Recursively sort object keys (stable for duplicates).
    pub fn sort_keys(&mut self) {
        let mut stack: Vec<&mut JsonValue> = vec![self];
        while let Some(v) = stack.pop() {
            match v {
                JsonValue::Array(items) => stack.extend(items.iter_mut()),
                JsonValue::Object(entries) => {
                    entries.sort_by(|a, b| a.0.cmp(&b.0));
                    stack.extend(entries.iter_mut().map(|(_, item)| item));
                }
                _ => {}
            }
        }
    }

    /// Render minified (no insignificant whitespace).
    pub fn to_minified(&self) -> String {
        let mut out = String::new();
        if !self.write(&mut out, None) {
            out.push_str("\n\u{2026}[truncated: render over output cap]");
        }
        out
    }

    /// Render pretty-printed with `indent` spaces per level
    /// (clamped 1..=8). Empty containers stay `[]`/`{}`.
    pub fn to_pretty(&self, indent: usize) -> String {
        let mut out = String::new();
        if !self.write(&mut out, Some(indent.clamp(1, 8))) {
            out.push_str("\n\u{2026}[truncated: render over output cap]");
        }
        out
    }

    /// Render into `out`; false when the output cap stopped
    /// the render (partial output, never silently complete).
    fn write(&self, out: &mut String, indent: Option<usize>) -> bool {
        // Explicit stack of work items; recursion depth was
        // the tree depth (see `depth`).
        enum Work<'a> {
            Value(&'a JsonValue, usize),
            Close(char, usize),
            Comma,
            Key(&'a str),
            // Iterator frames (proof20: pushing every item
            // of a forged huge container materialised the
            // whole work stack before the output cap
            // tripped). One frame per nesting level.
            ArrayItems(&'a [JsonValue], usize, usize),
            ObjectItems(&'a [(String, JsonValue)], usize, usize),
        }
        let mut stack: Vec<Work> = vec![Work::Value(self, 0)];
        while let Some(work) = stack.pop() {
            if out.len() > MAX_STRUCTURED_OUTPUT {
                return false;
            }
            match work {
                Work::Comma => {
                    if !push_capped(out, ",") {
                        return false;
                    }
                }
                Work::Key(k) => {
                    // Escaped length is what counts against the
                    // cap, so stream-escape with a budget check
                    // instead of comparing the raw key length
                    // (proof19: control chars escape 6x).
                    if !write_json_string(out, k) || !push_capped(out, ":") {
                        return false;
                    }
                    if indent.is_some() && !push_capped(out, " ") {
                        return false;
                    }
                }
                Work::Close(ch, level) => {
                    if let Some(ind) = indent {
                        let pad = ind.saturating_mul(level);
                        // Charge the newline and closing bracket
                        // too, not just the pad.
                        let extra = 1 + usize::from(ch != '\0');
                        if pad.saturating_add(extra)
                            > MAX_STRUCTURED_OUTPUT.saturating_sub(out.len())
                        {
                            return false;
                        }
                        out.push('\n');
                        out.extend(std::iter::repeat_n(' ', pad));
                    } else if ch != '\0' && !push_capped(out, &ch.to_string()) {
                        return false;
                    }
                    if indent.is_some() && ch != '\0' {
                        out.push(ch);
                    }
                }
                Work::ArrayItems(items, idx, level) => {
                    if let Some(item) = items.get(idx) {
                        stack.push(Work::ArrayItems(items, idx + 1, level));
                        stack.push(Work::Value(item, level + 1));
                        if indent.is_some() {
                            stack.push(Work::Close('\0', level + 1));
                        }
                        if idx > 0 {
                            stack.push(Work::Comma);
                        }
                    }
                }
                Work::ObjectItems(entries, idx, level) => {
                    if let Some((k, item)) = entries.get(idx) {
                        stack.push(Work::ObjectItems(entries, idx + 1, level));
                        stack.push(Work::Value(item, level + 1));
                        stack.push(Work::Key(k));
                        if indent.is_some() {
                            stack.push(Work::Close('\0', level + 1));
                        }
                        if idx > 0 {
                            stack.push(Work::Comma);
                        }
                    }
                }
                Work::Value(v, level) => match v {
                    JsonValue::Null => {
                        if !push_capped(out, "null") {
                            return false;
                        }
                    }
                    JsonValue::Bool(b) => {
                        if !push_capped(out, if *b { "true" } else { "false" }) {
                            return false;
                        }
                    }
                    JsonValue::Number(n) => {
                        // Never render a forged lexeme verbatim
                        // (proof9: `1,2` injected structure,
                        // `NaN` emitted invalid JSON). An
                        // invalid lexeme renders as null, the
                        // same honesty rule as a truncated render
                        // being marked.
                        let rendered = if valid_json_number(n) {
                            n.as_str()
                        } else {
                            "null"
                        };
                        if rendered.len() > MAX_STRUCTURED_OUTPUT.saturating_sub(out.len()) {
                            return false;
                        }
                        out.push_str(rendered);
                    }
                    JsonValue::String(s) => {
                        if !write_json_string(out, s) {
                            return false;
                        }
                    }
                    JsonValue::Array(items) => {
                        if items.is_empty() {
                            if !push_capped(out, "[]") {
                                return false;
                            }
                            continue;
                        }
                        if !push_capped(out, "[") {
                            return false;
                        }
                        stack.push(Work::Close(']', level));
                        stack.push(Work::ArrayItems(items, 0, level));
                    }
                    JsonValue::Object(entries) => {
                        if entries.is_empty() {
                            if !push_capped(out, "{}") {
                                return false;
                            }
                            continue;
                        }
                        if !push_capped(out, "{") {
                            return false;
                        }
                        stack.push(Work::Close('}', level));
                        stack.push(Work::ObjectItems(entries, 0, level));
                    }
                },
            }
        }
        out.len() <= MAX_STRUCTURED_OUTPUT
    }
}

/// Returns the exact duplicate count; `out` holds at most
/// MAX_DIAGNOSTICS paths (stats must not report the cap as
/// the count).
fn collect_dupes(root: &JsonValue, out: &mut Vec<String>) -> usize {
    let mut total = 0usize;
    // Iterator frames over containers only (proof23: the
    // work stack pushed an item AND a formatted segment
    // String per child, leaves included, so a wide forged
    // array allocated a String per element). Segments are
    // borrowed; paths materialise only for dupes, capped.
    #[derive(Clone, Copy)]
    enum Segment<'a> {
        Index(usize),
        Key(&'a str),
    }
    fn check_object(
        entries: &[(String, JsonValue)],
        segments: &[Segment],
        out: &mut Vec<String>,
        total: &mut usize,
    ) {
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for (k, _) in entries {
            if !seen.insert(k.as_str()) {
                *total += 1;
                if out.len() < MAX_DIAGNOSTICS {
                    // Cap path bytes (proof21: each of 200
                    // paths copied a 200k ancestor key,
                    // amplifying diagnostics ~200x input).
                    const MAX_PATH_BYTES: usize = 512;
                    let mut path = String::from("$");
                    for seg in segments {
                        if path.len() >= MAX_PATH_BYTES {
                            break;
                        }
                        let room = MAX_PATH_BYTES - path.len();
                        match seg {
                            Segment::Index(i) => {
                                let text = format!("[{i}]");
                                path.push_str(&text[..room.min(text.len())]);
                            }
                            Segment::Key(key) => {
                                path.push('.');
                                let room = room.saturating_sub(1);
                                let mut end = room.min(key.len());
                                while end > 0 && !key.is_char_boundary(end) {
                                    end -= 1;
                                }
                                path.push_str(&key[..end]);
                            }
                        }
                    }
                    if path.len() < MAX_PATH_BYTES {
                        path.push('.');
                        let room = MAX_PATH_BYTES - path.len();
                        let mut end = room.min(k.len());
                        while end > 0 && !k.is_char_boundary(end) {
                            end -= 1;
                        }
                        path.push_str(&k[..end]);
                    }
                    out.push(path);
                }
            }
        }
    }
    struct Frame<'a> {
        value: &'a JsonValue,
        next_child: usize,
        segment_pushed: bool,
    }
    let mut segments: Vec<Segment> = Vec::new();
    if let JsonValue::Object(entries) = root {
        check_object(entries, &segments, out, &mut total);
    }
    let mut stack: Vec<Frame> = vec![Frame {
        value: root,
        next_child: 0,
        segment_pushed: false,
    }];
    while let Some(frame) = stack.last_mut() {
        // Next container child, skipping leaves in place.
        let child: Option<(&JsonValue, Segment)> = match frame.value {
            JsonValue::Array(items) => {
                let mut found = None;
                while frame.next_child < items.len() {
                    let i = frame.next_child;
                    frame.next_child += 1;
                    if matches!(items[i], JsonValue::Array(_) | JsonValue::Object(_)) {
                        found = Some((&items[i], Segment::Index(i)));
                        break;
                    }
                }
                found
            }
            JsonValue::Object(entries) => {
                let mut found = None;
                while frame.next_child < entries.len() {
                    let i = frame.next_child;
                    frame.next_child += 1;
                    let (k, v) = &entries[i];
                    if matches!(v, JsonValue::Array(_) | JsonValue::Object(_)) {
                        found = Some((v, Segment::Key(k.as_str())));
                        break;
                    }
                }
                found
            }
            _ => None,
        };
        match child {
            Some((value, segment)) => {
                segments.push(segment);
                if let JsonValue::Object(entries) = value {
                    check_object(entries, &segments, out, &mut total);
                }
                stack.push(Frame {
                    value,
                    next_child: 0,
                    segment_pushed: true,
                });
            }
            None => {
                let done = stack.pop().expect("frame checked above");
                if done.segment_pushed {
                    segments.pop();
                }
            }
        }
    }
    total
}

/// Append `s` only if it fits within the render cap; false
/// (and nothing appended) when it would cross it. Keeps the
/// partial render at or under [`MAX_STRUCTURED_OUTPUT`], so
/// the truncation marker is the only overage.
fn push_capped(out: &mut String, s: &str) -> bool {
    if s.len() > MAX_STRUCTURED_OUTPUT.saturating_sub(out.len()) {
        return false;
    }
    out.push_str(s);
    true
}

/// Stream-escape a JSON string into `out`, charging the
/// escaped length against the render cap piece by piece.
/// Returns false as soon as the next piece would cross the
/// cap (partial output stays within it); comparing the raw
/// length instead let control characters render ~6x past
/// the cap (proof19).
fn write_json_string(out: &mut String, s: &str) -> bool {
    if !push_capped(out, "\"") {
        return false;
    }
    for c in s.chars() {
        let escaped: &str = match c {
            '"' => "\\\"",
            '\\' => "\\\\",
            '\n' => "\\n",
            '\r' => "\\r",
            '\t' => "\\t",
            '\u{08}' => "\\b",
            '\u{0c}' => "\\f",
            c if (c as u32) < 0x20 => {
                // `\u00XX` without allocating per character.
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let v = c as u32;
                let buf = [
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[((v >> 4) & 0xf) as usize],
                    HEX[(v & 0xf) as usize],
                ];
                // ASCII by construction.
                let piece = std::str::from_utf8(&buf).unwrap_or("");
                if !push_capped(out, piece) {
                    return false;
                }
                continue;
            }
            c => {
                if c.len_utf8() > MAX_STRUCTURED_OUTPUT.saturating_sub(out.len()) {
                    return false;
                }
                out.push(c);
                continue;
            }
        };
        if !push_capped(out, escaped) {
            return false;
        }
    }
    push_capped(out, "\"")
}

struct JsonParser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
    keys: usize,
}

impl<'a> JsonParser<'a> {
    fn err(&self, kind: DiagKind, offset: usize, msg: &str) -> Diagnostic {
        diag(self.text, kind, Severity::Error, offset, msg.to_string())
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn value(&mut self, depth: usize) -> Result<JsonValue, Diagnostic> {
        if depth > MAX_STRUCTURED_DEPTH {
            return Err(self.err(DiagKind::TooDeep, self.pos, "JSON nesting too deep"));
        }
        self.nodes += 1;
        if self.nodes > MAX_STRUCTURED_NODES {
            return Err(self.err(DiagKind::TooLarge, self.pos, "too many JSON values"));
        }
        self.skip_ws();
        match self.peek() {
            None => Err(self.err(DiagKind::Syntax, self.pos, "unexpected end of input")),
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => Ok(JsonValue::String(self.string()?)),
            Some(b't') => self.literal("true", JsonValue::Bool(true)),
            Some(b'f') => self.literal("false", JsonValue::Bool(false)),
            Some(b'n') => self.literal("null", JsonValue::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => Err(self.err(DiagKind::Syntax, self.pos, "unexpected character")),
        }
    }

    fn literal(&mut self, word: &str, value: JsonValue) -> Result<JsonValue, Diagnostic> {
        if self.text[self.pos..].starts_with(word) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(self.err(DiagKind::Syntax, self.pos, "invalid literal"))
        }
    }

    fn object(&mut self, depth: usize) -> Result<JsonValue, Diagnostic> {
        self.pos += 1; // {
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.err(DiagKind::Syntax, self.pos, "object key must be a string"));
            }
            let key = self.string()?;
            self.keys += 1;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err(DiagKind::Syntax, self.pos, "expected ':' after object key"));
            }
            self.pos += 1;
            let val = self.value(depth + 1)?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(entries));
                }
                _ => {
                    return Err(self.err(
                        DiagKind::Syntax,
                        self.pos,
                        "expected ',' or '}' in object",
                    ))
                }
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<JsonValue, Diagnostic> {
        self.pos += 1; // [
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let val = self.value(depth + 1)?;
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => {
                    return Err(self.err(
                        DiagKind::Syntax,
                        self.pos,
                        "expected ',' or ']' in array",
                    ))
                }
            }
        }
    }

    fn string(&mut self) -> Result<String, Diagnostic> {
        let start = self.pos;
        self.pos += 1; // opening quote
        let mut out = String::new();
        loop {
            let Some(&b) = self.bytes.get(self.pos) else {
                return Err(self.err(DiagKind::Syntax, start, "unterminated string"));
            };
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(&e) = self.bytes.get(self.pos) else {
                        return Err(self.err(DiagKind::Syntax, start, "unterminated escape"));
                    };
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let cp = self.hex4(start)?;
                            if (0xD800..0xDC00).contains(&cp) {
                                // High surrogate: a low one must follow.
                                if self.bytes.get(self.pos) == Some(&b'\\')
                                    && self.bytes.get(self.pos + 1) == Some(&b'u')
                                {
                                    self.pos += 2;
                                    let lo = self.hex4(start)?;
                                    if (0xDC00..0xE000).contains(&lo) {
                                        let c = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                        match char::from_u32(c) {
                                            Some(ch) => out.push(ch),
                                            None => {
                                                return Err(self.err(
                                                    DiagKind::Syntax,
                                                    start,
                                                    "invalid surrogate pair",
                                                ))
                                            }
                                        }
                                    } else {
                                        return Err(self.err(
                                            DiagKind::Syntax,
                                            start,
                                            "high surrogate not followed by low surrogate",
                                        ));
                                    }
                                } else {
                                    return Err(self.err(
                                        DiagKind::Syntax,
                                        start,
                                        "unpaired high surrogate in string escape",
                                    ));
                                }
                            } else if (0xDC00..0xE000).contains(&cp) {
                                return Err(self.err(
                                    DiagKind::Syntax,
                                    start,
                                    "unpaired low surrogate in string escape",
                                ));
                            } else {
                                match char::from_u32(cp) {
                                    Some(ch) => out.push(ch),
                                    None => {
                                        return Err(self.err(
                                            DiagKind::Syntax,
                                            start,
                                            "invalid unicode escape",
                                        ))
                                    }
                                }
                            }
                        }
                        _ => {
                            return Err(self.err(
                                DiagKind::Syntax,
                                self.pos - 1,
                                "invalid string escape",
                            ))
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(self.err(
                        DiagKind::Syntax,
                        self.pos,
                        "control character in string",
                    ));
                }
                _ => {
                    // Copy one whole char (boundary-safe).
                    let rest = &self.text[self.pos..];
                    let ch_len = rest.chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                    out.push_str(&rest[..ch_len]);
                    self.pos += ch_len;
                }
            }
        }
    }

    fn hex4(&mut self, str_start: usize) -> Result<u32, Diagnostic> {
        let mut value: u32 = 0;
        for _ in 0..4 {
            let Some(&b) = self.bytes.get(self.pos) else {
                return Err(self.err(DiagKind::Syntax, str_start, "truncated \\u escape"));
            };
            let digit = match b {
                b'0'..=b'9' => u32::from(b - b'0'),
                b'a'..=b'f' => u32::from(b - b'a') + 10,
                b'A'..=b'F' => u32::from(b - b'A') + 10,
                _ => {
                    return Err(self.err(DiagKind::Syntax, self.pos, "bad hex digit in \\u escape"))
                }
            };
            value = value * 16 + digit;
            self.pos += 1;
        }
        Ok(value)
    }

    fn number(&mut self) -> Result<JsonValue, Diagnostic> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        // Integer part: 0 | [1-9][0-9]*
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.err(DiagKind::Syntax, self.pos, "leading zero in number"));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err(DiagKind::Syntax, start, "invalid number")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err(DiagKind::Syntax, self.pos, "digit required after '.'"));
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
                return Err(self.err(DiagKind::Syntax, self.pos, "digit required in exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(JsonValue::Number(self.text[start..self.pos].to_string()))
    }
}

/// Parse JSON strictly. Errors carry byte offset + line/col.
pub fn parse_json(text: &str) -> Result<JsonValue, Diagnostic> {
    if text.len() > MAX_STRUCTURED_BYTES {
        return Err(diag(
            text,
            DiagKind::TooLarge,
            Severity::Error,
            MAX_STRUCTURED_BYTES,
            "input exceeds structured-check size cap",
        ));
    }
    let mut parser = JsonParser {
        text,
        bytes: text.as_bytes(),
        pos: 0,
        nodes: 0,
        keys: 0,
    };
    let value = parser.value(0)?;
    parser.skip_ws();
    if parser.pos != text.len() {
        return Err(diag(
            text,
            DiagKind::TrailingContent,
            Severity::Error,
            parser.pos,
            "trailing content after JSON value",
        ));
    }
    Ok(value)
}

/// Validate JSON: syntax errors, plus duplicate-key warnings
/// (legal JSON, almost always a bug) with key paths.
pub fn validate_json(text: &str) -> StructuredReport {
    // A leading BOM is stripped consistently with
    // sniff_structured (proof24: sniff classified BOM JSON
    // and this checker then rejected the same text).
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut sink = DiagSink::new(text);
    let mut stats = StructuredStats::default();
    if text.len() > MAX_STRUCTURED_BYTES {
        sink.error(
            DiagKind::TooLarge,
            MAX_STRUCTURED_BYTES,
            "input exceeds structured-check size cap",
        );
        return StructuredReport {
            kind: StructuredKind::Json,
            valid: false,
            diagnostics: sink.out,
            truncated: true,
            stats,
        };
    }
    match parse_json(text) {
        Ok(value) => {
            stats.nodes = value.node_count();
            stats.max_depth = value.depth();
            stats.keys = count_keys(&value);
            let mut dupes = Vec::new();
            stats.duplicate_keys = collect_dupes(&value, &mut dupes);
            if stats.duplicate_keys > dupes.len() {
                // Paths past the diagnostic cap were dropped
                // (proof23 batch 2: the sink never saw them,
                // so the report claimed truncated=false).
                sink.truncated = true;
            }
            for path in dupes {
                sink.warn(
                    DiagKind::DuplicateKey,
                    0,
                    format!("duplicate object key at {path}"),
                );
            }
        }
        Err(d) => {
            sink.saw_error = true;
            sink.out.push(d);
        }
    }
    StructuredReport {
        kind: StructuredKind::Json,
        valid: !sink.saw_error,
        diagnostics: sink.out,
        truncated: sink.truncated,
        stats,
    }
}

fn count_keys(v: &JsonValue) -> usize {
    let mut count = 0usize;
    let mut stack: Vec<&JsonValue> = vec![v];
    while let Some(value) = stack.pop() {
        match value {
            JsonValue::Array(items) => stack.extend(items.iter()),
            JsonValue::Object(entries) => {
                count += entries.len();
                stack.extend(entries.iter().map(|(_, v)| v));
            }
            _ => {}
        }
    }
    count
}

/// Pretty-print JSON (optionally sorting keys). The error
/// is the parse diagnostic; nothing is rendered on error.
pub fn format_json(text: &str, indent: usize, sort_keys: bool) -> Result<String, Diagnostic> {
    let mut value = parse_json(text)?;
    if sort_keys {
        value.sort_keys();
    }
    let mut out = String::new();
    if !value.write(&mut out, Some(indent.clamp(1, 8))) {
        return Err(Diagnostic {
            kind: DiagKind::TooLarge,
            severity: Severity::Error,
            message: format!("rendered JSON over {MAX_STRUCTURED_OUTPUT} byte output cap"),
            offset: 0,
            line: 0,
            col: 0,
        });
    }
    Ok(out)
}

/// Minify JSON (optionally sorting keys).
pub fn minify_json(text: &str, sort_keys: bool) -> Result<String, Diagnostic> {
    let mut value = parse_json(text)?;
    if sort_keys {
        value.sort_keys();
    }
    let mut out = String::new();
    if !value.write(&mut out, None) {
        return Err(Diagnostic {
            kind: DiagKind::TooLarge,
            severity: Severity::Error,
            message: format!("rendered JSON over {MAX_STRUCTURED_OUTPUT} byte output cap"),
            offset: 0,
            line: 0,
            col: 0,
        });
    }
    Ok(out)
}

// ------------------------------------------------------------------
// XML well-formedness
// ------------------------------------------------------------------

fn xml_name_start(c: char) -> bool {
    c.is_alphabetic() || c == '_' || c == ':'
}

fn xml_name_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | ':' | '-' | '.')
}

/// XML 1.0 Char production (bounded): tab/LF/CR, and
/// everything from space up except the noncharacters
/// U+FFFE/U+FFFF. Literal control characters in content,
/// CDATA, comments, PIs or attribute values are invalid
/// even though only numeric references were checked
/// (proof14).
fn xml_char_ok(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r') || ((c as u32) >= 0x20 && !matches!(c as u32, 0xFFFE | 0xFFFF))
}

fn check_xml_chars(sink: &mut DiagSink, chunk: &str, base: usize) {
    if let Some((i, c)) = chunk.char_indices().find(|(_, c)| !xml_char_ok(*c)) {
        sink.error(
            DiagKind::Syntax,
            base + i,
            format!("character U+{:04X} is not valid in XML", c as u32),
        );
    }
}

/// Check XML well-formedness: matched tags, quoted unique
/// attributes, valid entity references, one root element,
/// comments/CDATA/PI/DOCTYPE handled, depth/size capped.
pub fn check_xml(text: &str) -> StructuredReport {
    // Leading BOM stripped as in sniff_structured, so an
    // XML declaration after a BOM is at offset 0 (proof24).
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut sink = DiagSink::new(text);
    let mut stats = StructuredStats::default();
    if text.len() > MAX_STRUCTURED_BYTES {
        sink.error(
            DiagKind::TooLarge,
            MAX_STRUCTURED_BYTES,
            "input exceeds structured-check size cap",
        );
        return StructuredReport {
            kind: StructuredKind::Xml,
            valid: false,
            diagnostics: sink.out,
            truncated: true,
            stats,
        };
    }
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    let mut stack: Vec<(String, usize)> = Vec::new();
    let mut roots = 0usize;
    let mut saw_doctype = false;

    while pos < bytes.len() {
        if bytes[pos] == b'<' {
            if text[pos..].starts_with("<!--") {
                match text[pos + 4..].find("-->") {
                    Some(end) => {
                        let body = &text[pos + 4..pos + 4 + end];
                        check_xml_chars(&mut sink, body, pos + 4);
                        if body.contains("--") {
                            sink.error(DiagKind::Syntax, pos, "'--' inside XML comment");
                        }
                        pos += 4 + end + 3;
                    }
                    None => {
                        sink.error(DiagKind::Syntax, pos, "unterminated XML comment");
                        break;
                    }
                }
            } else if text[pos..].starts_with("<![CDATA[") {
                if stack.is_empty() {
                    sink.error(DiagKind::Syntax, pos, "CDATA section outside root element");
                }
                match text[pos + 9..].find("]]>") {
                    Some(end) => {
                        check_xml_chars(&mut sink, &text[pos + 9..pos + 9 + end], pos + 9);
                        pos += 9 + end + 3;
                    }
                    None => {
                        sink.error(DiagKind::Syntax, pos, "unterminated CDATA section");
                        break;
                    }
                }
            } else if text[pos..].starts_with("<?") {
                match text[pos + 2..].find("?>") {
                    Some(end) => {
                        // The PI target must be a valid name;
                        // targets beginning "xml" are reserved,
                        // and the XML declaration is only legal
                        // at offset 0 (proof14).
                        let body = &text[pos + 2..pos + 2 + end];
                        check_xml_chars(&mut sink, body, pos + 2);
                        let (target, _) = read_xml_name(body, 0);
                        let lower = target.to_ascii_lowercase();
                        if target.is_empty() {
                            sink.error(
                                DiagKind::Syntax,
                                pos,
                                "processing instruction without a target",
                            );
                        } else if lower.starts_with("xml")
                            && !(lower == "xml" && target == "xml" && pos == 0)
                        {
                            sink.error(
                                DiagKind::Syntax,
                                pos,
                                "processing instruction target is reserved",
                            );
                        } else if body[target.len()..]
                            .chars()
                            .next()
                            .is_some_and(|c| !matches!(c, ' ' | '\t' | '\r' | '\n'))
                        {
                            sink.error(DiagKind::Syntax, pos, "malformed processing instruction");
                        } else if target == "xml" && pos == 0 {
                            // XML declaration requires a
                            // version pseudo-attribute
                            // (proof23 batch 2: `<?xml foo?>`
                            // and `<?xml?>` were valid).
                            let rest = body[target.len()..].trim_start();
                            let version_ok =
                                rest.strip_prefix("version")
                                    .map(str::trim_start)
                                    .and_then(|r| r.strip_prefix('='))
                                    .map(str::trim_start)
                                    .is_some_and(|r| {
                                        (r.starts_with("\"1.0\"")
                                            || r.starts_with("'1.0'")
                                            || r.starts_with("\"1.1\"")
                                            || r.starts_with("'1.1'"))
                                            && r[5..].chars().next().is_none_or(|c| {
                                                matches!(c, ' ' | '\t' | '\r' | '\n')
                                            })
                                    });
                            // The remainder must be only the
                            // optional encoding / standalone
                            // pseudo-attributes, in order
                            // (proof25: trailing garbage after
                            // version was accepted).
                            let mut decl_ok = version_ok;
                            if decl_ok {
                                let mut rest = rest
                                    .strip_prefix("version")
                                    .map(str::trim_start)
                                    .and_then(|r| r.strip_prefix('='))
                                    .map(str::trim_start)
                                    .map(|r| &r[5..])
                                    .unwrap_or("");
                                for (name, values) in
                                    [("encoding", None), ("standalone", Some(["yes", "no"]))]
                                {
                                    let trimmed = rest.trim_start();
                                    if let Some(after) = trimmed.strip_prefix(name) {
                                        if rest.len() == trimmed.len() {
                                            decl_ok = false;
                                            break;
                                        }
                                        let Some(after) = after
                                            .trim_start()
                                            .strip_prefix('=')
                                            .map(str::trim_start)
                                        else {
                                            decl_ok = false;
                                            break;
                                        };
                                        let quote = after.chars().next();
                                        if !matches!(quote, Some('"' | '\'')) {
                                            decl_ok = false;
                                            break;
                                        }
                                        let quote = quote.unwrap();
                                        let Some(close) = after[1..].find(quote) else {
                                            decl_ok = false;
                                            break;
                                        };
                                        let value = &after[1..1 + close];
                                        let value_ok = match values {
                                            Some(allowed) => allowed.contains(&value),
                                            None => {
                                                !value.is_empty()
                                                    && value.chars().all(|c| {
                                                        c.is_ascii_alphanumeric()
                                                            || matches!(c, '.' | '_' | '-')
                                                    })
                                                    && value
                                                        .chars()
                                                        .next()
                                                        .is_some_and(|c| c.is_ascii_alphabetic())
                                            }
                                        };
                                        if !value_ok {
                                            decl_ok = false;
                                            break;
                                        }
                                        rest = &after[1 + close + 1..];
                                    }
                                }
                                if !rest.trim().is_empty() {
                                    decl_ok = false;
                                }
                            }
                            if !decl_ok {
                                sink.error(DiagKind::Syntax, pos, "malformed XML declaration");
                            }
                        }
                        pos += 2 + end + 2;
                    }
                    None => {
                        sink.error(DiagKind::Syntax, pos, "unterminated processing instruction");
                        break;
                    }
                }
            } else if text[pos..].starts_with("<!DOCTYPE") {
                if saw_doctype {
                    sink.error(DiagKind::Syntax, pos, "multiple DOCTYPE declarations");
                }
                if roots > 0 {
                    sink.error(DiagKind::Syntax, pos, "DOCTYPE after root element");
                }
                saw_doctype = true;
                // DOCTYPE requires whitespace + a name, and
                // its content must be valid XML chars
                // (proof23 batch 2: `<!DOCTYPE>` and a
                // control char in the subset were valid).
                let after = &text[pos + 9..];
                let name_ok = after
                    .chars()
                    .next()
                    .is_some_and(|c| matches!(c, ' ' | '\t' | '\r' | '\n'))
                    && !read_xml_name(after.trim_start(), 0).0.is_empty();
                if !name_ok {
                    sink.error(DiagKind::Syntax, pos, "malformed DOCTYPE declaration");
                }
                // Skip to '>', tolerating an internal subset [ … ].
                let mut i = pos + 9;
                let mut bracket = 0i32;
                while i < bytes.len() {
                    match bytes[i] {
                        b'[' => bracket += 1,
                        b']' => bracket -= 1,
                        b'>' if bracket <= 0 => break,
                        _ => {}
                    }
                    i += 1;
                }
                if i >= bytes.len() {
                    sink.error(DiagKind::Syntax, pos, "unterminated DOCTYPE");
                    break;
                }
                if bracket < 0 {
                    sink.error(DiagKind::Syntax, pos, "malformed DOCTYPE declaration");
                }
                // Validate the declaration shape (proof25):
                // name, optional SYSTEM/PUBLIC external id,
                // optional internal subset, nothing else.
                if name_ok && !doctype_shape_ok(&text[pos + 9..i]) {
                    sink.error(DiagKind::Syntax, pos, "malformed DOCTYPE declaration");
                }
                check_xml_chars(&mut sink, &text[pos..=i], pos);
                pos = i + 1;
            } else if text[pos..].starts_with("<!") {
                sink.error(DiagKind::Syntax, pos, "unsupported markup declaration");
                match text[pos..].find('>') {
                    Some(end) => pos += end + 1,
                    None => break,
                }
            } else if text[pos..].starts_with("</") {
                let start = pos;
                pos += 2;
                let (name, next) = read_xml_name(text, pos);
                pos = next;
                if name.is_empty() {
                    sink.error(DiagKind::Syntax, start, "closing tag without a name");
                }
                while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n') {
                    pos += 1;
                }
                if pos >= bytes.len() || bytes[pos] != b'>' {
                    sink.error(DiagKind::Syntax, start, "malformed closing tag");
                    match text[pos.min(text.len())..].find('>') {
                        Some(end) => pos += end + 1,
                        None => break,
                    }
                    continue;
                }
                pos += 1;
                match stack.pop() {
                    None => sink.error(
                        DiagKind::MismatchedTag,
                        start,
                        format!("closing tag </{name}> with no open element"),
                    ),
                    Some((open, _)) if open != name => sink.error(
                        DiagKind::MismatchedTag,
                        start,
                        format!("closing tag </{name}> does not match <{open}>"),
                    ),
                    _ => {}
                }
            } else {
                // Opening or empty-element tag.
                let start = pos;
                pos += 1;
                let (name, next) = read_xml_name(text, pos);
                pos = next;
                if name.is_empty() {
                    sink.error(DiagKind::Syntax, start, "tag without a valid name");
                    match text[pos.min(text.len())..].find('>') {
                        Some(end) => pos += end + 1,
                        None => break,
                    }
                    continue;
                }
                stats.nodes += 1;
                if stats.nodes > MAX_STRUCTURED_NODES {
                    sink.error(DiagKind::TooLarge, start, "too many XML elements");
                    break;
                }
                if stack.is_empty() {
                    roots += 1;
                    if roots > 1 {
                        sink.error(DiagKind::Syntax, start, "multiple root elements");
                    }
                }
                // Attributes until '>' or '/>'.
                let mut attrs: std::collections::HashSet<String> = std::collections::HashSet::new();
                let mut self_closing = false;
                let mut tag_closed = false;
                loop {
                    let ws_start = pos;
                    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n') {
                        pos += 1;
                    }
                    let had_ws = pos > ws_start;
                    if pos >= bytes.len() {
                        sink.error(DiagKind::Syntax, start, "unterminated tag");
                        break;
                    }
                    if bytes[pos] == b'>' {
                        pos += 1;
                        tag_closed = true;
                        break;
                    }
                    if bytes[pos] == b'/' && bytes.get(pos + 1) == Some(&b'>') {
                        pos += 2;
                        self_closing = true;
                        tag_closed = true;
                        break;
                    }
                    let attr_start = pos;
                    if !had_ws {
                        // <a b="1"c="2"/> has no separation
                        // between attributes (proof14).
                        sink.error(
                            DiagKind::Syntax,
                            attr_start,
                            "attribute without preceding whitespace",
                        );
                    }
                    let (attr, next) = read_xml_name(text, pos);
                    pos = next;
                    if attr.is_empty() {
                        sink.error(DiagKind::Syntax, pos, "malformed attribute");
                        // Advance a whole char: one byte landed
                        // inside a multibyte char and the next
                        // slice panicked (proof13).
                        pos += text[pos..].chars().next().map_or(1, |c| c.len_utf8());
                        continue;
                    }
                    if attrs.contains(&attr) {
                        stats.duplicate_keys += 1;
                        sink.error(
                            DiagKind::DuplicateAttribute,
                            attr_start,
                            format!("duplicate attribute '{attr}'"),
                        );
                    } else {
                        attrs.insert(attr);
                    }
                    stats.keys += 1;
                    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n') {
                        pos += 1;
                    }
                    if pos >= bytes.len() || bytes[pos] != b'=' {
                        sink.error(DiagKind::Syntax, attr_start, "attribute without '=' value");
                        continue;
                    }
                    pos += 1;
                    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n') {
                        pos += 1;
                    }
                    if pos >= bytes.len() || !matches!(bytes[pos], b'"' | b'\'') {
                        sink.error(
                            DiagKind::Syntax,
                            attr_start,
                            "attribute value must be quoted",
                        );
                        continue;
                    }
                    let quote = bytes[pos];
                    pos += 1;
                    let value_start = pos;
                    while pos < bytes.len() && bytes[pos] != quote {
                        // Whole-char invalid-XML check is done
                        // on the value slice after the loop.
                        if bytes[pos] == b'<' {
                            sink.error(DiagKind::Syntax, pos, "'<' in attribute value");
                        }
                        if bytes[pos] == b'&' {
                            check_entity(text, pos, &mut sink);
                        }
                        pos += 1;
                    }
                    if pos >= bytes.len() {
                        sink.error(
                            DiagKind::Syntax,
                            value_start,
                            "unterminated attribute value",
                        );
                        break;
                    }
                    check_xml_chars(&mut sink, &text[value_start..pos], value_start);
                    pos += 1; // closing quote
                }
                if !tag_closed {
                    break;
                }
                if !self_closing {
                    stack.push((name, start));
                    stats.max_depth = stats.max_depth.max(stack.len());
                    if stack.len() > MAX_STRUCTURED_DEPTH {
                        sink.error(DiagKind::TooDeep, start, "XML nesting too deep");
                        break;
                    }
                }
            }
        } else {
            // Character data up to the next '<'.
            let start = pos;
            while pos < bytes.len() && bytes[pos] != b'<' {
                if bytes[pos] == b'&' {
                    check_entity(text, pos, &mut sink);
                }
                if text[pos..].starts_with("]]>") {
                    sink.error(DiagKind::Syntax, pos, "']]>' in character data");
                }
                // Whole chars only: bytewise stepping sliced
                // inside multibyte character data (proof13).
                pos += text[pos..].chars().next().map_or(1, |c| c.len_utf8());
            }
            let chunk = &text[start..pos];
            check_xml_chars(&mut sink, chunk, start);
            if stack.is_empty() && !chunk.trim().is_empty() {
                sink.error(
                    DiagKind::Syntax,
                    start,
                    "character data outside root element",
                );
            }
        }
    }
    for (name, start) in stack.iter().rev() {
        sink.error(
            DiagKind::UnclosedTag,
            *start,
            format!("element <{name}> is never closed"),
        );
    }
    if roots == 0 && sink.out.iter().all(|d| d.severity != Severity::Error) {
        sink.error(DiagKind::Syntax, 0, "no root element");
    }
    StructuredReport {
        kind: StructuredKind::Xml,
        valid: !sink.saw_error,
        diagnostics: sink.out,
        truncated: sink.truncated,
        stats,
    }
}

/// Shape of a DOCTYPE body (between `<!DOCTYPE` and `>`):
/// whitespace, name, optional `SYSTEM "…"` /
/// `PUBLIC "…" "…"` external id, optional `[ … ]` internal
/// subset, and nothing else (proof25).
fn doctype_shape_ok(body: &str) -> bool {
    fn skip_ws(s: &str) -> &str {
        s.trim_start_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\n'))
    }
    fn quoted(s: &str) -> Option<&str> {
        let quote = s.chars().next()?;
        if !matches!(quote, '"' | '\'') {
            return None;
        }
        let close = s[1..].find(quote)?;
        Some(&s[1 + close + 1..])
    }
    if body.len() == skip_ws(body).len() {
        return false;
    }
    let rest = skip_ws(body);
    let (name, used) = read_xml_name(rest, 0);
    if name.is_empty() {
        return false;
    }
    let mut rest = &rest[used..];
    let trimmed = skip_ws(rest);
    let had_ws = trimmed.len() != rest.len();
    rest = trimmed;
    if let Some(after) = rest.strip_prefix("SYSTEM") {
        if !had_ws {
            return false;
        }
        let after = skip_ws(after);
        if after.len() == rest.len() - "SYSTEM".len() {
            return false;
        }
        match quoted(after) {
            Some(r) => rest = r,
            None => return false,
        }
    } else if let Some(after) = rest.strip_prefix("PUBLIC") {
        if !had_ws {
            return false;
        }
        let after = skip_ws(after);
        let Some(after) = quoted(after) else {
            return false;
        };
        let after = skip_ws(after);
        match quoted(after) {
            Some(r) => rest = r,
            None => return false,
        }
    }
    rest = skip_ws(rest);
    if let Some(subset) = rest.strip_prefix('[') {
        // Internal subset runs to the matching ']' (the
        // caller already balanced brackets to find '>').
        let Some(close) = subset.rfind(']') else {
            return false;
        };
        rest = &subset[close + 1..];
        rest = skip_ws(rest);
    }
    rest.is_empty()
}

fn read_xml_name(text: &str, pos: usize) -> (String, usize) {
    let mut end = pos;
    for (i, c) in text[pos..].char_indices() {
        let ok = if i == 0 {
            xml_name_start(c)
        } else {
            xml_name_char(c)
        };
        if !ok {
            break;
        }
        end = pos + i + c.len_utf8();
    }
    (text[pos..end].to_string(), end)
}

fn check_entity(text: &str, amp: usize, sink: &mut DiagSink) {
    let rest = &text[amp + 1..];
    // Bounded window: scanning to EOF for ';' per '&' was
    // quadratic on an entity flood, and anything past 12
    // chars is already an error either way.
    let window = &rest.as_bytes()[..rest.len().min(13)];
    let Some(semi) = window.iter().position(|b| *b == b';') else {
        sink.error(
            DiagKind::Syntax,
            amp,
            "unterminated or over-long entity reference",
        );
        return;
    };
    let body = &rest[..semi];
    // Numeric references must name a valid XML character:
    // &#0;, surrogates, and values past U+10FFFF are errors,
    // not clean entities.
    let valid_char = |n: u32| matches!(n, 0x9 | 0xA | 0xD | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF);
    let ok = matches!(body, "amp" | "lt" | "gt" | "quot" | "apos")
        || body
            .strip_prefix("#x")
            .filter(|h| !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit()))
            .and_then(|h| u32::from_str_radix(h, 16).ok())
            .is_some_and(valid_char)
        || body
            .strip_prefix('#')
            .filter(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_digit()))
            .and_then(|d| d.parse::<u32>().ok())
            .is_some_and(valid_char);
    if !ok {
        sink.error(
            DiagKind::Syntax,
            amp,
            format!("unknown entity reference '&{body};'"),
        );
    }
}

// ------------------------------------------------------------------
// YAML subset audit
// ------------------------------------------------------------------

/// Audit YAML structure (subset — see module docs): tab
/// indentation, dedents to unseen levels, duplicate keys at
/// one mapping level, `key:value` without a space,
/// undefined aliases, unbalanced flow collections, and
/// mapping/sequence mixing at one level.
pub fn audit_yaml(text: &str) -> StructuredReport {
    let mut sink = DiagSink::new(text);
    let mut stats = StructuredStats::default();
    if text.len() > MAX_STRUCTURED_BYTES {
        sink.error(
            DiagKind::TooLarge,
            MAX_STRUCTURED_BYTES,
            "input exceeds structured-check size cap",
        );
        return StructuredReport {
            kind: StructuredKind::Yaml,
            valid: false,
            diagnostics: sink.out,
            truncated: true,
            stats,
        };
    }
    // Stack of (indent, is_sequence, keys seen at this level).
    let mut levels: Vec<(usize, bool, std::collections::HashSet<String>)> = Vec::new();
    let mut anchors: std::collections::HashSet<String> = std::collections::HashSet::new();
    // Every indentation level opened so far in this
    // document, and the previous content line's indent:
    // dedenting to a level that was never opened is the
    // classic YAML structure error.
    let mut seen_indents: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let mut prev_indent: Option<usize> = None;
    let mut offset = 0usize;
    let mut documents = 0usize;
    let mut flow_stack: Vec<u8> = Vec::new();

    for line in text.split('\n') {
        let line_start = offset;
        offset += line.len() + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed == "---" || trimmed.starts_with("--- ") {
            documents += 1;
            levels.clear();
            seen_indents.clear();
            // Anchors do not cross document boundaries: an
            // alias in document 2 must not resolve against a
            // document-1 anchor.
            anchors.clear();
            if !flow_stack.is_empty() {
                sink.error(
                    DiagKind::FlowImbalance,
                    line_start,
                    "unclosed flow collection at document end",
                );
                flow_stack.clear();
            }
            prev_indent = None;
            continue;
        }
        if trimmed == "..." {
            levels.clear();
            seen_indents.clear();
            anchors.clear();
            if !flow_stack.is_empty() {
                sink.error(
                    DiagKind::FlowImbalance,
                    line_start,
                    "unclosed flow collection at document end",
                );
                flow_stack.clear();
            }
            prev_indent = None;
            continue;
        }
        stats.nodes += 1;
        // Indentation: spaces only.
        let indent_bytes = line.len() - line.trim_start_matches([' ', '\t']).len();
        let indent_str = &line[..indent_bytes];
        if indent_str.contains('\t') {
            sink.error(
                DiagKind::TabIndentation,
                line_start,
                "tab character in YAML indentation",
            );
        }
        let indent = indent_str.chars().filter(|&c| c == ' ').count();
        if let Some(prev) = prev_indent {
            if indent < prev && !seen_indents.contains(&indent) {
                sink.error(
                    DiagKind::BadIndentation,
                    line_start,
                    "dedent to an indentation level that was never opened",
                );
            }
        }
        if !seen_indents.contains(&indent) {
            seen_indents.insert(indent);
        }
        prev_indent = Some(indent);
        let content = &line[indent_bytes..];
        let is_seq = content == "-" || content.starts_with("- ");

        // Resolve level stack.
        while let Some(&(lvl, _, _)) = levels.last() {
            if lvl > indent {
                levels.pop();
            } else {
                break;
            }
        }
        match levels.last() {
            Some(&(lvl, _, _)) if lvl == indent => {}
            Some(&(lvl, _, _)) if indent > lvl => {
                levels.push((indent, is_seq, std::collections::HashSet::new()));
            }
            None => {
                if indent > 0 && documents == 0 && stats.nodes == 1 {
                    sink.warn(
                        DiagKind::BadIndentation,
                        line_start,
                        "first content line is indented",
                    );
                }
                levels.push((indent, is_seq, std::collections::HashSet::new()));
            }
            _ => {
                // Dedent to a level never seen (already
                // reported above); open it so later lines
                // have a level to attach to.
                levels.push((indent, is_seq, std::collections::HashSet::new()));
            }
        }
        stats.max_depth = stats.max_depth.max(levels.len());
        if levels.len() > MAX_STRUCTURED_DEPTH {
            sink.error(DiagKind::TooDeep, line_start, "YAML nesting too deep");
            break;
        }
        if let Some((_, level_is_seq, _)) = levels.last() {
            if *level_is_seq != is_seq && is_mapping_line(content) {
                sink.warn(
                    DiagKind::BadIndentation,
                    line_start,
                    "mapping entry at a sequence level (or vice versa)",
                );
            }
        }

        // Mapping key checks.
        let body = if is_seq {
            content[1..].trim_start()
        } else {
            content
        };
        if let Some((key, rest)) = split_yaml_key(body) {
            stats.keys += 1;
            if !rest.is_empty() && !rest.starts_with(' ') && !rest.starts_with('#') {
                sink.warn(
                    DiagKind::Syntax,
                    line_start + indent_bytes,
                    format!("missing space after ':' for key '{key}'"),
                );
            }
            if let Some((_, _, keys)) = levels.last_mut() {
                if keys.contains(&key) {
                    stats.duplicate_keys += 1;
                    sink.warn(
                        DiagKind::DuplicateKey,
                        line_start + indent_bytes,
                        format!("duplicate mapping key '{key}'"),
                    );
                } else {
                    keys.insert(key);
                }
            }
        }

        // Anchors & aliases (outside quotes, roughly).
        scan_yaml_anchors(content, line_start + indent_bytes, &mut anchors, &mut sink);
        // Flow balance on this line (multi-line flow is
        // legal YAML; only flag a net negative or a large
        // unclosed count at end via the running total).
        check_yaml_flow(
            content,
            line_start + indent_bytes,
            &mut flow_stack,
            &mut sink,
        );
        stats.max_depth = stats.max_depth.max(flow_stack.len());
    }
    if !flow_stack.is_empty() {
        sink.error(
            DiagKind::FlowImbalance,
            text.len(),
            "unclosed flow collection at end of input",
        );
    }
    StructuredReport {
        kind: StructuredKind::Yaml,
        valid: !sink.saw_error,
        diagnostics: sink.out,
        truncated: sink.truncated,
        stats,
    }
}

fn is_mapping_line(content: &str) -> bool {
    split_yaml_key(content).is_some()
}

/// Split `key: rest` / `key:` — quoted keys supported.
/// Returns `None` for plain scalars / sequence entries.
fn split_yaml_key(body: &str) -> Option<(String, &str)> {
    let body = body.trim_start();
    if body.is_empty() || body.starts_with(['{', '[', '|', '>', '&', '*', '!', '%']) {
        return None;
    }
    if let Some(stripped) = body.strip_prefix('"') {
        let end = stripped.find('"')?;
        let after = &stripped[end + 1..];
        let rest = after.strip_prefix(':')?;
        return Some((stripped[..end].to_string(), rest));
    }
    if let Some(stripped) = body.strip_prefix('\'') {
        let end = stripped.find('\'')?;
        let after = &stripped[end + 1..];
        let rest = after.strip_prefix(':')?;
        return Some((stripped[..end].to_string(), rest));
    }
    // Plain key: up to ': ' or trailing ':'; a ':' glued to
    // a value (`key:value`) is still reported as a key so
    // the missing-space warning can fire — but URLs and
    // times (`12:30`) must not become keys.
    let colon = body.find(':')?;
    let key = &body[..colon];
    if key.is_empty()
        || key.contains([' ', '\t', '#', '[', ']', '{', '}', ','])
        || key.chars().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    Some((key.to_string(), &body[colon + 1..]))
}

/// A quote opens a quoted scalar only at scalar-start
/// position (proof25: the apostrophe in `it's` toggled
/// quote state and suppressed the rest of the line's
/// audits). Closing quotes are handled by state.
fn yaml_quote_opens(content: &str, i: usize) -> bool {
    content[..i]
        .chars()
        .next_back()
        .is_none_or(|c| matches!(c, ' ' | '\t' | ':' | '-' | '[' | '{' | ','))
}

fn scan_yaml_anchors(
    content: &str,
    base: usize,
    anchors: &mut std::collections::HashSet<String>,
    sink: &mut DiagSink,
) {
    let mut chars = content.char_indices().peekable();
    let mut in_single = false;
    let mut in_double = false;
    while let Some((i, c)) = chars.next() {
        match c {
            '\'' if !in_double && (in_single || yaml_quote_opens(content, i)) => {
                in_single = !in_single
            }
            '"' if !in_single && (in_double || yaml_quote_opens(content, i)) => {
                in_double = !in_double
            }
            '#' if !in_single && !in_double => break,
            '&' | '*' if !in_single && !in_double => {
                // Anchor/alias must follow whitespace or ':'/'-'.
                let prev_ok =
                    i == 0 || content[..i].ends_with([' ', '\t', ':', '-', '[', '{', ',']);
                if !prev_ok {
                    continue;
                }
                let mut name = String::new();
                while let Some(&(_, nc)) = chars.peek() {
                    if nc.is_alphanumeric() || matches!(nc, '_' | '-') {
                        name.push(nc);
                        chars.next();
                    } else {
                        break;
                    }
                }
                if name.is_empty() {
                    continue;
                }
                if c == '&' {
                    if !anchors.contains(&name) && anchors.len() < MAX_STRUCTURED_NODES {
                        anchors.insert(name);
                    }
                } else if !anchors.contains(&name) {
                    sink.error(
                        DiagKind::UndefinedAlias,
                        base + i,
                        format!("alias '*{name}' has no matching anchor"),
                    );
                }
            }
            _ => {}
        }
    }
}

fn check_yaml_flow(content: &str, base: usize, stack: &mut Vec<u8>, sink: &mut DiagSink) {
    // Running bracket stack across lines (proof24): a
    // single depth counter netted mismatched types (`[}`
    // reported valid) and flow depth was never compared
    // to MAX_STRUCTURED_DEPTH. Multi-line flow is legal,
    // but a collection still open at end of input (or at
    // a document boundary) is an error.
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, c) in content.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' if in_double => escaped = true,
            '\'' if !in_double && (in_single || yaml_quote_opens(content, i)) => {
                in_single = !in_single
            }
            '"' if !in_single && (in_double || yaml_quote_opens(content, i)) => {
                in_double = !in_double
            }
            '#' if !in_single && !in_double => break,
            '[' | '{' if !in_single && !in_double => {
                stack.push(c as u8);
                if stack.len() == MAX_STRUCTURED_DEPTH + 1 {
                    sink.error(
                        DiagKind::TooDeep,
                        base + i,
                        "YAML flow collection nesting too deep",
                    );
                }
            }
            ']' | '}' if !in_single && !in_double => {
                let want = if c == ']' { b'[' } else { b'{' };
                match stack.pop() {
                    Some(open) if open == want => {}
                    _ => {
                        sink.error(
                            DiagKind::FlowImbalance,
                            base + i,
                            "flow collection closes with a mismatched bracket",
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

/// Dispatch to the checker for `kind`.
pub fn check_structured(text: &str, kind: StructuredKind) -> StructuredReport {
    match kind {
        StructuredKind::Json => validate_json(text),
        StructuredKind::Xml => check_xml(text),
        StructuredKind::Yaml => audit_yaml(text),
    }
}

/// Guess the structured kind from content (first
/// non-whitespace char / document markers). `None` when it
/// does not look like any of the three.
pub fn sniff_structured(text: &str) -> Option<StructuredKind> {
    let t = text.trim_start_matches([' ', '\t', '\r', '\n', '\u{feff}']);
    if t.starts_with('{') || t.starts_with('[') {
        Some(StructuredKind::Json)
    } else if t.starts_with('<') {
        Some(StructuredKind::Xml)
    } else if t.starts_with("---")
        || t.lines()
            .next()
            .map(|l| split_yaml_key(l).is_some())
            .unwrap_or(false)
    {
        Some(StructuredKind::Yaml)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_parses_and_renders() {
        let v = parse_json(r#"{"b":[1,2.5e2,true,null,"x\n"],"a":{}}"#).unwrap();
        assert_eq!(v.get("a"), Some(&JsonValue::Object(vec![])));
        assert_eq!(v.node_count(), 8);
        assert_eq!(v.depth(), 2);
        assert_eq!(
            format_json(r#"{"b":1,"a":2}"#, 2, true).unwrap(),
            "{\n  \"a\": 2,\n  \"b\": 1\n}"
        );
        assert_eq!(
            minify_json("{ \"a\" : [ 1 , 2 ] }", false).unwrap(),
            "{\"a\":[1,2]}"
        );
        // Number lexemes survive.
        assert_eq!(minify_json("[1.0,1e2,-0]", false).unwrap(), "[1.0,1e2,-0]");
    }

    #[test]
    fn json_string_escapes_and_surrogates() {
        let v = parse_json(r#""Aé😀""#).unwrap();
        assert_eq!(v.as_str(), Some("Aé\u{1f600}"));
        assert!(parse_json(r#""\ud800x""#).is_err());
        assert!(parse_json(r#""\udc00""#).is_err());
        assert!(parse_json(r#""\q""#).is_err());
        assert!(parse_json("\"\u{01}\"").is_err());
        assert!(parse_json(r#""unterminated"#).is_err());
    }

    #[test]
    fn json_errors_have_positions() {
        let report = validate_json("{\n  \"a\": 01\n}");
        assert!(!report.valid);
        let e = report.first_error().unwrap();
        assert_eq!(e.line, 1);
        assert!(e.message.contains("leading zero"));
        assert!(!validate_json("[1,]").valid);
        assert!(!validate_json("{'a':1}").valid);
        assert!(!validate_json("tru").valid);
        assert!(!validate_json("1 2").valid);
        assert!(!validate_json("").valid);
        assert!(!validate_json("[1.").valid);
        assert!(!validate_json("[1e+]").valid);
        assert!(validate_json("  [ true , null ] ").valid);
    }

    #[test]
    fn json_duplicate_keys_warn_not_error() {
        let report = validate_json(r#"{"a":{"b":1,"b":2},"a":3}"#);
        assert!(report.valid);
        assert_eq!(report.warning_count(), 2);
        assert_eq!(report.stats.duplicate_keys, 2);
        let v = parse_json(r#"{"a":1,"a":2}"#).unwrap();
        assert_eq!(v.get("a").unwrap().as_f64(), Some(2.0));
        assert_eq!(v.duplicate_key_paths(), vec!["$.a".to_string()]);
    }

    #[test]
    fn json_hostile_inputs_capped() {
        let deep = "[".repeat(500);
        let report = validate_json(&deep);
        assert!(!report.valid);
        assert_eq!(report.first_error().unwrap().kind, DiagKind::TooDeep);
        let big = format!("[{}]", "1,".repeat(MAX_STRUCTURED_BYTES));
        assert!(!validate_json(&big).valid);
        // Multibyte garbage never panics.
        for s in ["é", "{\"é\":}", "[\"é\"", "\u{feff}{}"] {
            let _ = validate_json(s);
        }
    }

    #[test]
    fn xml_well_formed_and_broken() {
        assert!(
            check_xml(r#"<?xml version="1.0"?><root a="1"><child/>text &amp; &#65;</root>"#).valid
        );
        assert!(check_xml("<a><!-- c --><![CDATA[<not>]]><?pi data?></a>").valid);
        assert!(check_xml("<!DOCTYPE a [ <!ENTITY x 'y'> ]><a/>").valid);
        let bad = check_xml("<a><b></a></b>");
        assert!(!bad.valid);
        assert!(bad
            .diagnostics
            .iter()
            .any(|d| d.kind == DiagKind::MismatchedTag));
        assert!(!check_xml("<a>").valid);
        assert!(!check_xml("<a/><b/>").valid);
        assert!(!check_xml("text<a/>").valid);
        assert!(!check_xml("<a x=1/>").valid);
        assert!(!check_xml("<a x='1' x='2'/>").valid);
        assert!(!check_xml("<a>&bogus;</a>").valid);
        assert!(!check_xml("<a>&amp</a>").valid);
        assert!(!check_xml("").valid);
        assert!(!check_xml("<a><!-- -- --></a>").valid);
        let report = check_xml("<root><a/><b x='1'/></root>");
        assert_eq!(report.stats.nodes, 3);
        assert_eq!(report.stats.keys, 1);
        assert_eq!(report.stats.max_depth, 1);
    }

    #[test]
    fn xml_hostile_inputs_capped() {
        let deep = "<a>".repeat(500);
        assert!(!check_xml(&deep).valid);
        for s in [
            "<",
            "</",
            "<a",
            "<a x='",
            "<!--",
            "<![CDATA[",
            "<?",
            "<!DOCTYPE",
            "&",
            "<é/>",
        ] {
            let _ = check_xml(s);
        }
        assert!(check_xml("<é/>").valid);
    }

    #[test]
    fn yaml_audit_clean_and_dirty() {
        let clean = "name: crab\nitems:\n  - one\n  - two\nnested:\n  deep: true\n";
        let report = audit_yaml(clean);
        assert!(report.valid, "{:?}", report.diagnostics);
        assert_eq!(report.warning_count(), 0);

        let dup = audit_yaml("a: 1\na: 2\n");
        assert!(dup.valid);
        assert_eq!(dup.stats.duplicate_keys, 1);

        assert!(!audit_yaml("a:\n\tb: 1\n").valid);
        assert!(!audit_yaml("a: *missing\n").valid);
        assert!(audit_yaml("a: &x 1\nb: *x\n").valid);
        let nospace = audit_yaml("key:value\n");
        assert_eq!(nospace.warning_count(), 1);
        // URL values and times are not keys.
        assert_eq!(audit_yaml("url: http://example.com\n").warning_count(), 0);
        assert!(!audit_yaml("a: [1, 2}}\n").valid);
        assert!(audit_yaml("---\na: 1\n---\nb: 2\n").valid);
        // Dedent to unseen level.
        assert!(!audit_yaml("a:\n    b: 1\n  c: 2\n").valid);
    }

    #[test]
    fn yaml_hostile_inputs() {
        for s in ["", ":", "- ", "a: 'unterminated", "\t\t", "é: ✓\n", "a: &"] {
            let _ = audit_yaml(s);
        }
        let deep = (0..300)
            .map(|i| format!("{}k{i}:\n", " ".repeat(i * 2)))
            .collect::<String>();
        assert!(!audit_yaml(&deep).valid);
    }

    #[test]
    fn sniff_and_dispatch() {
        assert_eq!(sniff_structured(" {\"a\":1}"), Some(StructuredKind::Json));
        assert_eq!(sniff_structured("<a/>"), Some(StructuredKind::Xml));
        assert_eq!(sniff_structured("a: 1\n"), Some(StructuredKind::Yaml));
        assert_eq!(sniff_structured("just prose here"), None);
        assert_eq!(
            StructuredKind::from_name("YAML"),
            Some(StructuredKind::Yaml)
        );
        assert_eq!(StructuredKind::from_name("toml"), None);
        assert!(check_structured("[1]", StructuredKind::Json).valid);
    }
    #[test]
    fn proof7_json_value_forged_depth_clone_eq_debug() {
        // Drop was iterative but derived Clone/PartialEq/Debug
        // still recursed per nesting level on a forged tree.
        let mut v = JsonValue::Null;
        for _ in 0..50_000 {
            v = JsonValue::Array(vec![v]);
        }
        let cloned = v.clone();
        assert!(cloned == v);
        assert_eq!(cloned.depth(), 50_000);
        assert!(format!("{v:?}").len() < 100_000);
        drop(cloned);
        drop(v);
    }
    #[test]
    fn proof7_xml_entity_flood_linear() {
        // check_entity scanned to EOF for ';' per '&' before
        // the length check: quadratic on an entity flood.
        let mut text = String::from("<r>");
        text.push_str(&"&".repeat(900_000));
        text.push_str(";</r>");
        let report = check_xml(&text);
        assert!(!report.valid);
    }
    #[test]
    fn proof7b_pretty_amplification_and_dup_floods() {
        // Depth x breadth pretty-print amplification must error,
        // not materialise tens of MB from ~100 KiB of input.
        let mut text = "[".repeat(100);
        text.push_str(&format!("[{}]", "1,".repeat(20_000).trim_end_matches(',')));
        text.push_str(&"]".repeat(100));
        assert!(format_json(&text, 8, false).is_err());
        assert!(format_json("[1,2]", 2, false).is_ok());
        // Duplicate-attribute / duplicate-key floods stay linear.
        let mut xml = String::from("<r");
        for i in 0..30_000 {
            xml.push_str(&format!(" a{i:05}=\"1\""));
        }
        xml.push_str("/>");
        let report = check_xml(&xml);
        assert!(report.stats.nodes > 0);
        let mut yaml = String::new();
        for i in 0..30_000 {
            yaml.push_str(&format!("k{i:05}: 1\n"));
        }
        let report = check_structured(&yaml, StructuredKind::Yaml);
        assert!(report.stats.nodes > 0);
    }

    #[test]
    fn proof7b_yaml_flow_anchors_and_xml_entities() {
        // Unclosed flow at EOF is not a clean audit.
        assert!(!check_structured("a: [1, 2\n", StructuredKind::Yaml).valid);
        assert!(check_structured("a: [1,\n 2]\n", StructuredKind::Yaml).valid);
        // Anchors do not cross documents.
        let two_docs = "a: &x 1\n---\nb: *x\n";
        assert!(!check_structured(two_docs, StructuredKind::Yaml).valid);
        // Numeric character references must be valid XML chars.
        for bad in [
            "<r>&#0;</r>",
            "<r>&#xD800;</r>",
            "<r>&#x110000;</r>",
            "<r>&#x+41;</r>",
        ] {
            assert!(!check_xml(bad).valid, "{bad}");
        }
        assert!(check_xml("<r>&#65;&#x42;</r>").valid);
    }
    #[test]
    fn proof9_forged_number_lexeme_never_renders_verbatim() {
        for bad in ["NaN", "1,2", "", "+1", "01", "1e", "--1"] {
            let v = JsonValue::Number(bad.into());
            assert_eq!(v.to_minified(), "null", "{bad:?}");
            assert_eq!(v.as_f64(), None, "{bad:?}");
        }
        let arr = JsonValue::Array(vec![JsonValue::Number("1,2".into())]);
        assert_eq!(arr.to_minified(), "[null]");
        assert_eq!(JsonValue::Number("-1.5e3".into()).to_minified(), "-1.5e3");
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_xml_multibyte_malformed_no_panic() {
        assert!(!check_xml("<a \u{1f600}=\"1\"/>").valid);
        // Multibyte character data stepped bytewise into the char.
        assert!(check_xml("<a>\u{1f600}</a>").valid);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_xml_invalid_markup_not_valid() {
        for text in [
            "<a b=\"1\"c=\"2\"/>",
            "<??><a/>",
            "<a>\u{1}</a>",
            "<a><![CDATA[\u{2}]]></a>",
            "text<?xml version=\"1.0\"?><a/>",
        ] {
            assert!(!check_xml(text).valid, "{text:?} claimed valid");
        }
        assert!(check_xml("<?xml version=\"1.0\"?><a b=\"1\" c=\"2\">ok</a>").valid);
    }
}
