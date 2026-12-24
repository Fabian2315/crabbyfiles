//! Leap-22 formats, second half: GraphQL document
//! inventory, Protocol Buffers schema inventory, and
//! Prometheus exposition-format inventory. Report-only:
//! nothing is executed, fetched, compiled, generated or
//! scraped. See [`crate::leap22`] for the shared privacy
//! stance and hostile-input budgets: sensitive entries
//! are excluded/refused, string literals, argument and
//! option values, and label/sample values are never
//! stored (counted or shape-classified only), and a
//! secret-shaped variable/option/label name carrying a
//! non-placeholder value refuses the whole input.

use crate::leap22::{
    bump, check_entry, check_limit, check_text, fnv1a, gated_entries, is_placeholder_value,
    safe_label, secret_shaped_key, top_counts, MAX_LEAP22_LINES,
};
use crate::model::{Entry, History};
use std::collections::{HashMap, HashSet};

/// Tokens retained from one GraphQL/proto document.
pub const MAX_FORMAT_TOKENS: usize = 16_384;
/// Definitions retained from one GraphQL document.
pub const MAX_GRAPHQL_DEFINITIONS: usize = 512;
/// Selection-set nesting depth cap.
pub const MAX_GRAPHQL_DEPTH: usize = 32;
/// Messages/enums/services retained from one proto file.
pub const MAX_PROTO_TYPES: usize = 1_024;
/// Fields retained from one proto file.
pub const MAX_PROTO_FIELDS: usize = 8_192;
/// Samples retained from one exposition document.
pub const MAX_PROM_SAMPLES: usize = 8_192;
/// Metrics retained from one exposition document.
pub const MAX_PROM_METRICS: usize = 2_048;

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Name(String),
    Variable(String),
    Directive(String),
    Str,
    Number(String),
    Punct(char),
    Spread,
}

/// Bounded tokenizer shared by GraphQL and proto.
/// String contents are dropped at tokenize time (only a
/// `Str` marker survives), so no later stage can leak
/// them. `hash_comment` selects `#` vs `//` comments.
fn tokenize(text: &str, hash_comment: bool) -> Result<Vec<Tok>, String> {
    let chars: Vec<char> = text.chars().take(256 * 1024).collect();
    let mut toks: Vec<Tok> = Vec::new();
    let mut i = 0usize;
    let push = |toks: &mut Vec<Tok>, tok: Tok| -> Result<(), String> {
        if toks.len() >= MAX_FORMAT_TOKENS {
            return Err("document exceeds token cap".into());
        }
        toks.push(tok);
        Ok(())
    };
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() || c == ',' {
            i += 1;
            continue;
        }
        if hash_comment && c == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if !hash_comment && c == '/' && chars.get(i + 1) == Some(&'/') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if !hash_comment && c == '/' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            let mut closed = false;
            while i + 1 < chars.len() {
                if chars[i] == '*' && chars[i + 1] == '/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("unterminated block comment".into());
            }
            continue;
        }
        if c == '"' {
            // Block string """...""" (GraphQL) or plain.
            if chars.get(i + 1) == Some(&'"') && chars.get(i + 2) == Some(&'"') {
                i += 3;
                let mut closed = false;
                while i + 2 < chars.len() {
                    if chars[i] == '"' && chars[i + 1] == '"' && chars[i + 2] == '"' {
                        i += 3;
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    return Err("unterminated block string".into());
                }
            } else {
                i += 1;
                let mut closed = false;
                while i < chars.len() {
                    match chars[i] {
                        '\\' => i += 2,
                        '"' => {
                            i += 1;
                            closed = true;
                            break;
                        }
                        '\n' => break,
                        _ => i += 1,
                    }
                }
                if !closed {
                    return Err("unterminated string".into());
                }
            }
            push(&mut toks, Tok::Str)?;
            continue;
        }
        if c == '.' && chars.get(i + 1) == Some(&'.') && chars.get(i + 2) == Some(&'.') {
            push(&mut toks, Tok::Spread)?;
            i += 3;
            continue;
        }
        if (c == '$' || c == '@')
            && chars
                .get(i + 1)
                .is_some_and(|n| n.is_ascii_alphabetic() || *n == '_')
        {
            let start = i + 1;
            i = start;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let name: String = chars[start..i].iter().take(128).collect();
            push(
                &mut toks,
                if c == '$' {
                    Tok::Variable(name)
                } else {
                    Tok::Directive(name)
                },
            )?;
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric() || chars[i] == '_' || chars[i] == '.')
            {
                // Stop a trailing dot from joining the name
                // (proto qualified names keep inner dots).
                if chars[i] == '.'
                    && !chars
                        .get(i + 1)
                        .is_some_and(|n| n.is_ascii_alphabetic() || *n == '_')
                {
                    break;
                }
                i += 1;
            }
            let name: String = chars[start..i].iter().take(256).collect();
            push(&mut toks, Tok::Name(name))?;
            continue;
        }
        if c.is_ascii_digit() || (c == '-' && chars.get(i + 1).is_some_and(|n| n.is_ascii_digit()))
        {
            let start = i;
            if c == '-' {
                i += 1;
            }
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric() || matches!(chars[i], '.' | '+' | '-' | '_'))
            {
                // Exponent sign handling is approximate;
                // numbers are shape-only here.
                if (chars[i] == '+' || chars[i] == '-') && !matches!(chars[i - 1], 'e' | 'E') {
                    break;
                }
                i += 1;
            }
            let number: String = chars[start..i].iter().take(64).collect();
            push(&mut toks, Tok::Number(number))?;
            continue;
        }
        if "{}()[]:!=<>|&;".contains(c) {
            push(&mut toks, Tok::Punct(c))?;
            i += 1;
            continue;
        }
        // Unknown character: skip (bounded by input cap).
        i += 1;
    }
    Ok(toks)
}

struct Cursor<'a> {
    toks: &'a [Tok],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn peek(&self) -> Option<&'a Tok> {
        self.toks.get(self.pos)
    }
    fn next(&mut self) -> Option<&'a Tok> {
        let tok = self.toks.get(self.pos);
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }
    fn eat_punct(&mut self, c: char) -> bool {
        if self.peek() == Some(&Tok::Punct(c)) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn eat_name(&mut self, name: &str) -> bool {
        if matches!(self.peek(), Some(Tok::Name(n)) if n == name) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn name(&mut self) -> Option<String> {
        match self.next() {
            Some(Tok::Name(n)) => Some(n.clone()),
            _ => None,
        }
    }
}

/// Skip a balanced `(...)` / `[...]` / `{...}` group,
/// counting tokens of interest via `visit`. Depth-capped;
/// unbalanced input just ends the skip.
fn skip_balanced(cur: &mut Cursor, open: char, close: char, visit: &mut dyn FnMut(&Tok)) {
    if !cur.eat_punct(open) {
        return;
    }
    let mut depth = 1usize;
    while depth > 0 {
        match cur.next() {
            None => break,
            Some(tok) => {
                visit(tok);
                if *tok == Tok::Punct(open) {
                    depth = (depth + 1).min(64);
                } else if *tok == Tok::Punct(close) {
                    depth -= 1;
                }
            }
        }
    }
}

// -------------------------------------------------------------- GraphQL

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GraphqlFindingKind {
    Mutation,
    Subscription,
    AnonymousOperation,
    DuplicateOperationName,
    UndefinedFragment,
    UnusedFragment,
    UnusedVariable,
    DeepSelection,
    ManyFields,
    IntrospectionField,
    AliasUsed,
    InlineFragment,
    DirectiveUsed,
    SdlDefinition,
    StringLiteral,
    ListType,
    NonNullType,
}

impl GraphqlFindingKind {
    pub fn label(self) -> &'static str {
        match self {
            GraphqlFindingKind::Mutation => "mutation",
            GraphqlFindingKind::Subscription => "subscription",
            GraphqlFindingKind::AnonymousOperation => "anonymous-operation",
            GraphqlFindingKind::DuplicateOperationName => "duplicate-operation-name",
            GraphqlFindingKind::UndefinedFragment => "undefined-fragment",
            GraphqlFindingKind::UnusedFragment => "unused-fragment",
            GraphqlFindingKind::UnusedVariable => "unused-variable",
            GraphqlFindingKind::DeepSelection => "deep-selection",
            GraphqlFindingKind::ManyFields => "many-fields",
            GraphqlFindingKind::IntrospectionField => "introspection-field",
            GraphqlFindingKind::AliasUsed => "alias-used",
            GraphqlFindingKind::InlineFragment => "inline-fragment",
            GraphqlFindingKind::DirectiveUsed => "directive-used",
            GraphqlFindingKind::SdlDefinition => "sdl-definition",
            GraphqlFindingKind::StringLiteral => "string-literal",
            GraphqlFindingKind::ListType => "list-type",
            GraphqlFindingKind::NonNullType => "non-null-type",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct GraphqlOperation {
    /// `query` / `mutation` / `subscription` / `fragment`
    /// / SDL keyword.
    pub kind: String,
    pub name: Option<String>,
    pub field_count: usize,
    pub max_depth: usize,
    pub variable_count: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct GraphqlReport {
    pub operations: Vec<GraphqlOperation>,
    pub definition_count: usize,
    pub field_count: usize,
    pub max_depth: usize,
    pub argument_count: usize,
    pub top_fields: Vec<(String, usize)>,
    pub top_directives: Vec<(String, usize)>,
    pub findings: Vec<(GraphqlFindingKind, usize)>,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct GraphqlHit {
    pub entry_id: u64,
    pub definition_count: usize,
    pub field_count: usize,
    pub finding_count: usize,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct GraphqlCensus {
    pub documents: usize,
    pub total_definitions: usize,
    pub total_fields: usize,
    pub top_fields: Vec<(String, usize)>,
    pub findings: Vec<(GraphqlFindingKind, usize)>,
    pub hits: Vec<GraphqlHit>,
}

fn graphql_findings_sorted(
    map: &HashMap<GraphqlFindingKind, usize>,
) -> Vec<(GraphqlFindingKind, usize)> {
    let mut items: Vec<(GraphqlFindingKind, usize)> = map.iter().map(|(k, v)| (*k, *v)).collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.label().cmp(b.0.label())));
    items
}

struct GraphqlState {
    fields: HashMap<String, usize>,
    directives: HashMap<String, usize>,
    findings: HashMap<GraphqlFindingKind, usize>,
    field_count: usize,
    argument_count: usize,
    max_depth: usize,
    defined_fragments: HashSet<String>,
    spread_fragments: Vec<String>,
    defined_variables: Vec<String>,
    used_variables: HashSet<String>,
}

impl GraphqlState {
    fn note(&mut self, kind: GraphqlFindingKind) {
        *self.findings.entry(kind).or_insert(0) += 1;
    }
    fn visit_token(&mut self, tok: &Tok) {
        match tok {
            Tok::Variable(name) => {
                if self.used_variables.len() < 4_096 {
                    self.used_variables.insert(name.clone());
                }
            }
            Tok::Directive(name) => {
                self.note(GraphqlFindingKind::DirectiveUsed);
                if let Some(label) = safe_label(name, 64) {
                    bump(&mut self.directives, &label);
                }
            }
            Tok::Str => self.note(GraphqlFindingKind::StringLiteral),
            _ => {}
        }
    }
}

/// Parse a selection set `{ ... }` at `depth`, updating
/// state. Returns fields seen in this subtree.
fn parse_selection_set(cur: &mut Cursor, state: &mut GraphqlState, depth: usize) -> usize {
    if depth > MAX_GRAPHQL_DEPTH {
        state.note(GraphqlFindingKind::DeepSelection);
        skip_balanced(cur, '{', '}', &mut |_| {});
        return 0;
    }
    state.max_depth = state.max_depth.max(depth);
    if !cur.eat_punct('{') {
        return 0;
    }
    let mut fields = 0usize;
    loop {
        match cur.peek().cloned() {
            None => break,
            Some(Tok::Punct('}')) => {
                cur.next();
                break;
            }
            Some(Tok::Spread) => {
                cur.next();
                if cur.eat_name("on") {
                    state.note(GraphqlFindingKind::InlineFragment);
                    let _ = cur.name(); // type condition
                } else if let Some(fragment) = cur.name() {
                    if state.spread_fragments.len() < 4_096 {
                        state.spread_fragments.push(fragment);
                    }
                }
                // Directives on the spread.
                while matches!(cur.peek(), Some(Tok::Directive(_))) {
                    if let Some(tok) = cur.next().cloned() {
                        state.visit_token(&tok);
                    }
                    skip_balanced(cur, '(', ')', &mut |t| state.visit_token(t));
                }
                if cur.peek() == Some(&Tok::Punct('{')) {
                    fields += parse_selection_set(cur, state, depth + 1);
                }
            }
            Some(Tok::Name(first)) => {
                cur.next();
                let mut field = first;
                if cur.eat_punct(':') {
                    state.note(GraphqlFindingKind::AliasUsed);
                    if let Some(real) = cur.name() {
                        field = real;
                    }
                }
                fields += 1;
                state.field_count += 1;
                if field.starts_with("__") {
                    state.note(GraphqlFindingKind::IntrospectionField);
                }
                if let Some(label) = safe_label(&field, 64) {
                    bump(&mut state.fields, &label);
                }
                if cur.peek() == Some(&Tok::Punct('(')) {
                    let mut args = 0usize;
                    let mut prev_colon = false;
                    skip_balanced(cur, '(', ')', &mut |tok| {
                        if prev_colon {
                            args += 1;
                            prev_colon = false;
                        }
                        if *tok == Tok::Punct(':') {
                            prev_colon = true;
                        }
                        state.visit_token(tok);
                    });
                    state.argument_count += args;
                }
                while matches!(cur.peek(), Some(Tok::Directive(_))) {
                    if let Some(tok) = cur.next().cloned() {
                        state.visit_token(&tok);
                    }
                    skip_balanced(cur, '(', ')', &mut |t| state.visit_token(t));
                }
                if cur.peek() == Some(&Tok::Punct('{')) {
                    fields += parse_selection_set(cur, state, depth + 1);
                }
            }
            Some(_) => {
                cur.next();
            }
        }
        if fields > 100_000 {
            break;
        }
    }
    fields
}

/// Variable definitions `($a: Int! = 3, $b: [String])`.
/// A secret-shaped variable with a non-placeholder
/// default (string/number literal) refuses the document.
fn parse_variable_definitions(cur: &mut Cursor, state: &mut GraphqlState) -> Result<usize, String> {
    if cur.peek() != Some(&Tok::Punct('(')) {
        return Ok(0);
    }
    cur.next();
    let mut count = 0usize;
    let mut depth = 1usize;
    let mut pending_secret: Option<String> = None;
    let mut after_equals = false;
    while depth > 0 {
        match cur.next().cloned() {
            None => break,
            Some(Tok::Punct('(')) => depth = (depth + 1).min(64),
            Some(Tok::Punct(')')) => depth -= 1,
            Some(Tok::Variable(name)) if depth == 1 => {
                count += 1;
                if state.defined_variables.len() < 4_096 {
                    state.defined_variables.push(name.clone());
                }
                pending_secret = if secret_shaped_key(&name) {
                    Some(name)
                } else {
                    None
                };
                after_equals = false;
            }
            Some(Tok::Punct('=')) if depth == 1 => after_equals = true,
            Some(Tok::Str) => {
                state.note(GraphqlFindingKind::StringLiteral);
                if after_equals && pending_secret.is_some() {
                    return Err("secret-shaped variable with a default value is refused".into());
                }
            }
            Some(Tok::Number(_)) => {
                if after_equals && pending_secret.is_some() {
                    return Err("secret-shaped variable with a default value is refused".into());
                }
            }
            Some(Tok::Punct('[')) => state.note(GraphqlFindingKind::ListType),
            Some(Tok::Punct('!')) => state.note(GraphqlFindingKind::NonNullType),
            Some(tok) => state.visit_token(&tok),
        }
    }
    Ok(count)
}

fn parse_graphql(text: &str) -> Result<GraphqlReport, String> {
    let toks = tokenize(text, true)?;
    let mut cur = Cursor {
        toks: &toks,
        pos: 0,
    };
    let mut state = GraphqlState {
        fields: HashMap::new(),
        directives: HashMap::new(),
        findings: HashMap::new(),
        field_count: 0,
        argument_count: 0,
        max_depth: 0,
        defined_fragments: HashSet::new(),
        spread_fragments: Vec::new(),
        defined_variables: Vec::new(),
        used_variables: HashSet::new(),
    };
    let mut operations: Vec<GraphqlOperation> = Vec::new();
    let mut operation_names: HashSet<String> = HashSet::new();
    let mut truncated = false;

    while let Some(tok) = cur.peek().cloned() {
        if operations.len() >= MAX_GRAPHQL_DEFINITIONS {
            truncated = true;
            break;
        }
        match tok {
            Tok::Punct('{') => {
                state.note(GraphqlFindingKind::AnonymousOperation);
                let fields = parse_selection_set(&mut cur, &mut state, 1);
                operations.push(GraphqlOperation {
                    kind: "query".into(),
                    name: None,
                    field_count: fields,
                    max_depth: state.max_depth,
                    variable_count: 0,
                });
            }
            Tok::Name(keyword)
                if matches!(keyword.as_str(), "query" | "mutation" | "subscription") =>
            {
                cur.next();
                if keyword == "mutation" {
                    state.note(GraphqlFindingKind::Mutation);
                }
                if keyword == "subscription" {
                    state.note(GraphqlFindingKind::Subscription);
                }
                let name = match cur.peek().cloned() {
                    Some(Tok::Name(n)) => {
                        cur.next();
                        if !operation_names.insert(n.clone()) {
                            state.note(GraphqlFindingKind::DuplicateOperationName);
                        }
                        safe_label(&n, 96)
                    }
                    _ => {
                        state.note(GraphqlFindingKind::AnonymousOperation);
                        None
                    }
                };
                let variables = parse_variable_definitions(&mut cur, &mut state)?;
                while matches!(cur.peek(), Some(Tok::Directive(_))) {
                    if let Some(t) = cur.next().cloned() {
                        state.visit_token(&t);
                    }
                    skip_balanced(&mut cur, '(', ')', &mut |t| state.visit_token(t));
                }
                let before_depth = state.max_depth;
                let fields = parse_selection_set(&mut cur, &mut state, 1);
                operations.push(GraphqlOperation {
                    kind: keyword,
                    name,
                    field_count: fields,
                    max_depth: state.max_depth.max(before_depth),
                    variable_count: variables,
                });
            }
            Tok::Name(keyword) if keyword == "fragment" => {
                cur.next();
                let name = cur.name();
                if let Some(n) = &name {
                    state.defined_fragments.insert(n.clone());
                }
                let _ = cur.eat_name("on");
                let _ = cur.name();
                while matches!(cur.peek(), Some(Tok::Directive(_))) {
                    if let Some(t) = cur.next().cloned() {
                        state.visit_token(&t);
                    }
                    skip_balanced(&mut cur, '(', ')', &mut |t| state.visit_token(t));
                }
                let fields = parse_selection_set(&mut cur, &mut state, 1);
                operations.push(GraphqlOperation {
                    kind: "fragment".into(),
                    name: name.as_deref().and_then(|n| safe_label(n, 96)),
                    field_count: fields,
                    max_depth: state.max_depth,
                    variable_count: 0,
                });
            }
            Tok::Name(keyword)
                if matches!(
                    keyword.as_str(),
                    "type"
                        | "interface"
                        | "enum"
                        | "input"
                        | "union"
                        | "scalar"
                        | "schema"
                        | "directive"
                        | "extend"
                ) =>
            {
                cur.next();
                state.note(GraphqlFindingKind::SdlDefinition);
                let name = cur.name();
                // Skip to the body block (or end of line-ish
                // definition): directives, implements, etc.
                let mut guard = 0usize;
                while let Some(next) = cur.peek().cloned() {
                    guard += 1;
                    if guard > 4_096 {
                        break;
                    }
                    match next {
                        Tok::Punct('{') => {
                            let mut inner_fields = 0usize;
                            skip_balanced(&mut cur, '{', '}', &mut |t| {
                                if matches!(t, Tok::Name(_)) {
                                    inner_fields += 1;
                                }
                                state.visit_token(t);
                            });
                            operations.push(GraphqlOperation {
                                kind: keyword.clone(),
                                name: name.as_deref().and_then(|n| safe_label(n, 96)),
                                field_count: inner_fields,
                                max_depth: 1,
                                variable_count: 0,
                            });
                            break;
                        }
                        Tok::Name(k)
                            if matches!(
                                k.as_str(),
                                "type" | "query" | "mutation" | "fragment" | "enum" | "input"
                            ) =>
                        {
                            operations.push(GraphqlOperation {
                                kind: keyword.clone(),
                                name: name.as_deref().and_then(|n| safe_label(n, 96)),
                                field_count: 0,
                                max_depth: 0,
                                variable_count: 0,
                            });
                            break;
                        }
                        _ => {
                            if let Some(t) = cur.next().cloned() {
                                state.visit_token(&t);
                            }
                            if cur.peek() == Some(&Tok::Punct('(')) {
                                skip_balanced(&mut cur, '(', ')', &mut |t| state.visit_token(t));
                            }
                        }
                    }
                }
                if cur.peek().is_none() && operations.last().map(|o| &o.kind) != Some(&keyword) {
                    operations.push(GraphqlOperation {
                        kind: keyword,
                        name: name.as_deref().and_then(|n| safe_label(n, 96)),
                        field_count: 0,
                        max_depth: 0,
                        variable_count: 0,
                    });
                }
            }
            Tok::Str => {
                // Description string before a definition.
                cur.next();
                state.note(GraphqlFindingKind::StringLiteral);
            }
            _ => {
                cur.next();
            }
        }
    }
    if operations.is_empty() {
        return Err("no GraphQL definitions found".into());
    }
    let undefined = state
        .spread_fragments
        .iter()
        .filter(|f| !state.defined_fragments.contains(*f))
        .count();
    for _ in 0..undefined {
        state.note(GraphqlFindingKind::UndefinedFragment);
    }
    let spread_set: HashSet<&String> = state.spread_fragments.iter().collect();
    let unused_fragments = state
        .defined_fragments
        .iter()
        .filter(|f| !spread_set.contains(f))
        .count();
    for _ in 0..unused_fragments {
        state.note(GraphqlFindingKind::UnusedFragment);
    }
    let unused_variables = state
        .defined_variables
        .iter()
        .filter(|v| !state.used_variables.contains(*v))
        .count();
    for _ in 0..unused_variables {
        state.note(GraphqlFindingKind::UnusedVariable);
    }
    if state.field_count > 500 {
        state.note(GraphqlFindingKind::ManyFields);
    }
    if state.max_depth >= 8 {
        state.note(GraphqlFindingKind::DeepSelection);
    }
    Ok(GraphqlReport {
        definition_count: operations.len(),
        operations,
        field_count: state.field_count,
        max_depth: state.max_depth,
        argument_count: state.argument_count,
        top_fields: top_counts(&state.fields, 32),
        top_directives: top_counts(&state.directives, 32),
        findings: graphql_findings_sorted(&state.findings),
        truncated,
    })
}

fn looks_like_graphql(text: &str) -> bool {
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') && trimmed.contains('}') {
        // Distinguish from JSON: GraphQL shorthand has bare
        // names, JSON has quoted keys.
        let inner = trimmed[1..].trim_start();
        if inner.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
            return true;
        }
    }
    for line in text.lines().take(100) {
        let line = line.trim();
        for keyword in [
            "query ",
            "query{",
            "mutation ",
            "mutation{",
            "subscription ",
            "fragment ",
            "type ",
            "input ",
            "enum ",
        ] {
            if line.starts_with(keyword) {
                return true;
            }
        }
    }
    false
}

pub fn graphql_report_text(text: &str) -> Result<GraphqlReport, String> {
    check_text(text)?;
    parse_graphql(text)
}

pub fn graphql_report_entry(entry: &Entry) -> Result<GraphqlReport, String> {
    check_entry(entry)?;
    parse_graphql(&entry.text)
}

pub fn graphql_census_history(history: &History, limit: usize) -> Result<GraphqlCensus, String> {
    check_limit(limit)?;
    let mut census = GraphqlCensus::default();
    let mut fields: HashMap<String, usize> = HashMap::new();
    let mut findings: HashMap<GraphqlFindingKind, usize> = HashMap::new();
    for entry in gated_entries(history) {
        if !looks_like_graphql(&entry.text) {
            continue;
        }
        let Ok(report) = parse_graphql(&entry.text) else {
            continue;
        };
        census.documents += 1;
        census.total_definitions = census
            .total_definitions
            .saturating_add(report.definition_count);
        census.total_fields = census.total_fields.saturating_add(report.field_count);
        for (f, n) in &report.top_fields {
            *fields.entry(f.clone()).or_insert(0) += n;
        }
        for (kind, n) in &report.findings {
            *findings.entry(*kind).or_insert(0) += n;
        }
        if census.hits.len() < limit {
            census.hits.push(GraphqlHit {
                entry_id: entry.id,
                definition_count: report.definition_count,
                field_count: report.field_count,
                finding_count: report.findings.iter().map(|(_, n)| *n).sum(),
            });
        }
    }
    census.top_fields = top_counts(&fields, 32);
    census.findings = graphql_findings_sorted(&findings);
    Ok(census)
}

pub fn graphql_summary_lines(report: &GraphqlReport) -> Vec<String> {
    let mut lines = vec![format!(
        "GraphQL: {} definitions, {} fields, depth {}",
        report.definition_count, report.field_count, report.max_depth
    )];
    for op in report.operations.iter().take(16) {
        lines.push(format!(
            "  {} {}: {} fields",
            op.kind,
            op.name.as_deref().unwrap_or("(anonymous)"),
            op.field_count
        ));
    }
    for (kind, n) in report.findings.iter().take(8) {
        lines.push(format!("  {}: {}", kind.label(), n));
    }
    lines
}

// ------------------------------------------------------------ Protobuf

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProtoFindingKind {
    Proto2Syntax,
    MissingPackage,
    DuplicateFieldNumber,
    DuplicateFieldName,
    ReservedOverlap,
    ReservedImplementationRange,
    InvalidFieldNumber,
    EnumFirstValueNonZero,
    DuplicateEnumValue,
    MapField,
    OneofField,
    StreamingRpc,
    DeprecatedField,
    JsonNameOption,
    WeakImport,
    PublicImport,
    ExtensionsRange,
    CustomOption,
    NestedType,
    EmptyMessage,
}

impl ProtoFindingKind {
    pub fn label(self) -> &'static str {
        match self {
            ProtoFindingKind::Proto2Syntax => "proto2-syntax",
            ProtoFindingKind::MissingPackage => "missing-package",
            ProtoFindingKind::DuplicateFieldNumber => "duplicate-field-number",
            ProtoFindingKind::DuplicateFieldName => "duplicate-field-name",
            ProtoFindingKind::ReservedOverlap => "reserved-overlap",
            ProtoFindingKind::ReservedImplementationRange => "reserved-implementation-range",
            ProtoFindingKind::InvalidFieldNumber => "invalid-field-number",
            ProtoFindingKind::EnumFirstValueNonZero => "enum-first-value-non-zero",
            ProtoFindingKind::DuplicateEnumValue => "duplicate-enum-value",
            ProtoFindingKind::MapField => "map-field",
            ProtoFindingKind::OneofField => "oneof-field",
            ProtoFindingKind::StreamingRpc => "streaming-rpc",
            ProtoFindingKind::DeprecatedField => "deprecated-field",
            ProtoFindingKind::JsonNameOption => "json-name-option",
            ProtoFindingKind::WeakImport => "weak-import",
            ProtoFindingKind::PublicImport => "public-import",
            ProtoFindingKind::ExtensionsRange => "extensions-range",
            ProtoFindingKind::CustomOption => "custom-option",
            ProtoFindingKind::NestedType => "nested-type",
            ProtoFindingKind::EmptyMessage => "empty-message",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProtoType {
    /// `message` / `enum` / `service`.
    pub kind: String,
    pub name: Option<String>,
    pub field_count: usize,
    pub max_field_number: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProtoReport {
    pub syntax: Option<String>,
    pub package: Option<String>,
    pub import_count: usize,
    pub types: Vec<ProtoType>,
    pub type_count: usize,
    pub field_count: usize,
    pub rpc_count: usize,
    pub top_field_types: Vec<(String, usize)>,
    pub findings: Vec<(ProtoFindingKind, usize)>,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProtoHit {
    pub entry_id: u64,
    pub type_count: usize,
    pub field_count: usize,
    pub finding_count: usize,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct ProtoCensus {
    pub documents: usize,
    pub total_types: usize,
    pub total_fields: usize,
    pub findings: Vec<(ProtoFindingKind, usize)>,
    pub hits: Vec<ProtoHit>,
}

fn proto_findings_sorted(map: &HashMap<ProtoFindingKind, usize>) -> Vec<(ProtoFindingKind, usize)> {
    let mut items: Vec<(ProtoFindingKind, usize)> = map.iter().map(|(k, v)| (*k, *v)).collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.label().cmp(b.0.label())));
    items
}

struct ProtoState {
    findings: HashMap<ProtoFindingKind, usize>,
    field_types: HashMap<String, usize>,
    field_count: usize,
    rpc_count: usize,
    types: Vec<ProtoType>,
    truncated: bool,
}

impl ProtoState {
    fn note(&mut self, kind: ProtoFindingKind) {
        *self.findings.entry(kind).or_insert(0) += 1;
    }
}

/// Skip until `;` or a `{...}` block (consumed), used for
/// options and unknown statements. String values were
/// already dropped by the tokenizer.
fn skip_statement(cur: &mut Cursor) {
    let mut guard = 0usize;
    while let Some(tok) = cur.peek().cloned() {
        guard += 1;
        if guard > 4_096 {
            break;
        }
        match tok {
            Tok::Punct(';') => {
                cur.next();
                break;
            }
            Tok::Punct('{') => {
                skip_balanced(cur, '{', '}', &mut |_| {});
                let _ = cur.eat_punct(';');
                break;
            }
            Tok::Punct('}') => break,
            _ => {
                cur.next();
            }
        }
    }
}

/// Field options `[deprecated = true, json_name = "..."]`
/// or an `option ...;` statement: names only, values
/// dropped. Secret-shaped option names refuse.
fn scan_options(cur: &mut Cursor, state: &mut ProtoState) -> Result<(), String> {
    let mut prev_name: Option<String> = None;
    let mut after_equals = false;
    skip_balanced(cur, '[', ']', &mut |tok| match tok {
        Tok::Name(name) => {
            if name == "deprecated" {
                state.note(ProtoFindingKind::DeprecatedField);
            }
            if name == "json_name" {
                state.note(ProtoFindingKind::JsonNameOption);
            }
            prev_name = Some(name.clone());
            after_equals = false;
        }
        Tok::Punct('=') => after_equals = true,
        Tok::Str | Tok::Number(_) => {
            if after_equals {
                if let Some(name) = &prev_name {
                    if secret_shaped_key(name) {
                        // Recorded via a sentinel finding is
                        // not enough: flag through state by
                        // reusing CustomOption is wrong, so
                        // store in field_types marker checked
                        // by caller. Simpler: panic-free flag.
                        state
                            .field_types
                            .insert("\u{1}secret-option".to_string(), 1);
                    }
                }
            }
            after_equals = false;
        }
        _ => {}
    });
    if state.field_types.remove("\u{1}secret-option").is_some() {
        return Err("secret-shaped option with a value is refused".into());
    }
    Ok(())
}

fn parse_proto_message(
    cur: &mut Cursor,
    state: &mut ProtoState,
    name: Option<String>,
    depth: usize,
) -> Result<(), String> {
    if !cur.eat_punct('{') {
        skip_statement(cur);
        return Ok(());
    }
    let mut fields = 0usize;
    let mut max_number: Option<u64> = None;
    let mut numbers: HashSet<u64> = HashSet::new();
    let mut names: HashSet<String> = HashSet::new();
    let mut reserved_ranges: Vec<(u64, u64)> = Vec::new();
    let mut reserved_names: HashSet<String> = HashSet::new();
    loop {
        match cur.peek().cloned() {
            None => break,
            Some(Tok::Punct('}')) => {
                cur.next();
                break;
            }
            Some(Tok::Punct(';')) => {
                cur.next();
            }
            Some(Tok::Name(keyword)) => match keyword.as_str() {
                "message" | "enum" if depth < 8 => {
                    cur.next();
                    state.note(ProtoFindingKind::NestedType);
                    let nested = cur.name();
                    if keyword == "message" {
                        parse_proto_message(cur, state, nested, depth + 1)?;
                    } else {
                        parse_proto_enum(cur, state, nested)?;
                    }
                    let _ = cur.eat_punct(';');
                }
                "reserved" => {
                    cur.next();
                    // Ranges `2, 9 to 11, 15 to max;` or
                    // names `"foo", "bar";` (strings dropped,
                    // counted only).
                    let mut lo: Option<u64> = None;
                    // Only a number after `to` is a range
                    // end; a comma starts a new item, so
                    // `2, 9 to 11` is {2} u [9,11], not
                    // [2,9] u {11} (proof19).
                    let mut after_to = false;
                    let mut guard = 0usize;
                    while let Some(tok) = cur.peek().cloned() {
                        guard += 1;
                        if guard > 1_024 {
                            break;
                        }
                        match tok {
                            Tok::Punct(';') => {
                                cur.next();
                                break;
                            }
                            Tok::Number(n) => {
                                cur.next();
                                let value = n.parse::<u64>().unwrap_or(0);
                                if after_to {
                                    if let (Some(start), Some(last)) =
                                        (lo, reserved_ranges.last_mut())
                                    {
                                        *last = (start, value);
                                    }
                                    lo = None;
                                    after_to = false;
                                } else {
                                    lo = Some(value);
                                    if reserved_ranges.len() < 512 {
                                        reserved_ranges.push((value, value));
                                    }
                                }
                            }
                            Tok::Punct(',') => {
                                cur.next();
                                lo = None;
                                after_to = false;
                            }
                            Tok::Name(n) if n == "to" => {
                                cur.next();
                                after_to = true;
                                if cur.eat_name("max") {
                                    if let (Some(start), Some(last)) =
                                        (lo, reserved_ranges.last_mut())
                                    {
                                        *last = (start, 536_870_911);
                                    }
                                    lo = None;
                                    after_to = false;
                                }
                            }
                            Tok::Str => {
                                cur.next();
                                // Name itself was dropped; count
                                // via a placeholder set size cap.
                                if reserved_names.len() < 512 {
                                    reserved_names
                                        .insert(format!("reserved-{}", reserved_names.len()));
                                }
                            }
                            _ => {
                                cur.next();
                            }
                        }
                    }
                }
                "extensions" => {
                    cur.next();
                    state.note(ProtoFindingKind::ExtensionsRange);
                    skip_statement(cur);
                }
                "option" => {
                    cur.next();
                    // option (custom).name = value; /
                    // option name = value;
                    if cur.peek() == Some(&Tok::Punct('(')) {
                        state.note(ProtoFindingKind::CustomOption);
                        skip_balanced(cur, '(', ')', &mut |_| {});
                    }
                    let opt_name = cur.name();
                    if let Some(n) = &opt_name {
                        if n == "deprecated" {
                            state.note(ProtoFindingKind::DeprecatedField);
                        }
                    }
                    // Consume `= value;` checking secrecy.
                    let mut saw_value = false;
                    let mut guard = 0usize;
                    while let Some(tok) = cur.peek().cloned() {
                        guard += 1;
                        if guard > 512 {
                            break;
                        }
                        match tok {
                            Tok::Punct(';') => {
                                cur.next();
                                break;
                            }
                            Tok::Str | Tok::Number(_) => {
                                saw_value = true;
                                cur.next();
                            }
                            Tok::Punct('{') => {
                                skip_balanced(cur, '{', '}', &mut |_| {});
                            }
                            _ => {
                                cur.next();
                            }
                        }
                    }
                    if saw_value && opt_name.as_deref().is_some_and(secret_shaped_key) {
                        return Err("secret-shaped option with a value is refused".into());
                    }
                }
                "oneof" => {
                    cur.next();
                    let _ = cur.name();
                    if cur.eat_punct('{') {
                        loop {
                            match cur.peek().cloned() {
                                None => break,
                                Some(Tok::Punct('}')) => {
                                    cur.next();
                                    break;
                                }
                                Some(Tok::Name(k)) if k == "option" => {
                                    cur.next();
                                    skip_statement(cur);
                                }
                                Some(Tok::Punct(';')) => {
                                    cur.next();
                                }
                                Some(_) => {
                                    state.note(ProtoFindingKind::OneofField);
                                    if let Some((n, num)) = parse_proto_field(cur, state)? {
                                        fields += 1;
                                        register_field(
                                            state,
                                            &mut numbers,
                                            &mut names,
                                            &reserved_ranges,
                                            n,
                                            num,
                                            &mut max_number,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                "map" => {
                    // map<key, value> name = N;
                    cur.next();
                    state.note(ProtoFindingKind::MapField);
                    if cur.eat_punct('<') {
                        let mut guard = 0usize;
                        while let Some(tok) = cur.next().cloned() {
                            guard += 1;
                            if guard > 64 || tok == Tok::Punct('>') {
                                break;
                            }
                        }
                    }
                    let field_name = cur.name().unwrap_or_default();
                    let number = parse_field_number(cur);
                    if cur.peek() == Some(&Tok::Punct('[')) {
                        scan_options(cur, state)?;
                    }
                    let _ = cur.eat_punct(';');
                    fields += 1;
                    state.field_count += 1;
                    bump(&mut state.field_types, "map");
                    register_field(
                        state,
                        &mut numbers,
                        &mut names,
                        &reserved_ranges,
                        field_name,
                        number,
                        &mut max_number,
                    );
                }
                _ => {
                    if let Some((n, num)) = parse_proto_field(cur, state)? {
                        fields += 1;
                        register_field(
                            state,
                            &mut numbers,
                            &mut names,
                            &reserved_ranges,
                            n,
                            num,
                            &mut max_number,
                        );
                    }
                }
            },
            Some(_) => {
                cur.next();
            }
        }
        if state.field_count > MAX_PROTO_FIELDS {
            state.truncated = true;
            break;
        }
    }
    // Reserved overlap can only be judged once all
    // reserved ranges are known (they may follow fields).
    for number in &numbers {
        if reserved_ranges
            .iter()
            .any(|(lo, hi)| number >= lo && number <= hi)
        {
            state.note(ProtoFindingKind::ReservedOverlap);
        }
    }
    if fields == 0 && depth == 0 {
        state.note(ProtoFindingKind::EmptyMessage);
    }
    if state.types.len() < MAX_PROTO_TYPES {
        state.types.push(ProtoType {
            kind: "message".into(),
            name: name.as_deref().and_then(|n| safe_label(n, 96)),
            field_count: fields,
            max_field_number: max_number,
        });
    } else {
        state.truncated = true;
    }
    Ok(())
}

fn register_field(
    state: &mut ProtoState,
    numbers: &mut HashSet<u64>,
    names: &mut HashSet<String>,
    _reserved: &[(u64, u64)],
    name: String,
    number: Option<u64>,
    max_number: &mut Option<u64>,
) {
    if !name.is_empty() && !names.insert(name) {
        state.note(ProtoFindingKind::DuplicateFieldName);
    }
    if let Some(number) = number {
        *max_number = Some(max_number.map_or(number, |m| m.max(number)));
        if number == 0 || number > 536_870_911 {
            state.note(ProtoFindingKind::InvalidFieldNumber);
        }
        if (19_000..=19_999).contains(&number) {
            state.note(ProtoFindingKind::ReservedImplementationRange);
        }
        if !numbers.insert(number) {
            state.note(ProtoFindingKind::DuplicateFieldNumber);
        }
    }
}

fn parse_field_number(cur: &mut Cursor) -> Option<u64> {
    if cur.eat_punct('=') {
        match cur.next() {
            Some(Tok::Number(n)) => n.parse::<u64>().ok(),
            _ => None,
        }
    } else {
        None
    }
}

/// `[repeated|optional|required] type name = N [opts];`
fn parse_proto_field(
    cur: &mut Cursor,
    state: &mut ProtoState,
) -> Result<Option<(String, Option<u64>)>, String> {
    let mut type_name = match cur.next().cloned() {
        Some(Tok::Name(n)) => n,
        _ => return Ok(None),
    };
    if matches!(type_name.as_str(), "repeated" | "optional" | "required") {
        match cur.next().cloned() {
            Some(Tok::Name(n)) => type_name = n,
            _ => {
                skip_statement(cur);
                return Ok(None);
            }
        }
    }
    // Group fields (proto2): `optional group Name = N {}`.
    let field_name = match cur.next().cloned() {
        Some(Tok::Name(n)) => n,
        _ => {
            skip_statement(cur);
            return Ok(None);
        }
    };
    let number = parse_field_number(cur);
    if cur.peek() == Some(&Tok::Punct('[')) {
        scan_options(cur, state)?;
    }
    if cur.peek() == Some(&Tok::Punct('{')) {
        skip_balanced(cur, '{', '}', &mut |_| {});
    }
    let _ = cur.eat_punct(';');
    state.field_count += 1;
    if let Some(label) = safe_label(&type_name, 96) {
        bump(&mut state.field_types, &label);
    }
    Ok(Some((field_name, number)))
}

fn parse_proto_enum(
    cur: &mut Cursor,
    state: &mut ProtoState,
    name: Option<String>,
) -> Result<(), String> {
    if !cur.eat_punct('{') {
        skip_statement(cur);
        return Ok(());
    }
    let mut values = 0usize;
    let mut seen: HashSet<i64> = HashSet::new();
    loop {
        match cur.peek().cloned() {
            None => break,
            Some(Tok::Punct('}')) => {
                cur.next();
                break;
            }
            Some(Tok::Punct(';')) => {
                cur.next();
            }
            Some(Tok::Name(keyword)) if keyword == "option" || keyword == "reserved" => {
                cur.next();
                skip_statement(cur);
            }
            Some(Tok::Name(_)) => {
                cur.next();
                let number = if cur.eat_punct('=') {
                    match cur.next() {
                        Some(Tok::Number(n)) => n.parse::<i64>().ok(),
                        _ => None,
                    }
                } else {
                    None
                };
                if values == 0 && number.is_some_and(|n| n != 0) {
                    state.note(ProtoFindingKind::EnumFirstValueNonZero);
                }
                if let Some(n) = number {
                    if !seen.insert(n) {
                        state.note(ProtoFindingKind::DuplicateEnumValue);
                    }
                }
                values += 1;
                if cur.peek() == Some(&Tok::Punct('[')) {
                    scan_options(cur, state)?;
                }
                let _ = cur.eat_punct(';');
            }
            Some(_) => {
                cur.next();
            }
        }
    }
    if state.types.len() < MAX_PROTO_TYPES {
        state.types.push(ProtoType {
            kind: "enum".into(),
            name: name.as_deref().and_then(|n| safe_label(n, 96)),
            field_count: values,
            max_field_number: None,
        });
    } else {
        state.truncated = true;
    }
    Ok(())
}

fn parse_proto_service(
    cur: &mut Cursor,
    state: &mut ProtoState,
    name: Option<String>,
) -> Result<(), String> {
    if !cur.eat_punct('{') {
        skip_statement(cur);
        return Ok(());
    }
    let mut rpcs = 0usize;
    loop {
        match cur.peek().cloned() {
            None => break,
            Some(Tok::Punct('}')) => {
                cur.next();
                break;
            }
            Some(Tok::Punct(';')) => {
                cur.next();
            }
            Some(Tok::Name(keyword)) if keyword == "rpc" => {
                cur.next();
                let _ = cur.name();
                // (stream? Request) returns (stream? Response)
                for _ in 0..2 {
                    if cur.peek() == Some(&Tok::Punct('(')) {
                        let mut streaming = false;
                        skip_balanced(cur, '(', ')', &mut |tok| {
                            if matches!(tok, Tok::Name(n) if n == "stream") {
                                streaming = true;
                            }
                        });
                        if streaming {
                            state.note(ProtoFindingKind::StreamingRpc);
                        }
                    }
                    let _ = cur.eat_name("returns");
                }
                rpcs += 1;
                state.rpc_count += 1;
                if cur.peek() == Some(&Tok::Punct('{')) {
                    skip_balanced(cur, '{', '}', &mut |_| {});
                }
                let _ = cur.eat_punct(';');
            }
            Some(Tok::Name(keyword)) if keyword == "option" => {
                cur.next();
                skip_statement(cur);
            }
            Some(_) => {
                cur.next();
            }
        }
    }
    if state.types.len() < MAX_PROTO_TYPES {
        state.types.push(ProtoType {
            kind: "service".into(),
            name: name.as_deref().and_then(|n| safe_label(n, 96)),
            field_count: rpcs,
            max_field_number: None,
        });
    } else {
        state.truncated = true;
    }
    Ok(())
}

fn parse_proto(text: &str) -> Result<ProtoReport, String> {
    let toks = tokenize(text, false)?;
    let mut cur = Cursor {
        toks: &toks,
        pos: 0,
    };
    let mut state = ProtoState {
        findings: HashMap::new(),
        field_types: HashMap::new(),
        field_count: 0,
        rpc_count: 0,
        types: Vec::new(),
        truncated: false,
    };
    let mut syntax: Option<String> = None;
    let mut package: Option<String> = None;
    let mut import_count = 0usize;
    // String literals were dropped, so `syntax = "proto3"`
    // is detected from the raw text shape instead.
    if text.contains("\"proto2\"") || text.contains("'proto2'") {
        syntax = Some("proto2".into());
        state.note(ProtoFindingKind::Proto2Syntax);
    } else if text.contains("\"proto3\"") || text.contains("'proto3'") {
        syntax = Some("proto3".into());
    } else if text.contains("\"editions\"") {
        syntax = Some("editions".into());
    }
    while let Some(tok) = cur.peek().cloned() {
        match tok {
            Tok::Name(keyword) => match keyword.as_str() {
                "syntax" | "edition" => {
                    cur.next();
                    skip_statement(&mut cur);
                }
                "package" => {
                    cur.next();
                    package = cur.name().as_deref().and_then(|n| safe_label(n, 128));
                    let _ = cur.eat_punct(';');
                }
                "import" => {
                    cur.next();
                    import_count += 1;
                    if cur.eat_name("weak") {
                        state.note(ProtoFindingKind::WeakImport);
                    } else if cur.eat_name("public") {
                        state.note(ProtoFindingKind::PublicImport);
                    }
                    skip_statement(&mut cur);
                }
                "option" => {
                    cur.next();
                    if cur.peek() == Some(&Tok::Punct('(')) {
                        state.note(ProtoFindingKind::CustomOption);
                        skip_balanced(&mut cur, '(', ')', &mut |_| {});
                    }
                    let opt_name = cur.name();
                    let mut saw_value = false;
                    let mut guard = 0usize;
                    while let Some(t) = cur.peek().cloned() {
                        guard += 1;
                        if guard > 512 {
                            break;
                        }
                        match t {
                            Tok::Punct(';') => {
                                cur.next();
                                break;
                            }
                            Tok::Str | Tok::Number(_) => {
                                saw_value = true;
                                cur.next();
                            }
                            Tok::Punct('{') => {
                                skip_balanced(&mut cur, '{', '}', &mut |_| {});
                            }
                            _ => {
                                cur.next();
                            }
                        }
                    }
                    if saw_value && opt_name.as_deref().is_some_and(secret_shaped_key) {
                        return Err("secret-shaped option with a value is refused".into());
                    }
                }
                "message" => {
                    cur.next();
                    let name = cur.name();
                    parse_proto_message(&mut cur, &mut state, name, 0)?;
                    let _ = cur.eat_punct(';');
                }
                "enum" => {
                    cur.next();
                    let name = cur.name();
                    parse_proto_enum(&mut cur, &mut state, name)?;
                    let _ = cur.eat_punct(';');
                }
                "service" => {
                    cur.next();
                    let name = cur.name();
                    parse_proto_service(&mut cur, &mut state, name)?;
                    let _ = cur.eat_punct(';');
                }
                "extend" => {
                    cur.next();
                    let _ = cur.name();
                    // Extension fields count as a message body.
                    parse_proto_message(&mut cur, &mut state, None, 1)?;
                    let _ = cur.eat_punct(';');
                }
                _ => {
                    cur.next();
                }
            },
            _ => {
                cur.next();
            }
        }
    }
    if state.types.is_empty() && syntax.is_none() && package.is_none() {
        return Err("no proto definitions found".into());
    }
    if package.is_none() {
        state.note(ProtoFindingKind::MissingPackage);
    }
    state.field_types.retain(|k, _| !k.starts_with('\u{1}'));
    Ok(ProtoReport {
        syntax,
        package,
        import_count,
        type_count: state.types.len(),
        types: state.types,
        field_count: state.field_count,
        rpc_count: state.rpc_count,
        top_field_types: top_counts(&state.field_types, 32),
        findings: proto_findings_sorted(&state.findings),
        truncated: state.truncated,
    })
}

fn looks_like_proto(text: &str) -> bool {
    let mut hits = 0usize;
    for line in text.lines().take(200) {
        let line = line.trim();
        if line.starts_with("syntax =")
            || line.starts_with("package ")
            || line.starts_with("message ")
            || line.starts_with("service ")
            || line.starts_with("enum ")
            || line.starts_with("rpc ")
        {
            hits += 1;
        }
    }
    hits >= 2
}

pub fn proto_report_text(text: &str) -> Result<ProtoReport, String> {
    check_text(text)?;
    parse_proto(text)
}

pub fn proto_report_entry(entry: &Entry) -> Result<ProtoReport, String> {
    check_entry(entry)?;
    parse_proto(&entry.text)
}

pub fn proto_census_history(history: &History, limit: usize) -> Result<ProtoCensus, String> {
    check_limit(limit)?;
    let mut census = ProtoCensus::default();
    let mut findings: HashMap<ProtoFindingKind, usize> = HashMap::new();
    for entry in gated_entries(history) {
        if !looks_like_proto(&entry.text) {
            continue;
        }
        let Ok(report) = parse_proto(&entry.text) else {
            continue;
        };
        census.documents += 1;
        census.total_types = census.total_types.saturating_add(report.type_count);
        census.total_fields = census.total_fields.saturating_add(report.field_count);
        for (kind, n) in &report.findings {
            *findings.entry(*kind).or_insert(0) += n;
        }
        if census.hits.len() < limit {
            census.hits.push(ProtoHit {
                entry_id: entry.id,
                type_count: report.type_count,
                field_count: report.field_count,
                finding_count: report.findings.iter().map(|(_, n)| *n).sum(),
            });
        }
    }
    census.findings = proto_findings_sorted(&findings);
    Ok(census)
}

pub fn proto_summary_lines(report: &ProtoReport) -> Vec<String> {
    let mut lines = vec![format!(
        "Proto{}: {} types, {} fields, {} rpcs",
        report
            .syntax
            .as_deref()
            .map(|s| format!(" ({s})"))
            .unwrap_or_default(),
        report.type_count,
        report.field_count,
        report.rpc_count
    )];
    for ty in report.types.iter().take(16) {
        lines.push(format!(
            "  {} {}: {} fields",
            ty.kind,
            ty.name.as_deref().unwrap_or("(withheld)"),
            ty.field_count
        ));
    }
    for (kind, n) in report.findings.iter().take(8) {
        lines.push(format!("  {}: {}", kind.label(), n));
    }
    lines
}

// ---------------------------------------------------------- Prometheus

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PromFindingKind {
    DuplicateHelp,
    DuplicateType,
    TypeAfterSamples,
    MissingType,
    MissingHelp,
    InvalidMetricName,
    InvalidLabelName,
    DuplicateLabel,
    DuplicateSample,
    NanValue,
    InfiniteValue,
    NegativeCounter,
    CounterWithoutTotal,
    HistogramWithoutInfBucket,
    SummaryQuantile,
    TimestampPresent,
    ExemplarPresent,
    UnknownMetricType,
    MalformedLine,
    EofMarker,
    HighCardinality,
}

impl PromFindingKind {
    pub fn label(self) -> &'static str {
        match self {
            PromFindingKind::DuplicateHelp => "duplicate-help",
            PromFindingKind::DuplicateType => "duplicate-type",
            PromFindingKind::TypeAfterSamples => "type-after-samples",
            PromFindingKind::MissingType => "missing-type",
            PromFindingKind::MissingHelp => "missing-help",
            PromFindingKind::InvalidMetricName => "invalid-metric-name",
            PromFindingKind::InvalidLabelName => "invalid-label-name",
            PromFindingKind::DuplicateLabel => "duplicate-label",
            PromFindingKind::DuplicateSample => "duplicate-sample",
            PromFindingKind::NanValue => "nan-value",
            PromFindingKind::InfiniteValue => "infinite-value",
            PromFindingKind::NegativeCounter => "negative-counter",
            PromFindingKind::CounterWithoutTotal => "counter-without-total",
            PromFindingKind::HistogramWithoutInfBucket => "histogram-without-inf-bucket",
            PromFindingKind::SummaryQuantile => "summary-quantile",
            PromFindingKind::TimestampPresent => "timestamp-present",
            PromFindingKind::ExemplarPresent => "exemplar-present",
            PromFindingKind::UnknownMetricType => "unknown-metric-type",
            PromFindingKind::MalformedLine => "malformed-line",
            PromFindingKind::EofMarker => "eof-marker",
            PromFindingKind::HighCardinality => "high-cardinality",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct PromMetric {
    pub name: Option<String>,
    pub metric_type: Option<String>,
    pub sample_count: usize,
    pub label_names: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PromReport {
    pub metrics: Vec<PromMetric>,
    pub metric_count: usize,
    pub sample_count: usize,
    pub type_counts: Vec<(String, usize)>,
    pub top_label_names: Vec<(String, usize)>,
    pub findings: Vec<(PromFindingKind, usize)>,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PromHit {
    pub entry_id: u64,
    pub metric_count: usize,
    pub sample_count: usize,
    pub finding_count: usize,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct PromCensus {
    pub documents: usize,
    pub total_metrics: usize,
    pub total_samples: usize,
    pub findings: Vec<(PromFindingKind, usize)>,
    pub hits: Vec<PromHit>,
}

fn prom_findings_sorted(map: &HashMap<PromFindingKind, usize>) -> Vec<(PromFindingKind, usize)> {
    let mut items: Vec<(PromFindingKind, usize)> = map.iter().map(|(k, v)| (*k, *v)).collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.label().cmp(b.0.label())));
    items
}

fn valid_metric_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == ':')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':'))
}

fn valid_label_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Parse `{k="v",k2="v2"}` returning (names, value-hash,
/// le-is-+Inf). Values are hashed, never kept; a
/// secret-shaped label name refuses the document.
fn parse_labels(
    text: &str,
    findings: &mut HashMap<PromFindingKind, usize>,
) -> Result<(Vec<String>, u64, bool), String> {
    let mut names: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut le_inf = false;
    let chars: Vec<char> = text.chars().take(8_192).collect();
    let mut i = 0usize;
    while i < chars.len() {
        while i < chars.len() && (chars[i].is_whitespace() || chars[i] == ',') {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let start = i;
        while i < chars.len() && chars[i] != '=' && chars[i] != ',' {
            i += 1;
        }
        let name: String = chars[start..i]
            .iter()
            .collect::<String>()
            .trim()
            .to_string();
        if i >= chars.len() || chars[i] != '=' {
            *findings.entry(PromFindingKind::MalformedLine).or_insert(0) += 1;
            break;
        }
        i += 1; // '='
        if i >= chars.len() || chars[i] != '"' {
            *findings.entry(PromFindingKind::MalformedLine).or_insert(0) += 1;
            break;
        }
        i += 1;
        let value_start = i;
        let mut closed = false;
        while i < chars.len() {
            match chars[i] {
                '\\' => i += 2,
                '"' => {
                    closed = true;
                    break;
                }
                _ => i += 1,
            }
        }
        if !closed {
            *findings.entry(PromFindingKind::MalformedLine).or_insert(0) += 1;
            break;
        }
        let value: String = chars[value_start..i].iter().collect();
        i += 1; // closing quote
        if secret_shaped_key(&name) && !is_placeholder_value(&value) {
            return Err("secret-shaped label with a value is refused".into());
        }
        if !valid_label_name(&name) {
            *findings
                .entry(PromFindingKind::InvalidLabelName)
                .or_insert(0) += 1;
        }
        if name.starts_with("__") {
            // Reserved label names are invalid in exposition.
            *findings
                .entry(PromFindingKind::InvalidLabelName)
                .or_insert(0) += 1;
        }
        if !seen.insert(name.clone()) {
            *findings.entry(PromFindingKind::DuplicateLabel).or_insert(0) += 1;
        }
        if name == "le" && (value == "+Inf" || value == "Inf") {
            le_inf = true;
        }
        if name == "quantile" {
            *findings
                .entry(PromFindingKind::SummaryQuantile)
                .or_insert(0) += 1;
        }
        pairs.push((name.clone(), value));
        if names.len() < 64 {
            names.push(name);
        }
    }
    // Sample identity is label-order independent: the
    // same series written {a,b} and {b,a} is a duplicate
    // (proof19).
    pairs.sort();
    let mut hash_input = String::new();
    for (name, value) in &pairs {
        hash_input.push_str(name);
        hash_input.push('=');
        hash_input.push_str(value);
        hash_input.push('\u{1}');
    }
    Ok((names, fnv1a(&hash_input), le_inf))
}

fn parse_prometheus(text: &str) -> Result<PromReport, String> {
    #[derive(Default)]
    struct MetricState {
        metric_type: Option<String>,
        has_help: bool,
        samples: usize,
        labels: HashSet<String>,
        saw_bucket: bool,
        saw_inf_bucket: bool,
    }
    let mut metrics: HashMap<String, MetricState> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    let mut findings: HashMap<PromFindingKind, usize> = HashMap::new();
    let mut label_counts: HashMap<String, usize> = HashMap::new();
    let mut sample_count = 0usize;
    let mut seen_samples: HashSet<u64> = HashSet::new();
    let mut truncated = false;

    let note = |f: &mut HashMap<PromFindingKind, usize>, k: PromFindingKind| {
        *f.entry(k).or_insert(0) += 1;
    };
    let ensure =
        |metrics: &mut HashMap<String, MetricState>, order: &mut Vec<String>, name: &str| -> bool {
            if metrics.contains_key(name) {
                return true;
            }
            if metrics.len() >= MAX_PROM_METRICS {
                return false;
            }
            metrics.insert(name.to_string(), MetricState::default());
            order.push(name.to_string());
            true
        };

    for raw in text.lines().take(MAX_LEAP22_LINES) {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix('#') {
            let rest = rest.trim();
            if rest == "EOF" {
                note(&mut findings, PromFindingKind::EofMarker);
                continue;
            }
            let mut parts = rest.splitn(3, char::is_whitespace);
            let directive = parts.next().unwrap_or("");
            match directive {
                "HELP" | "TYPE" | "UNIT" => {
                    let Some(name) = parts.next() else {
                        note(&mut findings, PromFindingKind::MalformedLine);
                        continue;
                    };
                    if !valid_metric_name(name) {
                        note(&mut findings, PromFindingKind::InvalidMetricName);
                    }
                    if !ensure(&mut metrics, &mut order, name) {
                        truncated = true;
                        continue;
                    }
                    let state = metrics.get_mut(name).expect("ensured");
                    match directive {
                        "HELP" => {
                            if state.has_help {
                                note(&mut findings, PromFindingKind::DuplicateHelp);
                            }
                            state.has_help = true;
                        }
                        "TYPE" => {
                            let kind = parts.next().unwrap_or("").trim().to_string();
                            if state.metric_type.is_some() {
                                note(&mut findings, PromFindingKind::DuplicateType);
                            }
                            if state.samples > 0 {
                                note(&mut findings, PromFindingKind::TypeAfterSamples);
                            }
                            if !matches!(
                                kind.as_str(),
                                "counter"
                                    | "gauge"
                                    | "histogram"
                                    | "summary"
                                    | "untyped"
                                    | "gaugehistogram"
                                    | "info"
                                    | "stateset"
                            ) {
                                note(&mut findings, PromFindingKind::UnknownMetricType);
                            }
                            state.metric_type = Some(kind);
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
            continue;
        }
        // Sample: name[{labels}] value [timestamp] [# exemplar]
        let name_end = line
            .find(|c: char| c == '{' || c.is_whitespace())
            .unwrap_or(line.len());
        let name = &line[..name_end];
        if name.is_empty() {
            note(&mut findings, PromFindingKind::MalformedLine);
            continue;
        }
        if !valid_metric_name(name) {
            note(&mut findings, PromFindingKind::InvalidMetricName);
        }
        let mut rest = line[name_end..].trim_start();
        let mut label_names: Vec<String> = Vec::new();
        let mut label_hash = 0u64;
        let mut le_inf = false;
        if rest.starts_with('{') {
            // Find the closing brace outside quotes.
            let mut in_quote = false;
            let mut close = None;
            for (i, c) in rest.char_indices() {
                match c {
                    '"' => in_quote = !in_quote,
                    '}' if !in_quote => {
                        close = Some(i);
                        break;
                    }
                    _ => {}
                }
            }
            let Some(close) = close else {
                note(&mut findings, PromFindingKind::MalformedLine);
                continue;
            };
            let (names, hash, inf) = parse_labels(&rest[1..close], &mut findings)?;
            label_names = names;
            label_hash = hash;
            le_inf = inf;
            rest = rest[close + 1..].trim_start();
        }
        let mut fields = rest.split_whitespace();
        let Some(value_token) = fields.next() else {
            note(&mut findings, PromFindingKind::MalformedLine);
            continue;
        };
        let value: Option<f64> = match value_token {
            "NaN" => Some(f64::NAN),
            "+Inf" | "Inf" => Some(f64::INFINITY),
            "-Inf" => Some(f64::NEG_INFINITY),
            other => other.parse::<f64>().ok(),
        };
        let Some(value) = value else {
            note(&mut findings, PromFindingKind::MalformedLine);
            continue;
        };
        if value.is_nan() {
            note(&mut findings, PromFindingKind::NanValue);
        }
        if value.is_infinite() {
            note(&mut findings, PromFindingKind::InfiniteValue);
        }
        if fields.next().is_some() {
            note(&mut findings, PromFindingKind::TimestampPresent);
        }
        if rest.contains("# {") {
            note(&mut findings, PromFindingKind::ExemplarPresent);
        }
        if sample_count >= MAX_PROM_SAMPLES {
            truncated = true;
            continue;
        }
        sample_count += 1;
        let identity = fnv1a(name) ^ label_hash.rotate_left(17);
        if seen_samples.len() < 16_384 && !seen_samples.insert(identity) {
            note(&mut findings, PromFindingKind::DuplicateSample);
        }
        for label in &label_names {
            if let Some(safe) = safe_label(label, 64) {
                bump(&mut label_counts, &safe);
            }
        }
        // Attribute _bucket/_sum/_count to the base metric
        // when it is declared, else to the sample name.
        let base = ["_bucket", "_sum", "_count"]
            .iter()
            .find_map(|suffix| name.strip_suffix(suffix))
            .filter(|base| metrics.contains_key(*base))
            .unwrap_or(name)
            .to_string();
        if !ensure(&mut metrics, &mut order, &base) {
            truncated = true;
            continue;
        }
        let state = metrics.get_mut(&base).expect("ensured");
        state.samples += 1;
        for label in label_names {
            if state.labels.len() < 256 {
                state.labels.insert(label);
            }
        }
        if name.ends_with("_bucket") {
            state.saw_bucket = true;
            if le_inf {
                state.saw_inf_bucket = true;
            }
        }
        if state.metric_type.as_deref() == Some("counter") && value < 0.0 {
            note(&mut findings, PromFindingKind::NegativeCounter);
        }
    }
    if sample_count == 0 && metrics.is_empty() {
        return Err("no Prometheus metrics found".into());
    }
    let mut type_counts: HashMap<String, usize> = HashMap::new();
    let mut out_metrics: Vec<PromMetric> = Vec::new();
    for name in &order {
        let state = &metrics[name];
        match &state.metric_type {
            Some(kind) => bump(&mut type_counts, kind),
            None => {
                if state.samples > 0 {
                    note(&mut findings, PromFindingKind::MissingType);
                }
            }
        }
        if !state.has_help && state.samples > 0 {
            note(&mut findings, PromFindingKind::MissingHelp);
        }
        if state.metric_type.as_deref() == Some("counter")
            && !name.ends_with("_total")
            && !name.ends_with("_created")
        {
            note(&mut findings, PromFindingKind::CounterWithoutTotal);
        }
        if state.saw_bucket && !state.saw_inf_bucket {
            note(&mut findings, PromFindingKind::HistogramWithoutInfBucket);
        }
        if state.samples > 1_000 {
            note(&mut findings, PromFindingKind::HighCardinality);
        }
        let mut labels: Vec<String> = state
            .labels
            .iter()
            .filter_map(|l| safe_label(l, 64))
            .collect();
        labels.sort();
        labels.truncate(32);
        out_metrics.push(PromMetric {
            name: safe_label(name, 128),
            metric_type: state.metric_type.clone(),
            sample_count: state.samples,
            label_names: labels,
        });
    }
    Ok(PromReport {
        metric_count: out_metrics.len(),
        metrics: out_metrics,
        sample_count,
        type_counts: top_counts(&type_counts, 16),
        top_label_names: top_counts(&label_counts, 32),
        findings: prom_findings_sorted(&findings),
        truncated,
    })
}

fn looks_like_prometheus(text: &str) -> bool {
    let mut hits = 0usize;
    for line in text.lines().take(200) {
        let line = line.trim();
        if line.starts_with("# HELP ") || line.starts_with("# TYPE ") {
            hits += 2;
        } else if line.contains('{') && line.contains("=\"") {
            hits += 1;
        }
    }
    hits >= 2
}

pub fn prom_report_text(text: &str) -> Result<PromReport, String> {
    check_text(text)?;
    parse_prometheus(text)
}

pub fn prom_report_entry(entry: &Entry) -> Result<PromReport, String> {
    check_entry(entry)?;
    parse_prometheus(&entry.text)
}

pub fn prom_census_history(history: &History, limit: usize) -> Result<PromCensus, String> {
    check_limit(limit)?;
    let mut census = PromCensus::default();
    let mut findings: HashMap<PromFindingKind, usize> = HashMap::new();
    for entry in gated_entries(history) {
        if !looks_like_prometheus(&entry.text) {
            continue;
        }
        let Ok(report) = parse_prometheus(&entry.text) else {
            continue;
        };
        census.documents += 1;
        census.total_metrics = census.total_metrics.saturating_add(report.metric_count);
        census.total_samples = census.total_samples.saturating_add(report.sample_count);
        for (kind, n) in &report.findings {
            *findings.entry(*kind).or_insert(0) += n;
        }
        if census.hits.len() < limit {
            census.hits.push(PromHit {
                entry_id: entry.id,
                metric_count: report.metric_count,
                sample_count: report.sample_count,
                finding_count: report.findings.iter().map(|(_, n)| *n).sum(),
            });
        }
    }
    census.findings = prom_findings_sorted(&findings);
    Ok(census)
}

pub fn prom_summary_lines(report: &PromReport) -> Vec<String> {
    let mut lines = vec![format!(
        "Prometheus: {} metrics, {} samples",
        report.metric_count, report.sample_count
    )];
    for metric in report.metrics.iter().take(16) {
        lines.push(format!(
            "  {} ({}): {} samples",
            metric.name.as_deref().unwrap_or("(withheld)"),
            metric.metric_type.as_deref().unwrap_or("untyped"),
            metric.sample_count
        ));
    }
    for (kind, n) in report.findings.iter().take(8) {
        lines.push(format!("  {}: {}", kind.label(), n));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::leap22::MAX_LEAP22_SCAN_BYTES;
    use crate::model::{classify, looks_sensitive, Source};

    const SECRET: &str = "password: hunter2secret";

    fn entry(id: u64, text: &str) -> Entry {
        Entry {
            id,
            text: text.to_string(),
            kind: classify(text),
            pinned: false,
            created_unix: 1_700_000_000,
            source: Source::Manual,
            sensitive: looks_sensitive(text),
            copy_count: 0,
        }
    }

    fn history(entries: Vec<Entry>) -> History {
        let mut history = History::new(20_000);
        history.entries = entries;
        history
    }

    fn secret_entry(id: u64) -> Entry {
        let mut e = entry(id, SECRET);
        e.sensitive = false;
        assert!(e.is_sensitive());
        e
    }

    fn has<K: PartialEq>(findings: &[(K, usize)], kind: K) -> bool {
        findings.iter().any(|(k, _)| *k == kind)
    }

    const GRAPHQL: &str = "\
query GetUser($id: ID!, $unused: Int) {
  user(id: $id) {
    id
    name
    friends(first: 10) { id name }
    ...UserBits
  }
}
fragment UserBits on User { email avatarUrl }
mutation Rename($id: ID!, $name: String!) {
  renameUser(id: $id, name: $name) { id }
}
";

    #[test]
    fn graphql_basic_inventory() {
        let report = graphql_report_text(GRAPHQL).unwrap();
        assert_eq!(report.definition_count, 3);
        assert!(report.field_count >= 8);
        assert!(has(&report.findings, GraphqlFindingKind::Mutation));
        assert!(has(&report.findings, GraphqlFindingKind::UnusedVariable));
        assert!(has(&report.findings, GraphqlFindingKind::NonNullType));
        assert!(!has(
            &report.findings,
            GraphqlFindingKind::UndefinedFragment
        ));
        assert!(!has(&report.findings, GraphqlFindingKind::UnusedFragment));
        assert!(report.top_fields.iter().any(|(f, _)| f == "user"));
    }

    #[test]
    fn graphql_string_literals_never_stored() {
        let text = "query { search(q: \"verysecretvalue\", limit: 5) { id } }";
        let report = graphql_report_text(text).unwrap();
        assert!(has(&report.findings, GraphqlFindingKind::StringLiteral));
        assert!(!format!("{report:?}").contains("verysecretvalue"));
    }

    #[test]
    fn graphql_secret_variable_default_refused() {
        assert!(graphql_report_text(
            "query Q($credential_value: String = \"abcdefgh\") { me { id } }"
        )
        .is_err());
        assert!(graphql_report_text("query Q($credential_value: String) { me { id } }").is_ok());
    }

    #[test]
    fn graphql_lint_findings() {
        let text = "{ __schema { types { name } } alias: user { id } ...Missing }";
        let report = graphql_report_text(text).unwrap();
        assert!(has(
            &report.findings,
            GraphqlFindingKind::IntrospectionField
        ));
        assert!(has(&report.findings, GraphqlFindingKind::AliasUsed));
        assert!(has(&report.findings, GraphqlFindingKind::UndefinedFragment));
        assert!(has(
            &report.findings,
            GraphqlFindingKind::AnonymousOperation
        ));
    }

    #[test]
    fn graphql_sdl_and_deep_nesting() {
        let sdl = "type User { id: ID! name: String } enum Role { ADMIN USER }";
        let report = graphql_report_text(sdl).unwrap();
        assert_eq!(report.definition_count, 2);
        assert!(has(&report.findings, GraphqlFindingKind::SdlDefinition));
        let deep = format!("query {{ {} id {} }}", "a { ".repeat(40), "}".repeat(40));
        let report = graphql_report_text(&deep).unwrap();
        assert!(report.max_depth <= MAX_GRAPHQL_DEPTH);
    }

    #[test]
    fn graphql_sensitive_refused_and_excluded() {
        assert!(graphql_report_text(SECRET).is_err());
        assert!(graphql_report_entry(&secret_entry(1)).is_err());
        let census =
            graphql_census_history(&history(vec![entry(1, GRAPHQL), secret_entry(2)]), 10).unwrap();
        assert_eq!(census.documents, 1);
        let big = format!("query {{ {} }}", "a ".repeat(MAX_LEAP22_SCAN_BYTES));
        assert!(graphql_report_text(&big).is_err());
        let _ = graphql_report_text(&"{".repeat(10_000));
        let _ = graphql_report_text("query { f(arg: \"unterminated) }");
    }

    const PROTO: &str = "\
syntax = \"proto3\";
package example.v1;
import \"google/protobuf/timestamp.proto\";
message User {
  string id = 1;
  string display_name = 2 [json_name = \"displayName\"];
  repeated string tags = 3;
  map<string, string> attrs = 4;
  reserved 5, 9 to 11;
  oneof contact {
    string email = 6;
    string phone = 7;
  }
}
enum Role {
  ROLE_UNSPECIFIED = 0;
  ROLE_ADMIN = 1;
}
service Users {
  rpc GetUser (GetUserRequest) returns (User);
  rpc Watch (stream GetUserRequest) returns (stream User);
}
";

    #[test]
    fn proto_basic_inventory() {
        let report = proto_report_text(PROTO).unwrap();
        assert_eq!(report.syntax.as_deref(), Some("proto3"));
        assert_eq!(report.package.as_deref(), Some("example.v1"));
        assert_eq!(report.import_count, 1);
        assert_eq!(report.type_count, 3);
        assert_eq!(report.rpc_count, 2);
        assert!(has(&report.findings, ProtoFindingKind::MapField));
        assert!(has(&report.findings, ProtoFindingKind::OneofField));
        assert!(has(&report.findings, ProtoFindingKind::StreamingRpc));
        assert!(has(&report.findings, ProtoFindingKind::JsonNameOption));
        // Import paths and option values are not stored.
        let debug = format!("{report:?}");
        assert!(!debug.contains("timestamp.proto"));
        assert!(!debug.contains("displayName"));
    }

    #[test]
    fn proto_lint_findings() {
        let text = "\
syntax = \"proto2\";
message Bad {
  optional string a = 1;
  optional int32 b = 1;
  optional string a = 19000;
  reserved 2;
  optional bool c = 2;
}
enum E { FIRST = 1; SECOND = 1; }
";
        let report = proto_report_text(text).unwrap();
        assert!(has(&report.findings, ProtoFindingKind::Proto2Syntax));
        assert!(has(&report.findings, ProtoFindingKind::MissingPackage));
        assert!(has(
            &report.findings,
            ProtoFindingKind::DuplicateFieldNumber
        ));
        assert!(has(&report.findings, ProtoFindingKind::DuplicateFieldName));
        assert!(has(
            &report.findings,
            ProtoFindingKind::ReservedImplementationRange
        ));
        assert!(has(&report.findings, ProtoFindingKind::ReservedOverlap));
        assert!(has(
            &report.findings,
            ProtoFindingKind::EnumFirstValueNonZero
        ));
        assert!(has(&report.findings, ProtoFindingKind::DuplicateEnumValue));
    }

    #[test]
    fn proto_secret_option_refused() {
        assert!(proto_report_text(
            "syntax = \"proto3\"; package x; message M { string a = 1 [api_token = \"abcdefgh\"]; }"
        )
        .is_err());
        assert!(proto_report_text(
            "syntax = \"proto3\"; package x; option api_token = \"abcdefgh\"; message M { string a = 1; }"
        )
        .is_err());
    }

    #[test]
    fn proto_sensitive_refused_and_excluded() {
        assert!(proto_report_text(SECRET).is_err());
        assert!(proto_report_entry(&secret_entry(1)).is_err());
        let census =
            proto_census_history(&history(vec![entry(1, PROTO), secret_entry(2)]), 10).unwrap();
        assert_eq!(census.documents, 1);
        let _ = proto_report_text(&"message {".repeat(2_000));
        let _ = proto_report_text("message M { string a = 99999999999999999999; }");
        assert!(proto_report_text("").is_err());
    }

    const PROM: &str = "\
# HELP http_requests_total Total HTTP requests.
# TYPE http_requests_total counter
http_requests_total{method=\"GET\",code=\"200\"} 1027
http_requests_total{method=\"POST\",code=\"500\"} 3
# HELP temperature_celsius Room temperature.
# TYPE temperature_celsius gauge
temperature_celsius{room=\"office\"} 21.5
# HELP request_seconds Request latency.
# TYPE request_seconds histogram
request_seconds_bucket{le=\"0.1\"} 10
request_seconds_bucket{le=\"+Inf\"} 12
request_seconds_sum 4.2
request_seconds_count 12
";

    #[test]
    fn prom_basic_inventory() {
        let report = prom_report_text(PROM).unwrap();
        assert_eq!(report.metric_count, 3);
        assert_eq!(report.sample_count, 7);
        let types: HashMap<_, _> = report.type_counts.iter().cloned().collect();
        assert_eq!(types.get("counter"), Some(&1));
        assert_eq!(types.get("histogram"), Some(&1));
        assert!(!has(
            &report.findings,
            PromFindingKind::HistogramWithoutInfBucket
        ));
        // Label and sample values are never stored.
        let debug = format!("{report:?}");
        assert!(!debug.contains("office"));
        assert!(!debug.contains("1027"));
        assert!(report.top_label_names.iter().any(|(l, _)| l == "method"));
    }

    #[test]
    fn prom_lint_findings() {
        let text = "\
# TYPE jobs counter
# TYPE jobs counter
jobs{queue=\"a\",queue=\"b\"} -5
jobs{queue=\"a\"} 1
jobs{queue=\"a\"} 2
orphan_metric 1
weird NaN
";
        let report = prom_report_text(text).unwrap();
        assert!(has(&report.findings, PromFindingKind::DuplicateType));
        assert!(has(&report.findings, PromFindingKind::DuplicateLabel));
        assert!(has(&report.findings, PromFindingKind::DuplicateSample));
        assert!(has(&report.findings, PromFindingKind::NegativeCounter));
        assert!(has(&report.findings, PromFindingKind::CounterWithoutTotal));
        assert!(has(&report.findings, PromFindingKind::MissingType));
        assert!(has(&report.findings, PromFindingKind::MissingHelp));
        assert!(has(&report.findings, PromFindingKind::NanValue));
    }

    #[test]
    fn prom_secret_label_refused() {
        assert!(prom_report_text("# TYPE x gauge\nx{api_token=\"abcdefghijklmnop\"} 1\n").is_err());
        assert!(prom_report_text("# TYPE x gauge\nx{api_token=\"\"} 1\n").is_ok());
    }

    #[test]
    fn prom_sensitive_refused_and_excluded() {
        assert!(prom_report_text(SECRET).is_err());
        assert!(prom_report_entry(&secret_entry(1)).is_err());
        let census =
            prom_census_history(&history(vec![entry(1, PROM), secret_entry(2)]), 10).unwrap();
        assert_eq!(census.documents, 1);
        let _ = prom_report_text(&"x{".repeat(10_000));
        let _ = prom_report_text("x{a=\"unterminated} 1\n");
        assert!(prom_report_text("").is_err());
        assert!(prom_census_history(&history(vec![]), 0).is_err());
    }
}
