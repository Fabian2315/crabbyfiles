//! Boolean/field query language over clipboard history
//! (Clipboard Leap-10).
//!
//! Earlier leaps search by substring (`History::search`),
//! ranked terms (`collections::ranked_search`) and explain a
//! flat query (`insights::explain_query`). None can express
//! "URLs from the agent, pinned or copied twice, but not
//! anything mentioning invoices, since Tuesday". This module
//! is that expression language: a bounded recursive-descent
//! parser (AND/OR/NOT, parentheses, quoted phrases, prefix
//! terms, field filters), an evaluator that scores and
//! explains each hit clause by clause, and a canonical
//! renderer so a saved query round-trips.
//!
//! Grammar (keywords case-insensitive, juxtaposition = AND):
//!
//! ```text
//! query   := or
//! or      := and (OR and)*
//! and     := unary ((AND)? unary)*
//! unary   := (NOT | '-') unary | primary
//! primary := '(' or ')' | clause
//! clause  := '"' phrase '"' | field ':' value | term ['*']
//! field   := kind | source | pinned | before | after
//!          | minlen | maxlen | minlines | copies
//! ```
//!
//! `before:`/`after:` take Unix seconds; `copies:` takes
//! `N`, `>=N` or `<=N`; lengths are in chars.
//!
//! Privacy: sensitive entries (effective sensitivity,
//! re-detected from the text) are never evaluated and never
//! counted in results, so a query cannot become an oracle
//! for whether a secret is in history. A query string that
//! itself looks sensitive is refused, because explanations
//! echo clause text and must not become a place a secret is
//! written down. Explanations only ever quote the caller's
//! own query, never entry text.

use crate::model::{looks_sensitive, Entry, EntryKind, History, Source};

/// Largest query string accepted, in bytes.
pub const MAX_QUERY_DSL_BYTES: usize = 4_096;
/// Leaf clauses in one query.
pub const MAX_QUERY_CLAUSES: usize = 64;
/// Parenthesis/NOT nesting depth.
pub const MAX_QUERY_DEPTH: usize = 16;
/// Bytes in one term or phrase.
pub const MAX_QUERY_TERM_BYTES: usize = 256;
/// Hits returned by one search (the rest are counted in
/// `truncated`, never silently dropped).
pub const MAX_QUERY_HITS: usize = 512;
/// Entries scanned by one search.
pub const MAX_QUERY_SCAN_ENTRIES: usize = 10_000;

/// A field filter value, already validated at parse time so
/// evaluation cannot fail.
#[derive(Clone, Debug, PartialEq)]
pub enum FieldFilter {
    Kind(EntryKind),
    Source(Source),
    Pinned(bool),
    /// created_unix < value.
    Before(i64),
    /// created_unix > value.
    After(i64),
    MinChars(usize),
    MaxChars(usize),
    MinLines(usize),
    CopiesExact(u32),
    CopiesAtLeast(u32),
    CopiesAtMost(u32),
}

impl FieldFilter {
    fn label(&self) -> String {
        match self {
            FieldFilter::Kind(k) => format!("kind:{}", k.label().to_lowercase()),
            FieldFilter::Source(s) => format!("source:{}", s.token()),
            FieldFilter::Pinned(p) => format!("pinned:{p}"),
            FieldFilter::Before(t) => format!("before:{t}"),
            FieldFilter::After(t) => format!("after:{t}"),
            FieldFilter::MinChars(n) => format!("minlen:{n}"),
            FieldFilter::MaxChars(n) => format!("maxlen:{n}"),
            FieldFilter::MinLines(n) => format!("minlines:{n}"),
            FieldFilter::CopiesExact(n) => format!("copies:{n}"),
            FieldFilter::CopiesAtLeast(n) => format!("copies:>={n}"),
            FieldFilter::CopiesAtMost(n) => format!("copies:<={n}"),
        }
    }

    fn matches(&self, entry: &Entry) -> bool {
        match self {
            FieldFilter::Kind(k) => entry.kind == *k,
            FieldFilter::Source(s) => entry.source == *s,
            FieldFilter::Pinned(p) => entry.pinned == *p,
            FieldFilter::Before(t) => entry.created_unix < *t,
            FieldFilter::After(t) => entry.created_unix > *t,
            FieldFilter::MinChars(n) => entry.char_count() >= *n,
            FieldFilter::MaxChars(n) => entry.char_count() <= *n,
            FieldFilter::MinLines(n) => entry.line_count() >= *n,
            FieldFilter::CopiesExact(n) => entry.copy_count == *n,
            FieldFilter::CopiesAtLeast(n) => entry.copy_count >= *n,
            FieldFilter::CopiesAtMost(n) => entry.copy_count <= *n,
        }
    }
}

/// One node of a parsed query.
#[derive(Clone, Debug, PartialEq)]
pub enum QueryNode {
    /// Case-insensitive substring term.
    Term(String),
    /// Case-insensitive word-prefix term (`term*`).
    Prefix(String),
    /// Case-insensitive exact phrase (quoted).
    Phrase(String),
    Field(FieldFilter),
    Not(Box<QueryNode>),
    And(Vec<QueryNode>),
    Or(Vec<QueryNode>),
}

impl QueryNode {
    /// Leaf clauses under this node. Iterative: fields are
    /// public, so a hand-built tree can be nested far past
    /// the parser depth cap, and counting it must not
    /// overflow the stack.
    pub fn clause_count(&self) -> usize {
        let mut count = 0usize;
        let mut stack: Vec<&QueryNode> = vec![self];
        while let Some(node) = stack.pop() {
            match node {
                QueryNode::Term(_)
                | QueryNode::Prefix(_)
                | QueryNode::Phrase(_)
                | QueryNode::Field(_) => count = count.saturating_add(1),
                QueryNode::Not(inner) => stack.push(inner),
                QueryNode::And(nodes) | QueryNode::Or(nodes) => stack.extend(nodes.iter()),
            }
        }
        count
    }

    /// Re-validate a (possibly hand-built) tree against
    /// the parser's rules: depth and clause caps, no empty
    /// clauses or empty AND/OR groups (an empty AND would
    /// match every entry), term byte cap, and no
    /// sensitive-looking clause text (explanations and the
    /// canonical rendering echo clause text). Iterative,
    /// so validating a hostile tree is itself safe.
    pub fn validate(&self) -> Result<(), String> {
        let mut clauses = 0usize;
        let mut stack: Vec<(&QueryNode, usize)> = vec![(self, 0)];
        while let Some((node, depth)) = stack.pop() {
            if depth > MAX_QUERY_DEPTH {
                return Err(format!("query nested deeper than {MAX_QUERY_DEPTH}"));
            }
            match node {
                QueryNode::Term(text) | QueryNode::Prefix(text) | QueryNode::Phrase(text) => {
                    // Representability: render() must
                    // reparse to the same tree, so a term
                    // carrying grammar (`a OR b`,
                    // `kind:url`, quotes, parens) or a
                    // phrase carrying a quote refuses
                    // validation instead of silently
                    // changing semantics when saved. A
                    // colon is grammar only when the
                    // parser would read it as a field
                    // filter (or refuse the field value):
                    // unknown `x:y` words are literal
                    // terms (`12:30`, URLs), so those
                    // validate and render as themselves.
                    // The check runs on the rendered word
                    // (prefixes gain their `*`), which is
                    // what the parser would see.
                    let representable = match node {
                        QueryNode::Phrase(_) => !text.contains('"') && !text.contains('\\'),
                        _ => {
                            let rendered = match node {
                                QueryNode::Prefix(_) => format!("{text}*"),
                                _ => text.clone(),
                            };
                            let colon_is_literal = match rendered.split_once(':') {
                                None => true,
                                Some((field, value)) => {
                                    matches!(parse_field(field, value), Ok(None))
                                }
                            };
                            !text.contains(char::is_whitespace)
                                && !text.contains(['"', '(', ')', '*'])
                                && !text.starts_with('-')
                                && colon_is_literal
                                && !matches!(
                                    text.to_ascii_uppercase().as_str(),
                                    "AND" | "OR" | "NOT"
                                )
                        }
                    };
                    if !representable {
                        return Err("query clause is not representable in the query grammar".into());
                    }
                    clauses += 1;
                    if clauses > MAX_QUERY_CLAUSES {
                        return Err(format!("query has more than {MAX_QUERY_CLAUSES} clauses"));
                    }
                    if text.trim().is_empty() {
                        return Err("query clause is empty".into());
                    }
                    if text.len() > MAX_QUERY_TERM_BYTES {
                        return Err(format!("query clause exceeds {MAX_QUERY_TERM_BYTES} bytes"));
                    }
                    if looks_sensitive(text) {
                        return Err("query looks sensitive; refusing to evaluate or echo it".into());
                    }
                }
                QueryNode::Field(field) => {
                    clauses += 1;
                    if clauses > MAX_QUERY_CLAUSES {
                        return Err(format!("query has more than {MAX_QUERY_CLAUSES} clauses"));
                    }
                    // Field values validate against the
                    // parser's ranges, so a hand-built tree
                    // cannot carry semantics the grammar
                    // forbids (and render() round-trips).
                    let in_range = match field {
                        FieldFilter::MinChars(n)
                        | FieldFilter::MaxChars(n)
                        | FieldFilter::MinLines(n) => (1..=10_000_000).contains(n),
                        _ => true,
                    };
                    if !in_range {
                        return Err("query field value out of range".into());
                    }
                }
                QueryNode::Not(inner) => stack.push((inner, depth + 1)),
                QueryNode::And(nodes) | QueryNode::Or(nodes) => {
                    if nodes.is_empty() {
                        return Err("query group is empty".into());
                    }
                    stack.extend(nodes.iter().map(|n| (n, depth + 1)));
                }
            }
        }
        Ok(())
    }

    /// Canonical rendering: explicit AND/OR, parentheses
    /// only where precedence needs them. Parsing the output
    /// yields an equal tree. An invalid hand-built tree
    /// (over-deep, empty, sensitive clause) renders as the
    /// empty string rather than recursing without bound
    /// or echoing a secret.
    pub fn render(&self) -> String {
        if self.validate().is_err() {
            return String::new();
        }
        match self {
            QueryNode::Term(t) => t.clone(),
            QueryNode::Prefix(t) => format!("{t}*"),
            QueryNode::Phrase(p) => format!("\"{p}\""),
            QueryNode::Field(f) => f.label(),
            QueryNode::Not(inner) => match **inner {
                QueryNode::And(_) | QueryNode::Or(_) => format!("NOT ({})", inner.render()),
                _ => format!("NOT {}", inner.render()),
            },
            QueryNode::And(nodes) => nodes
                .iter()
                .map(|n| match n {
                    QueryNode::Or(_) => format!("({})", n.render()),
                    _ => n.render(),
                })
                .collect::<Vec<_>>()
                .join(" AND "),
            QueryNode::Or(nodes) => nodes
                .iter()
                .map(QueryNode::render)
                .collect::<Vec<_>>()
                .join(" OR "),
        }
    }
}

// ---------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Word(String),
    Phrase(String),
    LParen,
    RParen,
}

fn tokenize(input: &str) -> Result<Vec<Token>, String> {
    let mut tokens = Vec::new();
    let mut chars = input.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            c if c.is_whitespace() => {}
            '(' => tokens.push(Token::LParen),
            ')' => tokens.push(Token::RParen),
            '"' => {
                let start = i + 1;
                let mut end = None;
                for (j, d) in chars.by_ref() {
                    if d == '"' {
                        end = Some(j);
                        break;
                    }
                }
                let Some(end) = end else {
                    return Err("unterminated quoted phrase".into());
                };
                let phrase = &input[start..end];
                if phrase.trim().is_empty() {
                    return Err("empty quoted phrase".into());
                }
                if phrase.len() > MAX_QUERY_TERM_BYTES {
                    return Err(format!(
                        "phrase is {} bytes; the limit is {MAX_QUERY_TERM_BYTES}",
                        phrase.len()
                    ));
                }
                tokens.push(Token::Phrase(phrase.to_string()));
            }
            _ => {
                let start = i;
                let mut end = input.len();
                while let Some(&(j, d)) = chars.peek() {
                    if d.is_whitespace() || d == '(' || d == ')' || d == '"' {
                        end = j;
                        break;
                    }
                    chars.next();
                }
                let word = &input[start..end];
                if word.len() > MAX_QUERY_TERM_BYTES {
                    return Err(format!(
                        "term is {} bytes; the limit is {MAX_QUERY_TERM_BYTES}",
                        word.len()
                    ));
                }
                tokens.push(Token::Word(word.to_string()));
            }
        }
        if tokens.len() > MAX_QUERY_CLAUSES * 4 {
            return Err("query has too many tokens".into());
        }
    }
    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    clauses: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn bump(&mut self) -> Option<Token> {
        let token = self.tokens.get(self.pos).cloned();
        if token.is_some() {
            self.pos += 1;
        }
        token
    }

    fn peek_keyword(&self, keyword: &str) -> bool {
        matches!(self.peek(), Some(Token::Word(w)) if w.eq_ignore_ascii_case(keyword))
    }

    fn parse_or(&mut self, depth: usize) -> Result<QueryNode, String> {
        let mut nodes = vec![self.parse_and(depth)?];
        while self.peek_keyword("or") {
            self.bump();
            nodes.push(self.parse_and(depth)?);
        }
        Ok(if nodes.len() == 1 {
            nodes.remove(0)
        } else {
            QueryNode::Or(nodes)
        })
    }

    fn parse_and(&mut self, depth: usize) -> Result<QueryNode, String> {
        let mut nodes = vec![self.parse_unary(depth)?];
        loop {
            if self.peek_keyword("and") {
                self.bump();
                nodes.push(self.parse_unary(depth)?);
            } else if matches!(self.peek(), Some(Token::Word(w)) if !w.eq_ignore_ascii_case("or"))
                || matches!(self.peek(), Some(Token::Phrase(_)) | Some(Token::LParen))
            {
                // Juxtaposition is AND.
                nodes.push(self.parse_unary(depth)?);
            } else {
                break;
            }
        }
        Ok(if nodes.len() == 1 {
            nodes.remove(0)
        } else {
            QueryNode::And(nodes)
        })
    }

    fn parse_unary(&mut self, depth: usize) -> Result<QueryNode, String> {
        if depth > MAX_QUERY_DEPTH {
            return Err(format!("query nests deeper than {MAX_QUERY_DEPTH}"));
        }
        if self.peek_keyword("not") {
            self.bump();
            return Ok(QueryNode::Not(Box::new(self.parse_unary(depth + 1)?)));
        }
        if let Some(Token::Word(w)) = self.peek() {
            if let Some(rest) = w.strip_prefix('-') {
                if rest.is_empty() {
                    return Err("'-' must be attached to a term, e.g. -invoice".into());
                }
                let rest = rest.to_string();
                self.bump();
                let node = self.clause_from_word(&rest)?;
                return Ok(QueryNode::Not(Box::new(node)));
            }
        }
        self.parse_primary(depth)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<QueryNode, String> {
        match self.bump() {
            Some(Token::LParen) => {
                let node = self.parse_or(depth + 1)?;
                if self.bump() != Some(Token::RParen) {
                    return Err("missing closing ')'".into());
                }
                Ok(node)
            }
            Some(Token::Phrase(phrase)) => {
                self.count_clause()?;
                Ok(QueryNode::Phrase(phrase))
            }
            Some(Token::Word(word)) => {
                if word.eq_ignore_ascii_case("and") || word.eq_ignore_ascii_case("or") {
                    return Err(format!("'{word}' has no left-hand side"));
                }
                self.clause_from_word(&word)
            }
            Some(Token::RParen) => Err("unexpected ')'".into()),
            None => Err("query ends unexpectedly".into()),
        }
    }

    fn count_clause(&mut self) -> Result<(), String> {
        self.clauses += 1;
        if self.clauses > MAX_QUERY_CLAUSES {
            return Err(format!("query has more than {MAX_QUERY_CLAUSES} clauses"));
        }
        Ok(())
    }

    fn clause_from_word(&mut self, word: &str) -> Result<QueryNode, String> {
        self.count_clause()?;
        if let Some((field, value)) = word.split_once(':') {
            if let Some(filter) = parse_field(field, value)? {
                return Ok(QueryNode::Field(filter));
            }
            // Unknown `x:y` is a literal term (URLs, times):
            // only known field names are filters.
        }
        if let Some(prefix) = word.strip_suffix('*') {
            if prefix.is_empty() {
                return Err("'*' must follow a term, e.g. inv*".into());
            }
            return Ok(QueryNode::Prefix(prefix.to_string()));
        }
        Ok(QueryNode::Term(word.to_string()))
    }
}

fn parse_field(field: &str, value: &str) -> Result<Option<FieldFilter>, String> {
    let lower = field.to_ascii_lowercase();
    let filter = match lower.as_str() {
        "kind" => {
            let kind = EntryKind::ALL
                .into_iter()
                .find(|k| k.label().eq_ignore_ascii_case(value))
                .ok_or_else(|| {
                    format!("unknown kind '{value}' (url, email, path, colour, number, code, text)")
                })?;
            FieldFilter::Kind(kind)
        }
        "source" => {
            let source = Source::from_token(&value.to_ascii_lowercase())
                .ok_or_else(|| format!("unknown source '{value}'"))?;
            FieldFilter::Source(source)
        }
        "pinned" => match value.to_ascii_lowercase().as_str() {
            "true" | "yes" | "1" => FieldFilter::Pinned(true),
            "false" | "no" | "0" => FieldFilter::Pinned(false),
            _ => return Err(format!("pinned: takes true/false, not '{value}'")),
        },
        "before" => FieldFilter::Before(parse_i64("before", value)?),
        "after" => FieldFilter::After(parse_i64("after", value)?),
        "minlen" => FieldFilter::MinChars(parse_usize("minlen", value)?),
        "maxlen" => FieldFilter::MaxChars(parse_usize("maxlen", value)?),
        "minlines" => FieldFilter::MinLines(parse_usize("minlines", value)?),
        "copies" => {
            if let Some(n) = value.strip_prefix(">=") {
                FieldFilter::CopiesAtLeast(parse_u32("copies", n)?)
            } else if let Some(n) = value.strip_prefix("<=") {
                FieldFilter::CopiesAtMost(parse_u32("copies", n)?)
            } else {
                FieldFilter::CopiesExact(parse_u32("copies", value)?)
            }
        }
        _ => return Ok(None),
    };
    Ok(Some(filter))
}

fn parse_i64(field: &str, value: &str) -> Result<i64, String> {
    value
        .parse::<i64>()
        .map_err(|_| format!("{field}: takes Unix seconds, not '{value}'"))
}

fn parse_usize(field: &str, value: &str) -> Result<usize, String> {
    let n: usize = value
        .parse()
        .map_err(|_| format!("{field}: takes a non-negative number, not '{value}'"))?;
    if n == 0 || n > 10_000_000 {
        return Err(format!("{field}: value {n} is out of range"));
    }
    Ok(n)
}

fn parse_u32(field: &str, value: &str) -> Result<u32, String> {
    value
        .parse::<u32>()
        .map_err(|_| format!("{field}: takes a non-negative number, not '{value}'"))
}

/// Parse a query string into a tree. Refuses oversized,
/// over-nested, over-claused and sensitive-looking input.
pub fn parse_query(input: &str) -> Result<QueryNode, String> {
    if input.len() > MAX_QUERY_DSL_BYTES {
        return Err(format!(
            "query is {} bytes; the limit is {MAX_QUERY_DSL_BYTES}",
            input.len()
        ));
    }
    if input.trim().is_empty() {
        return Err("query is empty".into());
    }
    if looks_sensitive(input) {
        return Err("query looks sensitive; refusing to evaluate or echo it".into());
    }
    let tokens = tokenize(input)?;
    let mut parser = Parser {
        tokens,
        pos: 0,
        clauses: 0,
    };
    let node = parser.parse_or(0)?;
    if parser.pos != parser.tokens.len() {
        return Err("trailing tokens after complete query".into());
    }
    Ok(node)
}

// ---------------------------------------------------------------------
// Evaluation
// ---------------------------------------------------------------------

/// One hit: the entry id, its score, and which of the
/// caller's clauses matched (query text only, never entry
/// text).
/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for QueryHit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueryHit")
            .field("id", &self.id)
            .field("score", &self.score)
            .field("matched_clauses", &self.matched_clauses.len())
            .field("pinned", &self.pinned)
            .field("created_unix", &self.created_unix)
            .finish()
    }
}

#[derive(Clone, PartialEq)]
pub struct QueryHit {
    pub id: u64,
    pub score: i64,
    pub matched_clauses: Vec<String>,
    pub pinned: bool,
    pub created_unix: i64,
}

/// Search outcome. Sensitive entries are excluded before
/// evaluation and are not counted anywhere in this struct:
/// `scanned` counts only entries actually evaluated.
/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for QueryReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueryReport")
            .field("canonical_query_bytes", &self.canonical_query.len())
            .field("hits", &self.hits.len())
            .field("scanned", &self.scanned)
            .field("truncated", &self.truncated)
            .finish()
    }
}

#[derive(Clone, PartialEq)]
pub struct QueryReport {
    pub canonical_query: String,
    pub hits: Vec<QueryHit>,
    pub scanned: usize,
    /// Hits beyond `MAX_QUERY_HITS` plus entries beyond
    /// the scan cap, counted not silently dropped.
    pub truncated: usize,
}

struct Eval {
    matched: bool,
    score: i64,
    clauses: Vec<String>,
}

fn word_prefix_match(haystack_lower: &str, prefix_lower: &str) -> bool {
    haystack_lower
        .split(|c: char| !c.is_alphanumeric())
        .any(|word| word.starts_with(prefix_lower))
}

fn evaluate(node: &QueryNode, entry: &Entry, text_lower: &str) -> Eval {
    match node {
        QueryNode::Term(term) => {
            let needle = term.to_lowercase();
            let matched = text_lower.contains(&needle);
            // A whole-word hit outranks a substring hit.
            let whole = matched
                && text_lower
                    .split(|c: char| !c.is_alphanumeric())
                    .any(|w| w == needle);
            Eval {
                matched,
                score: if whole {
                    10
                } else if matched {
                    5
                } else {
                    0
                },
                clauses: if matched {
                    vec![term.clone()]
                } else {
                    Vec::new()
                },
            }
        }
        QueryNode::Prefix(prefix) => {
            let matched = word_prefix_match(text_lower, &prefix.to_lowercase());
            Eval {
                matched,
                score: if matched { 7 } else { 0 },
                clauses: if matched {
                    vec![format!("{prefix}*")]
                } else {
                    Vec::new()
                },
            }
        }
        QueryNode::Phrase(phrase) => {
            let matched = text_lower.contains(&phrase.to_lowercase());
            Eval {
                matched,
                score: if matched { 15 } else { 0 },
                clauses: if matched {
                    vec![format!("\"{phrase}\"")]
                } else {
                    Vec::new()
                },
            }
        }
        QueryNode::Field(filter) => {
            let matched = filter.matches(entry);
            Eval {
                matched,
                score: if matched { 3 } else { 0 },
                clauses: if matched {
                    vec![filter.label()]
                } else {
                    Vec::new()
                },
            }
        }
        QueryNode::Not(inner) => {
            let inner = evaluate(inner, entry, text_lower);
            Eval {
                matched: !inner.matched,
                score: 0,
                clauses: Vec::new(),
            }
        }
        QueryNode::And(nodes) => {
            let mut score = 0i64;
            let mut clauses = Vec::new();
            for child in nodes {
                let eval = evaluate(child, entry, text_lower);
                if !eval.matched {
                    return Eval {
                        matched: false,
                        score: 0,
                        clauses: Vec::new(),
                    };
                }
                score = score.saturating_add(eval.score);
                clauses.extend(eval.clauses);
            }
            Eval {
                matched: true,
                score,
                clauses,
            }
        }
        QueryNode::Or(nodes) => {
            let mut score = 0i64;
            let mut clauses = Vec::new();
            let mut any = false;
            for child in nodes {
                let eval = evaluate(child, entry, text_lower);
                if eval.matched {
                    any = true;
                    score = score.saturating_add(eval.score);
                    clauses.extend(eval.clauses);
                }
            }
            Eval {
                matched: any,
                score,
                clauses,
            }
        }
    }
}

/// Evaluate a parsed query against one entry. Sensitive
/// entries are refused outright.
pub fn evaluate_entry(node: &QueryNode, entry: &Entry) -> Result<Option<QueryHit>, String> {
    node.validate()?;
    if entry.is_sensitive() {
        return Err("sensitive entry withheld from query evaluation".into());
    }
    let text_lower = entry.text.to_lowercase();
    let eval = evaluate(node, entry, &text_lower);
    if !eval.matched {
        return Ok(None);
    }
    Ok(Some(QueryHit {
        id: entry.id,
        // Pinned entries are the user's keepers; a small
        // boost, never enough to beat a phrase hit.
        score: eval.score + if entry.pinned { 2 } else { 0 },
        matched_clauses: eval.clauses,
        pinned: entry.pinned,
        created_unix: entry.created_unix,
    }))
}

/// Parse and run a query over history, best hits first
/// (score, then newest, then highest id for determinism).
pub fn search_history(history: &History, input: &str) -> Result<QueryReport, String> {
    let node = parse_query(input)?;
    search_history_parsed(history, &node)
}

/// Run an already-parsed query over history.
pub fn search_history_parsed(history: &History, node: &QueryNode) -> Result<QueryReport, String> {
    node.validate()?;
    let mut hits = Vec::new();
    let mut scanned = 0usize;
    // Byte budget charged before the sensitivity scan /
    // lowercasing: the entry-count cap alone let a
    // forged history scan megabytes per query.
    const MAX_QUERY_SCAN_BYTES: usize = 4 << 20;
    let mut charged = 0usize;
    let mut budget_truncated = 0usize;
    for (position, entry) in history
        .entries
        .iter()
        .take(MAX_QUERY_SCAN_ENTRIES)
        .enumerate()
    {
        if entry.sensitive {
            continue;
        }
        if entry.text.len() > crate::model::MAX_ENTRY_BYTES
            || charged.saturating_add(entry.text.len()) > MAX_QUERY_SCAN_BYTES
        {
            budget_truncated = MAX_QUERY_SCAN_ENTRIES.min(history.entries.len()) - position;
            break;
        }
        charged = charged.saturating_add(entry.text.len());
        if entry.is_sensitive() {
            continue;
        }
        scanned += 1;
        if let Some(hit) = evaluate_entry(node, entry)? {
            hits.push(hit);
        }
    }
    hits.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(b.created_unix.cmp(&a.created_unix))
            .then(b.id.cmp(&a.id))
    });
    // `truncated` counts both hits past the hit cap and
    // entries past the scan cap that were never evaluated,
    // so a partial scan never reads as a complete one.
    let unscanned = history.entries.len().saturating_sub(MAX_QUERY_SCAN_ENTRIES);
    let truncated = hits.len().saturating_sub(MAX_QUERY_HITS) + unscanned + budget_truncated;
    hits.truncate(MAX_QUERY_HITS);
    Ok(QueryReport {
        canonical_query: node.render(),
        hits,
        scanned,
        truncated,
    })
}

/// Static description of the language for help surfaces:
/// field names with one-line meanings. No user data.
pub fn query_help() -> Vec<(&'static str, &'static str)> {
    vec![
        (
            "term",
            "case-insensitive substring; whole-word hits score higher",
        ),
        ("term*", "word-prefix match"),
        ("\"a phrase\"", "exact phrase match"),
        (
            "a b",
            "both must match (AND); OR and NOT/- also work, with parentheses",
        ),
        (
            "kind:url",
            "kind filter: url, email, path, colour, number, code, text",
        ),
        (
            "source:agent",
            "source filter: captured, manual, agent, demo",
        ),
        ("pinned:true", "pinned filter"),
        (
            "after:1700000000",
            "created after Unix seconds (before: likewise)",
        ),
        ("minlen:10 / maxlen:99", "character-count bounds"),
        ("minlines:3", "at least this many lines"),
        ("copies:>=2", "copy-count filter (=, >=, <=)"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: u64, text: &str) -> Entry {
        Entry {
            id,
            text: text.to_string(),
            kind: crate::model::classify(text),
            pinned: false,
            created_unix: 1_700_000_000 + id as i64,
            source: Source::Manual,
            sensitive: false,
            copy_count: 0,
        }
    }

    fn history() -> History {
        let mut h = History::new(200);
        h.entries = vec![
            entry(1, "https://a.b/invoice"),
            entry(2, "quarterly invoice draft for review"),
            entry(3, "meeting notes about invoices and budgets"),
            entry(4, "https://a.b/about"),
        ];
        h.entries[3].pinned = true;
        h.entries[1].copy_count = 3;
        h
    }

    #[test]
    fn juxtaposition_is_and_and_phrase_scores_highest() {
        let report = search_history(&history(), "invoice draft").unwrap();
        assert_eq!(report.hits.len(), 1);
        assert_eq!(report.hits[0].id, 2);
        let phrase = search_history(&history(), "\"invoice draft\"").unwrap();
        assert_eq!(phrase.hits[0].score, 15);
    }

    #[test]
    fn or_not_and_parentheses() {
        let report = search_history(&history(), "(invoice OR about) AND NOT draft").unwrap();
        let ids: Vec<u64> = report.hits.iter().map(|h| h.id).collect();
        assert!(ids.contains(&1) && ids.contains(&4) && !ids.contains(&2));
        let minus = search_history(&history(), "invoice -draft").unwrap();
        assert!(minus.hits.iter().all(|h| h.id != 2));
    }

    #[test]
    fn field_filters_compose_with_terms() {
        let report = search_history(&history(), "kind:url invoice").unwrap();
        assert_eq!(report.hits.len(), 1);
        assert_eq!(report.hits[0].id, 1);
        let pinned = search_history(&history(), "pinned:true").unwrap();
        assert_eq!(pinned.hits[0].id, 4);
        let copies = search_history(&history(), "copies:>=2").unwrap();
        assert_eq!(copies.hits.len(), 1);
        let after = search_history(&history(), "after:1700000002").unwrap();
        assert_eq!(after.hits.len(), 2);
    }

    #[test]
    fn prefix_matches_word_starts_only() {
        let report = search_history(&history(), "inv*").unwrap();
        assert_eq!(report.hits.len(), 3);
        // "nvoice" is a substring but not a word prefix.
        let none = search_history(&history(), "nvoice*").unwrap();
        assert!(none.hits.is_empty());
    }

    #[test]
    fn unknown_field_is_literal_term() {
        // Times and URLs contain colons; they stay terms.
        let node = parse_query("12:30").unwrap();
        assert_eq!(node, QueryNode::Term("12:30".into()));
        assert!(parse_query("kind:bogus").is_err());
        assert!(parse_query("pinned:maybe").is_err());
    }

    #[test]
    fn canonical_render_round_trips() {
        for input in [
            "invoice draft",
            "(a OR b) AND NOT c",
            "kind:url inv* -draft",
            "\"exact phrase\" OR pinned:true",
            "NOT (a OR b)",
        ] {
            let node = parse_query(input).unwrap();
            let again = parse_query(&node.render()).unwrap();
            assert_eq!(node, again, "round-trip failed for {input}");
        }
    }

    #[test]
    fn hostile_queries_are_refused() {
        assert!(parse_query("").is_err());
        assert!(parse_query(&"x".repeat(MAX_QUERY_DSL_BYTES + 1)).is_err());
        assert!(parse_query(&"(".repeat(40)).is_err());
        assert!(parse_query("\"unterminated").is_err());
        assert!(parse_query("a AND").is_err());
        assert!(parse_query("OR a").is_err());
        assert!(parse_query("a)").is_err());
        let many = (0..MAX_QUERY_CLAUSES + 1)
            .map(|i| format!("t{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(parse_query(&many).is_err());
    }

    #[test]
    fn sensitive_entries_are_never_evaluated_or_counted() {
        let mut h = history();
        let mut secret = entry(9, "password: hunter2hunter2");
        secret.sensitive = false; // flag cleared; re-detection must catch it
        h.entries.push(secret);
        let report = search_history(&h, "hunter2hunter2 OR invoice").unwrap();
        assert!(report.hits.iter().all(|hit| hit.id != 9));
        assert_eq!(report.scanned, 4);
        let node = parse_query("invoice").unwrap();
        assert!(evaluate_entry(&node, &h.entries[4]).is_err());
    }

    #[test]
    fn explanations_quote_only_the_query() {
        let report = search_history(&history(), "kind:url invoice").unwrap();
        assert_eq!(
            report.hits[0].matched_clauses,
            vec!["kind:url".to_string(), "invoice".to_string()]
        );
    }
}
