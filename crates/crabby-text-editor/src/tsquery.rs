//! Tree-sitter-style structural queries (Leap-14): parse
//! S-expression patterns like
//! `(block (identifier) @name (#eq? @name "main"))` and match
//! them against the Leap-13 incremental syntax tree
//! (`syntax_tree`), producing named captures. This is the query
//! layer editors use for highlighting rules, text-object
//! definitions, and structural search/replace — here over our
//! own node kinds instead of a tree-sitter grammar.
//!
//! Supported syntax (subset, honestly):
//! - `(kind child-pattern...)` — node kind + child patterns
//!   matched against a subsequence of children (`.` anchor
//!   requires adjacency / first / last position).
//! - `"literal"` — anonymous node matched by exact source text.
//! - `(_)` wildcard node, `_` wildcard child.
//! - `[(a) (b) "lit"]` alternation.
//! - Quantifiers `?` `*` `+` after a child pattern.
//! - `@capture` after any pattern; captures collect node spans.
//! - Predicates: `(#eq? @a "text")`, `(#not-eq? ...)`,
//!   `(#match? @a "substring")` (substring, not regex — the NFA
//!   engine is a separate module), `(#any-of? @a "x" "y" ...)`.
//! - Multiple top-level patterns; `;` line comments.
//!
//! Matching is backtracking over child subsequences with caps
//! on pattern size, node count visited, matches, and captures,
//! so a hostile query against a hostile tree terminates.
//! Parse errors carry a byte offset; nothing panics.

use crate::syntax_tree::{Node, Tree};

/// Cap on query source bytes.
pub const MAX_QUERY_BYTES: usize = 65_536;
/// Cap on pattern nodes in one query.
pub const MAX_PATTERN_NODES: usize = 1_024;
/// Cap on matches returned.
pub const MAX_MATCHES: usize = 10_000;
/// Cap on captures per match.
pub const MAX_CAPTURES: usize = 256;
/// Cap on matcher steps (backtracking budget).
pub const MAX_STEPS: usize = 2_000_000;
/// Cap on pattern nesting depth.
pub const MAX_QUERY_DEPTH: usize = 64;

/// One child pattern with optional quantifier/capture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChildPattern {
    pub pattern: Pattern,
    pub quantifier: Quantifier,
    pub capture: Option<String>,
    /// `.` anchor before this child (adjacency / first-child).
    pub anchored_before: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quantifier {
    One,
    Optional,
    ZeroOrMore,
    OneOrMore,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pattern {
    /// `(kind children...)`; kind `None` = `(_)` wildcard.
    Node {
        kind: Option<String>,
        children: Vec<ChildPattern>,
        /// Trailing `.` anchor (last child must be last).
        anchored_end: bool,
    },
    /// `"literal"` anonymous node by exact text.
    Literal(String),
    /// `_` wildcard.
    Wildcard,
    /// `[...]` alternation.
    Alternation(Vec<Pattern>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Predicate {
    Eq {
        capture: String,
        text: String,
    },
    NotEq {
        capture: String,
        text: String,
    },
    /// Substring containment.
    Match {
        capture: String,
        needle: String,
    },
    AnyOf {
        capture: String,
        texts: Vec<String>,
    },
}

/// One top-level pattern with its predicates and root capture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryPattern {
    pub root: Pattern,
    pub capture: Option<String>,
    pub predicates: Vec<Predicate>,
}

/// A parsed query.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Query {
    pub patterns: Vec<QueryPattern>,
}

impl Query {
    /// Capture names used anywhere in the query, sorted/deduped.
    /// Iterative with depth/node caps: `Pattern`/`Query` fields
    /// are pub, so a hand-built tree can bypass the parser's
    /// caps and must not overflow the stack here.
    pub fn capture_names(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut visited = 0usize;
        for qp in self.patterns.iter().take(MAX_PATTERN_NODES) {
            if let Some(cap) = &qp.capture {
                if out.len() < MAX_PATTERN_NODES {
                    out.push(cap.clone());
                }
            }
            let mut stack: Vec<(&Pattern, usize)> = vec![(&qp.root, 0)];
            while let Some((p, depth)) = stack.pop() {
                visited += 1;
                if visited > MAX_PATTERN_NODES || depth > MAX_QUERY_DEPTH {
                    continue;
                }
                match p {
                    Pattern::Node { children, .. } => {
                        for c in children {
                            if let Some(cap) = &c.capture {
                                if out.len() < MAX_PATTERN_NODES {
                                    out.push(cap.clone());
                                }
                            }
                            stack.push((&c.pattern, depth + 1));
                        }
                    }
                    Pattern::Alternation(alts) => {
                        for a in alts {
                            stack.push((a, depth + 1));
                        }
                    }
                    Pattern::Literal(_) | Pattern::Wildcard => {}
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }
}

/// Parse error with byte offset into the query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryError {
    pub offset: usize,
    pub message: String,
}

struct Parser<'a> {
    src: &'a str,
    pos: usize,
    nodes: usize,
}

impl<'a> Parser<'a> {
    fn err(&self, message: &str) -> QueryError {
        QueryError {
            offset: self.pos,
            message: message.to_string(),
        }
    }
    fn peek(&self) -> Option<char> {
        self.src[self.pos..].chars().next()
    }
    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }
    fn skip_ws(&mut self) {
        loop {
            match self.peek() {
                Some(c) if c.is_whitespace() => {
                    self.pos += c.len_utf8();
                }
                Some(';') => {
                    while let Some(c) = self.peek() {
                        self.pos += c.len_utf8();
                        if c == '\n' {
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
    }
    fn expect(&mut self, want: char) -> Result<(), QueryError> {
        self.skip_ws();
        if self.bump() == Some(want) {
            Ok(())
        } else {
            Err(self.err(&format!("expected {want:?}")))
        }
    }
    fn ident(&mut self) -> Result<String, QueryError> {
        self.skip_ws();
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '!' | '?') {
                self.pos += c.len_utf8();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(self.err("expected identifier"));
        }
        Ok(self.src[start..self.pos].to_string())
    }
    fn string(&mut self) -> Result<String, QueryError> {
        self.expect('"')?;
        let mut out = String::new();
        loop {
            match self.bump() {
                None => return Err(self.err("unterminated string")),
                Some('"') => return Ok(out),
                Some('\\') => match self.bump() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some(c) => out.push(c),
                    None => return Err(self.err("unterminated escape")),
                },
                Some(c) => out.push(c),
            }
            if out.len() > MAX_QUERY_BYTES {
                return Err(self.err("string too long"));
            }
        }
    }
    fn capture(&mut self) -> Result<Option<String>, QueryError> {
        self.skip_ws();
        if self.peek() == Some('@') {
            self.bump();
            Ok(Some(self.ident()?))
        } else {
            Ok(None)
        }
    }
    fn quantifier(&mut self) -> Quantifier {
        // No whitespace allowed between pattern and quantifier in
        // tree-sitter; be lenient except it must be immediate-ish.
        match self.peek() {
            Some('?') => {
                self.bump();
                Quantifier::Optional
            }
            Some('*') => {
                self.bump();
                Quantifier::ZeroOrMore
            }
            Some('+') => {
                self.bump();
                Quantifier::OneOrMore
            }
            _ => Quantifier::One,
        }
    }

    fn pattern(&mut self, depth: usize) -> Result<Pattern, QueryError> {
        if depth > MAX_QUERY_DEPTH {
            return Err(self.err("pattern nested too deep"));
        }
        self.nodes += 1;
        if self.nodes > MAX_PATTERN_NODES {
            return Err(self.err("too many pattern nodes"));
        }
        self.skip_ws();
        match self.peek() {
            Some('(') => {
                self.bump();
                self.skip_ws();
                // Predicate form is handled by the caller at top
                // level / inside a node pattern's child list.
                let kind = if self.peek() == Some('_') {
                    self.bump();
                    None
                } else {
                    Some(self.ident()?)
                };
                let mut children = Vec::new();
                let mut anchored_end = false;
                loop {
                    self.skip_ws();
                    match self.peek() {
                        Some(')') => {
                            self.bump();
                            break;
                        }
                        None => return Err(self.err("unterminated node pattern")),
                        Some('.') => {
                            // Anchor: either before next child or
                            // trailing (last-child) anchor.
                            self.bump();
                            self.skip_ws();
                            if self.peek() == Some(')') {
                                anchored_end = true;
                                self.bump();
                                break;
                            }
                            let child = self.child_pattern(depth + 1, true)?;
                            children.push(child);
                        }
                        Some('#') => {
                            return Err(self.err("predicate only allowed at top pattern level"));
                        }
                        _ => {
                            let child = self.child_pattern(depth + 1, false)?;
                            children.push(child);
                        }
                    }
                }
                Ok(Pattern::Node {
                    kind,
                    children,
                    anchored_end,
                })
            }
            Some('[') => {
                self.bump();
                let mut alts = Vec::new();
                loop {
                    self.skip_ws();
                    match self.peek() {
                        Some(']') => {
                            self.bump();
                            break;
                        }
                        None => return Err(self.err("unterminated alternation")),
                        _ => alts.push(self.pattern(depth + 1)?),
                    }
                }
                if alts.is_empty() {
                    return Err(self.err("empty alternation"));
                }
                Ok(Pattern::Alternation(alts))
            }
            Some('"') => Ok(Pattern::Literal(self.string()?)),
            Some('_') => {
                self.bump();
                Ok(Pattern::Wildcard)
            }
            _ => Err(self.err("expected pattern")),
        }
    }

    fn child_pattern(
        &mut self,
        depth: usize,
        anchored_before: bool,
    ) -> Result<ChildPattern, QueryError> {
        let pattern = self.pattern(depth)?;
        let quantifier = self.quantifier();
        let capture = self.capture()?;
        Ok(ChildPattern {
            pattern,
            quantifier,
            capture,
            anchored_before,
        })
    }

    fn predicate(&mut self) -> Result<Predicate, QueryError> {
        // At '(' with '#' next.
        self.expect('(')?;
        self.expect('#')?;
        let name = self.ident()?;
        self.skip_ws();
        if self.bump() != Some('@') {
            return Err(self.err("predicate needs a @capture"));
        }
        let capture = self.ident()?;
        let mut texts = Vec::new();
        loop {
            self.skip_ws();
            match self.peek() {
                Some('"') => texts.push(self.string()?),
                Some(')') => {
                    self.bump();
                    break;
                }
                _ => return Err(self.err("predicate needs string arguments")),
            }
        }
        match (name.as_str(), texts.len()) {
            ("eq?", 1) => Ok(Predicate::Eq {
                capture,
                text: texts.pop().unwrap_or_default(),
            }),
            ("not-eq?", 1) => Ok(Predicate::NotEq {
                capture,
                text: texts.pop().unwrap_or_default(),
            }),
            ("match?", 1) => Ok(Predicate::Match {
                capture,
                needle: texts.pop().unwrap_or_default(),
            }),
            ("any-of?", n) if n >= 1 => Ok(Predicate::AnyOf { capture, texts }),
            _ => Err(self.err("unknown predicate or wrong arity")),
        }
    }
}

/// Parse a query. Empty query parses to zero patterns.
pub fn parse_query(src: &str) -> Result<Query, QueryError> {
    if src.len() > MAX_QUERY_BYTES {
        return Err(QueryError {
            offset: MAX_QUERY_BYTES,
            message: "query too large".to_string(),
        });
    }
    let mut p = Parser {
        src,
        pos: 0,
        nodes: 0,
    };
    let mut patterns = Vec::new();
    loop {
        p.skip_ws();
        if p.peek().is_none() {
            break;
        }
        // A top-level pattern may be wrapped: (pattern @cap
        // (#pred ...)) — tree-sitter grouping. Detect '(' then
        // a nested '(' / '[' / '"' / '_' start... but `(block
        // ...)` also starts with '('. Grouping is when the
        // second token starts a pattern rather than an ident:
        // peek past '(' + ws.
        let save = p.pos;
        let mut grouped = false;
        if p.peek() == Some('(') {
            let mut probe = Parser {
                src,
                pos: p.pos + 1,
                nodes: 0,
            };
            probe.skip_ws();
            grouped = matches!(probe.peek(), Some('(') | Some('[') | Some('"'));
        }
        let (root, capture, predicates) = if grouped {
            p.bump(); // '('
            let root = p.pattern(0)?;
            let capture = p.capture()?;
            let mut predicates = Vec::new();
            loop {
                p.skip_ws();
                match p.peek() {
                    Some(')') => {
                        p.bump();
                        break;
                    }
                    Some('(') => predicates.push(p.predicate()?),
                    _ => return Err(p.err("expected predicate or )")),
                }
            }
            (root, capture, predicates)
        } else {
            let _ = save;
            let root = p.pattern(0)?;
            let capture = p.capture()?;
            (root, capture, Vec::new())
        };
        patterns.push(QueryPattern {
            root,
            capture,
            predicates,
        });
        if patterns.len() > MAX_PATTERN_NODES {
            return Err(p.err("too many top-level patterns"));
        }
    }
    Ok(Query { patterns })
}

/// One captured node span.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capture {
    pub name: String,
    pub start: usize,
    pub end: usize,
    pub kind: &'static str,
}

/// One match: which top-level pattern, root span, captures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryMatch {
    pub pattern_index: usize,
    pub start: usize,
    pub end: usize,
    pub captures: Vec<Capture>,
}

/// Counts-only summary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueryReport {
    pub patterns: usize,
    pub matches: usize,
    pub captures: usize,
    pub truncated: bool,
}

impl QueryReport {
    pub fn summary(&self) -> String {
        format!(
            "{} patterns, {} matches, {} captures{}",
            self.patterns,
            self.matches,
            self.captures,
            if self.truncated { " (truncated)" } else { "" }
        )
    }
}

struct Matcher<'a> {
    text: &'a str,
    steps: usize,
    budget_exceeded: bool,
    /// Captures banned by predicate backtracking (proof25):
    /// a capture that itself violates a predicate can never
    /// be part of a satisfying assignment, so retrying with
    /// it banned enumerates the next assignment.
    banned: Vec<(String, usize, usize)>,
    /// A capture was dropped at the cap during this attempt.
    captures_dropped: bool,
    /// A successful match lost captures at the cap.
    captures_truncated: bool,
}

impl<'a> Matcher<'a> {
    fn node_text(&self, node: &Node) -> &'a str {
        self.text
            .get(node.start..node.end.min(self.text.len()))
            .unwrap_or("")
    }

    /// Does `pattern` match `node`, appending captures?
    /// On failure, captures are rolled back to entry length.
    /// `depth` is pattern nesting depth (not child count): pub
    /// `Pattern` fields let a hand-built tree bypass the
    /// parser's depth cap, so recursion is guarded here too —
    /// the step budget alone would let a deep alternation chain
    /// overflow the stack before it trips.
    fn matches(
        &mut self,
        pattern: &Pattern,
        node: &Node,
        caps: &mut Vec<Capture>,
        depth: usize,
    ) -> bool {
        self.steps += 1;
        if self.steps > MAX_STEPS {
            self.budget_exceeded = true;
            return false;
        }
        if depth > MAX_QUERY_DEPTH {
            return false;
        }
        let mark = caps.len();
        let ok = match pattern {
            Pattern::Wildcard => true,
            Pattern::Literal(lit) => self.node_text(node) == lit.as_str(),
            Pattern::Alternation(alts) => {
                let mut any = false;
                for alt in alts {
                    if self.matches(alt, node, caps, depth + 1) {
                        any = true;
                        break;
                    }
                    caps.truncate(mark);
                }
                any
            }
            Pattern::Node {
                kind,
                children,
                anchored_end,
            } => {
                let kind_ok = kind.as_ref().is_none_or(|k| k == node.kind.name());
                kind_ok
                    && self.match_children(
                        children,
                        &node.children,
                        0,
                        0,
                        *anchored_end,
                        caps,
                        depth,
                    )
            }
        };
        if !ok {
            caps.truncate(mark);
        }
        ok
    }

    /// Backtracking subsequence match of child patterns against
    /// node children, honouring quantifiers and `.` anchors.
    fn match_children(
        &mut self,
        pats: &[ChildPattern],
        kids: &[Node],
        pi: usize,
        ki: usize,
        anchored_end: bool,
        caps: &mut Vec<Capture>,
        depth: usize,
    ) -> bool {
        self.steps += 1;
        if self.steps > MAX_STEPS {
            self.budget_exceeded = true;
            return false;
        }
        // `pi` recursion depth is the child-pattern count; a
        // hand-built over-cap list must not overflow the stack.
        if pats.len() > MAX_PATTERN_NODES {
            return false;
        }
        // Anchors are relative to named children (proof16:
        // trailing anchor required the match to be the very
        // last kid, so `(block (identifier) .)` never
        // matched `{ foo }` — the `}` punctuation remained;
        // subsequent anchors likewise broke on commas).
        let anon = |node: &Node| {
            matches!(
                node.kind,
                crate::syntax_tree::NodeKind::Punctuation | crate::syntax_tree::NodeKind::Trivia
            )
        };
        if pi == pats.len() {
            return !anchored_end || kids[ki.min(kids.len())..].iter().all(anon);
        }
        let pat = &pats[pi];
        let start_ki = if pat.anchored_before {
            if pi == 0 && ki != 0 {
                return false;
            }
            let mut k = ki;
            while k < kids.len() && anon(&kids[k]) {
                k += 1;
            }
            k
        } else {
            ki
        };
        match pat.quantifier {
            Quantifier::One => {
                let mut k = start_ki;
                loop {
                    if k >= kids.len() {
                        return false;
                    }
                    let mark = caps.len();
                    if self.matches(&pat.pattern, &kids[k], caps, depth + 1) {
                        if let Some(cap) = &pat.capture {
                            if self.banned.iter().any(|(n, a, b)| {
                                n == cap && *a == kids[k].start && *b == kids[k].end
                            }) {
                                caps.truncate(mark);
                                if pat.anchored_before {
                                    return false;
                                }
                                k += 1;
                                continue;
                            }
                            if caps.len() < MAX_CAPTURES {
                                caps.push(Capture {
                                    name: cap.clone(),
                                    start: kids[k].start,
                                    end: kids[k].end,
                                    kind: kids[k].kind.name(),
                                });
                            } else {
                                self.captures_dropped = true;
                            }
                        }
                        if self.match_children(pats, kids, pi + 1, k + 1, anchored_end, caps, depth)
                        {
                            return true;
                        }
                        caps.truncate(mark);
                    }
                    if pat.anchored_before {
                        return false; // adjacency: no skipping
                    }
                    k += 1;
                }
            }
            Quantifier::Optional => {
                // `?` is a subsequence quantifier like
                // `*`/`+` (proof16: it only tried the
                // immediate kid, so it could not bind past
                // punctuation/trivia). Try each candidate
                // position, then skipping the optional.
                let mut k = start_ki;
                while k < kids.len() {
                    let mark = caps.len();
                    if self.matches(&pat.pattern, &kids[k], caps, depth + 1) {
                        if let Some(cap) = &pat.capture {
                            if self.banned.iter().any(|(n, a, b)| {
                                n == cap && *a == kids[k].start && *b == kids[k].end
                            }) {
                                caps.truncate(mark);
                                if pat.anchored_before {
                                    break;
                                }
                                k += 1;
                                continue;
                            }
                            if caps.len() < MAX_CAPTURES {
                                caps.push(Capture {
                                    name: cap.clone(),
                                    start: kids[k].start,
                                    end: kids[k].end,
                                    kind: kids[k].kind.name(),
                                });
                            } else {
                                self.captures_dropped = true;
                            }
                        }
                        if self.match_children(pats, kids, pi + 1, k + 1, anchored_end, caps, depth)
                        {
                            return true;
                        }
                        caps.truncate(mark);
                    }
                    if pat.anchored_before {
                        break;
                    }
                    k += 1;
                }
                self.match_children(pats, kids, pi + 1, ki, anchored_end, caps, depth)
            }
            Quantifier::ZeroOrMore | Quantifier::OneOrMore => {
                // Collect matching children as a subsequence
                // (skipping punctuation/trivia between reps,
                // unless anchored), then backtrack on count.
                let min = usize::from(pat.quantifier == Quantifier::OneOrMore);
                // Snapshot capture *lengths*, not capture
                // vectors: captures are append-only during a
                // match attempt, so the state after `count`
                // reps is a prefix of the full list. Cloning
                // the whole Vec (up to MAX_CAPTURES entries,
                // each with a String) per rep made a wide
                // `+`/`*` match quadratic in child count and
                // was not charged to the step budget.
                let mut positions: Vec<(usize, usize)> = vec![(start_ki, caps.len())];
                let mut k = start_ki;
                while k < kids.len() {
                    let mark = caps.len();
                    if self.matches(&pat.pattern, &kids[k], caps, depth + 1) {
                        if let Some(cap) = &pat.capture {
                            if self.banned.iter().any(|(n, a, b)| {
                                n == cap && *a == kids[k].start && *b == kids[k].end
                            }) {
                                caps.truncate(mark);
                                if pat.anchored_before {
                                    break;
                                }
                                k += 1;
                                continue;
                            }
                            if caps.len() < MAX_CAPTURES {
                                caps.push(Capture {
                                    name: cap.clone(),
                                    start: kids[k].start,
                                    end: kids[k].end,
                                    kind: kids[k].kind.name(),
                                });
                            } else {
                                self.captures_dropped = true;
                            }
                        }
                        k += 1;
                        positions.push((k, caps.len()));
                    } else {
                        caps.truncate(mark);
                        if pat.anchored_before {
                            break;
                        }
                        k += 1;
                    }
                }
                let full = caps.clone();
                for count in (min..positions.len()).rev() {
                    let (next_ki, snapshot_len) = positions[count];
                    caps.truncate(snapshot_len);
                    if self.match_children(pats, kids, pi + 1, next_ki, anchored_end, caps, depth) {
                        return true;
                    }
                    // Continuation attempts only append past
                    // the snapshot (or truncate to >= it), so
                    // the prefix up to the next, smaller
                    // snapshot is still intact in `caps`; if
                    // it was truncated below that, restore
                    // from the one full copy.
                    if caps.len() < positions[count.saturating_sub(1)].1 {
                        *caps = full.clone();
                    }
                }
                *caps = full;
                false
            }
        }
    }

    fn predicate_check(pred: &Predicate, t: &str) -> bool {
        match pred {
            Predicate::Eq { text, .. } => t == text.as_str(),
            Predicate::NotEq { text, .. } => t != text.as_str(),
            Predicate::Match { needle, .. } => t.contains(needle.as_str()),
            Predicate::AnyOf { texts, .. } => texts.iter().any(|x| x == t),
        }
    }

    fn predicate_name(pred: &Predicate) -> &str {
        match pred {
            Predicate::Eq { capture, .. }
            | Predicate::NotEq { capture, .. }
            | Predicate::Match { capture, .. }
            | Predicate::AnyOf { capture, .. } => capture,
        }
    }

    /// Charge predicate evaluation to the step budget
    /// (proof25: thousands of predicates per match were
    /// evaluated uncharged, with a boxed closure each).
    fn charge_predicates(&mut self, preds: &[Predicate], caps: &[Capture]) -> bool {
        self.steps = self
            .steps
            .saturating_add(preds.len().saturating_mul(caps.len().max(1)));
        if self.steps > MAX_STEPS {
            self.budget_exceeded = true;
            return false;
        }
        true
    }

    fn predicates_ok(&mut self, preds: &[Predicate], caps: &[Capture]) -> bool {
        if !self.charge_predicates(preds, caps) {
            return false;
        }
        if preds.len() > MAX_PATTERN_NODES {
            return false;
        }
        preds.iter().all(|pred| {
            let name = Self::predicate_name(pred);
            // Predicate holds if every capture with that name
            // satisfies it (and at least one exists).
            let mut any = false;
            for cap in caps.iter().filter(|c| c.name == name) {
                any = true;
                let t = self.text.get(cap.start..cap.end).unwrap_or("");
                if !Self::predicate_check(pred, t) {
                    return false;
                }
            }
            any
        })
    }

    /// First capture that itself violates a predicate, if
    /// any: banning it and retrying enumerates the next
    /// assignment (proof25 predicate backtracking).
    fn predicate_violator(
        &mut self,
        preds: &[Predicate],
        caps: &[Capture],
    ) -> Option<(String, usize, usize)> {
        if !self.charge_predicates(preds, caps) {
            return None;
        }
        for pred in preds {
            let name = Self::predicate_name(pred);
            for cap in caps.iter().filter(|c| c.name == name) {
                let t = self.text.get(cap.start..cap.end).unwrap_or("");
                if !Self::predicate_check(pred, t) {
                    return Some((cap.name.clone(), cap.start, cap.end));
                }
            }
        }
        None
    }
}

/// Run a parsed query over a syntax tree. Every node is tried
/// as a match root for every top-level pattern (pre-order).
pub fn run_query(query: &Query, tree: &Tree, text: &str) -> (Vec<QueryMatch>, QueryReport) {
    let mut matcher = Matcher {
        text,
        steps: 0,
        budget_exceeded: false,
        banned: Vec::new(),
        captures_dropped: false,
        captures_truncated: false,
    };
    let mut matches = Vec::new();
    // Iterative pre-order walk (hostile depth safe).
    let mut stack: Vec<&Node> = vec![&tree.root];
    let mut order: Vec<&Node> = Vec::new();
    while let Some(node) = stack.pop() {
        order.push(node);
        for child in node.children.iter().rev() {
            stack.push(child);
        }
    }
    'outer: for node in order {
        for (idx, qp) in query.patterns.iter().enumerate() {
            matcher.banned.clear();
            // Predicate backtracking (proof25): on predicate
            // failure, ban the violating capture and retry
            // for the next assignment instead of discarding
            // the root.
            let mut retries = 0usize;
            'retry: loop {
                let mut caps = Vec::new();
                matcher.captures_dropped = false;
                if matcher.matches(&qp.root, node, &mut caps, 0) {
                    if let Some(cap) = &qp.capture {
                        if caps.len() < MAX_CAPTURES {
                            caps.push(Capture {
                                name: cap.clone(),
                                start: node.start,
                                end: node.end,
                                kind: node.kind.name(),
                            });
                        } else {
                            matcher.captures_dropped = true;
                        }
                    }
                    // Captures past the cap were dropped silently
                    // and the report claimed completeness (proof13).
                    // Only a successful match still at the cap can
                    // have lost captures; backtracking to fewer
                    // reps restores a complete list.
                    if caps.len() >= MAX_CAPTURES && matcher.captures_dropped {
                        matcher.captures_truncated = true;
                    }
                    if !matcher.predicates_ok(&qp.predicates, &caps) {
                        retries += 1;
                        if retries <= MAX_MATCHES && !matcher.budget_exceeded {
                            if let Some(violator) =
                                matcher.predicate_violator(&qp.predicates, &caps)
                            {
                                if !matcher.banned.contains(&violator) {
                                    matcher.banned.push(violator);
                                    continue 'retry;
                                }
                            }
                        }
                        break 'retry;
                    }
                    matches.push(QueryMatch {
                        pattern_index: idx,
                        start: node.start,
                        end: node.end,
                        captures: caps,
                    });
                    if matches.len() >= MAX_MATCHES {
                        break 'outer;
                    }
                }
                break 'retry;
            }
            if matcher.budget_exceeded {
                break 'outer;
            }
        }
    }
    let report = QueryReport {
        patterns: query.patterns.len(),
        matches: matches.len(),
        captures: matches.iter().map(|m| m.captures.len()).sum(),
        truncated: matcher.budget_exceeded
            || matcher.captures_truncated
            || matches.len() >= MAX_MATCHES,
    };
    (matches, report)
}

/// Parse + run in one call; counts-only report for the agent
/// facade (query text itself is the caller's, never audited).
pub fn query_report(query_src: &str, tree: &Tree, text: &str) -> Result<QueryReport, String> {
    let query = parse_query(query_src)
        .map_err(|e| format!("query error at {}: {}", e.offset, e.message))?;
    Ok(run_query(&query, tree, text).1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax_tree::parse;

    fn run(q: &str, text: &str) -> Vec<QueryMatch> {
        let query = parse_query(q).unwrap();
        let tree = parse(text).unwrap();
        run_query(&query, &tree, text).0
    }

    #[test]
    fn parse_forms() {
        let q = parse_query("(identifier) @name").unwrap();
        assert_eq!(q.patterns.len(), 1);
        assert_eq!(q.capture_names(), vec!["name"]);
        let q = parse_query("; comment\n(block (identifier) @a (number)? @b) (string) @s").unwrap();
        assert_eq!(q.patterns.len(), 2);
        let q = parse_query("[(identifier) (keyword)] @x").unwrap();
        assert_eq!(q.patterns.len(), 1);
        assert!(parse_query("(block").is_err());
        assert!(parse_query("()").is_err());
        assert!(parse_query("[]").is_err());
        assert!(parse_query("(#bogus? @a \"x\")").is_err());
        assert!(parse_query(&"(".repeat(500)).is_err());
        assert_eq!(parse_query("").unwrap().patterns.len(), 0);
    }

    #[test]
    fn match_identifiers_and_captures() {
        let text = "let alpha = beta + 42;";
        let matches = run("(identifier) @name", text);
        let names: Vec<&str> = matches
            .iter()
            .map(|m| &text[m.captures[0].start..m.captures[0].end])
            .collect();
        assert!(names.contains(&"alpha"), "{names:?}");
        assert!(names.contains(&"beta"), "{names:?}");
    }

    #[test]
    fn child_subsequence_and_literal() {
        let text = "fn main() { let x = 1; }";
        let matches = run("(block (keyword) @kw)", text);
        assert_eq!(matches.len(), 1);
        assert_eq!(
            &text[matches[0].captures[0].start..matches[0].captures[0].end],
            "let"
        );
        // Literal anonymous node.
        let matches = run("(root \"fn\")", text);
        assert!(!matches.is_empty());
    }

    #[test]
    fn predicates_filter() {
        let text = "let main = 1; let other = 2;";
        let matches = run("((identifier) @name (#eq? @name \"main\"))", text);
        assert_eq!(matches.len(), 1);
        let matches = run(
            "((identifier) @name (#any-of? @name \"main\" \"other\"))",
            text,
        );
        assert_eq!(matches.len(), 2);
        let matches = run("((identifier) @name (#match? @name \"the\"))", text);
        assert_eq!(matches.len(), 1); // "other" contains "the"
    }

    #[test]
    fn quantifiers_and_anchors() {
        let text = "f(a, b, c)";
        let matches = run("(paren_group (identifier)+ @arg)", text);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].captures.len(), 3);
        // Anchored first child.
        let matches = run("(paren_group . (identifier) @first)", text);
        assert_eq!(matches.len(), 1);
        assert_eq!(
            &text[matches[0].captures[0].start..matches[0].captures[0].end],
            "a"
        );
    }

    #[test]
    fn hand_built_deep_pattern_is_guarded() {
        // Pub fields bypass parser depth/node caps: a deep
        // alternation chain and a deep node chain must neither
        // overflow the stack in capture_names nor in matching.
        let mut pat = Pattern::Wildcard;
        for _ in 0..2_000 {
            pat = Pattern::Alternation(vec![pat]);
        }
        let query = Query {
            patterns: vec![QueryPattern {
                root: pat,
                capture: Some("x".to_string()),
                predicates: Vec::new(),
            }],
        };
        assert_eq!(query.capture_names(), vec!["x"]);
        let text = "let x = 1;";
        let tree = parse(text).unwrap();
        let (matches, report) = run_query(&query, &tree, text);
        assert!(matches.is_empty(), "deep pattern matched: {report:?}");

        let mut pat = Pattern::Wildcard;
        for _ in 0..2_000 {
            pat = Pattern::Node {
                kind: None,
                children: vec![ChildPattern {
                    pattern: pat,
                    quantifier: Quantifier::One,
                    capture: Some("deep".to_string()),
                    anchored_before: false,
                }],
                anchored_end: false,
            };
        }
        let query = Query {
            patterns: vec![QueryPattern {
                root: pat,
                capture: None,
                predicates: Vec::new(),
            }],
        };
        // Names within the depth cap are still collected.
        assert_eq!(query.capture_names(), vec!["deep"]);
        let (matches, _) = run_query(&query, &tree, text);
        assert!(matches.is_empty());

        // A flat but over-cap child list is refused, not recursed.
        let wide = Pattern::Node {
            kind: None,
            children: (0..5_000)
                .map(|_| ChildPattern {
                    pattern: Pattern::Wildcard,
                    quantifier: Quantifier::Optional,
                    capture: None,
                    anchored_before: false,
                })
                .collect(),
            anchored_end: false,
        };
        let query = Query {
            patterns: vec![QueryPattern {
                root: wide,
                capture: None,
                predicates: Vec::new(),
            }],
        };
        let (matches, _) = run_query(&query, &tree, text);
        assert!(matches.is_empty());
    }

    #[test]
    fn wildcard_and_alternation() {
        let text = "let x = \"s\" + 1;";
        let matches = run("[(string) (number)] @lit", text);
        assert_eq!(matches.len(), 2);
        let matches = run("(_) @any", text);
        assert!(matches.len() > 3);
    }

    #[test]
    fn hostile_query_terminates() {
        let text = "(".repeat(200) + &"a ".repeat(200) + &")".repeat(200);
        let tree = parse(&text).unwrap();
        let query = parse_query("(root (_)* @x (_)* @y (_)* @z)").unwrap();
        let (_, report) = run_query(&query, &tree, &text);
        // Either matches or truncates; never hangs/panics.
        assert!(report.patterns == 1);
    }

    #[test]
    fn proof6_quantifier_wide_match_no_snapshot_clones() {
        // Each rep cloned the whole capture vector (up to
        // MAX_CAPTURES Strings): quadratic on a wide group.
        let text = format!("f({})", "a,".repeat(30_000));
        let matches = run("(paren_group (identifier)+ @arg)", &text);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].captures.len(), MAX_CAPTURES);
        // Backtracking to fewer reps still yields the right
        // captures for the following pattern.
        let text = "f(a, b, c)";
        let matches = run("(paren_group (identifier)+ @arg (identifier) @last)", text);
        assert_eq!(matches.len(), 1);
        let caps = &matches[0].captures;
        assert_eq!(caps.len(), 3);
        assert_eq!(&text[caps[2].start..caps[2].end], "c");
        assert_eq!(caps[2].name, "last");
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_capture_cap_sets_truncated() {
        let text = vec!["ident"; 300].join(" ");
        let tree = crate::syntax_tree::parse(&text).unwrap();
        let query = parse_query("(root (identifier)* @x)").unwrap();
        let (matches, report) = run_query(&query, &tree, &text);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].captures.len(), MAX_CAPTURES);
        assert!(report.truncated, "captures past cap dropped silently");
    }
}
