//! Incremental syntax tree (tree-sitter-shaped, language-generic).
//!
//! A lossless concrete syntax tree over generic code text: blocks,
//! parenthesised/bracketed groups, strings, char literals, comments,
//! identifiers, keywords, numbers, operators and trivia are nodes
//! whose children exactly partition their parent's byte range, so
//! concatenating the leaves reproduces the input byte for byte.
//! Mismatched or unclosed delimiters become `Error` nodes instead of
//! failing the parse.
//!
//! Incrementality: [`Tree::apply_edit`] reuses whole top-level
//! subtrees that lie entirely before the edit verbatim and subtrees
//! entirely after it with shifted ranges, re-parsing only the
//! damaged region between them. [`ReuseStats`] reports how much was
//! reused, which is what an editor needs to decide whether cached
//! highlights/folds keyed by node identity stay valid.
//!
//! Hostile-input caps: input size, nesting depth and node count are
//! bounded; all range arithmetic is checked; nothing panics on
//! arbitrary (valid UTF-8) text.

/// Largest input accepted by [`parse`].
pub const MAX_INPUT_BYTES: usize = 2_000_000;
/// Deepest delimiter nesting before the remainder is one error node.
pub const MAX_DEPTH: usize = 256;
/// Largest node count a tree may hold.
pub const MAX_NODES: usize = 500_000;
/// Largest s-expression rendering.
pub const MAX_SEXP_BYTES: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum NodeKind {
    Root,
    Block,
    ParenGroup,
    BracketGroup,
    StringLiteral,
    CharLiteral,
    LineComment,
    BlockComment,
    Identifier,
    Keyword,
    Number,
    Operator,
    Punctuation,
    Trivia,
    Error,
}

impl NodeKind {
    pub fn name(self) -> &'static str {
        match self {
            NodeKind::Root => "root",
            NodeKind::Block => "block",
            NodeKind::ParenGroup => "paren_group",
            NodeKind::BracketGroup => "bracket_group",
            NodeKind::StringLiteral => "string",
            NodeKind::CharLiteral => "char",
            NodeKind::LineComment => "line_comment",
            NodeKind::BlockComment => "block_comment",
            NodeKind::Identifier => "identifier",
            NodeKind::Keyword => "keyword",
            NodeKind::Number => "number",
            NodeKind::Operator => "operator",
            NodeKind::Punctuation => "punctuation",
            NodeKind::Trivia => "trivia",
            NodeKind::Error => "error",
        }
    }
    /// Named nodes are the ones queries/highlighting usually want;
    /// trivia and punctuation are anonymous.
    pub fn is_named(self) -> bool {
        !matches!(self, NodeKind::Trivia | NodeKind::Punctuation)
    }
    pub fn is_delimiter_group(self) -> bool {
        matches!(
            self,
            NodeKind::Block | NodeKind::ParenGroup | NodeKind::BracketGroup
        )
    }
}

const KEYWORDS: &[&str] = &[
    "fn",
    "let",
    "mut",
    "if",
    "else",
    "for",
    "while",
    "loop",
    "return",
    "break",
    "continue",
    "struct",
    "enum",
    "impl",
    "trait",
    "pub",
    "const",
    "static",
    "match",
    "in",
    "of",
    "class",
    "def",
    "import",
    "from",
    "as",
    "try",
    "catch",
    "throw",
    "new",
    "var",
    "function",
    "async",
    "await",
    "yield",
    "switch",
    "case",
    "default",
    "void",
    "int",
    "bool",
    "true",
    "false",
    "null",
    "nil",
    "none",
    "self",
    "this",
    "where",
    "when",
    "do",
    "then",
    "end",
    "module",
    "package",
    "type",
    "interface",
    "extends",
    "public",
    "private",
    "protected",
    "final",
];

pub struct Node {
    pub kind: NodeKind,
    pub start: usize,
    pub end: usize,
    pub children: Vec<Node>,
    /// True when this subtree contains an `Error` node.
    pub has_error: bool,
}

// Manual Clone/PartialEq/Debug/Drop: derived impls and the
// implicit drop recursed per nesting level, overflowing the
// stack on a forged deep pub-field tree. Clone/equality are
// exact and iterative; Debug keeps the derived format but
// truncates past a depth cap.
impl Clone for Node {
    fn clone(&self) -> Node {
        let mut stack: Vec<(&Node, bool)> = vec![(self, false)];
        let mut done: Vec<Node> = Vec::new();
        while let Some((node, visited)) = stack.pop() {
            if visited {
                let children = done.split_off(done.len() - node.children.len());
                done.push(Node {
                    kind: node.kind,
                    start: node.start,
                    end: node.end,
                    children,
                    has_error: node.has_error,
                });
            } else {
                stack.push((node, true));
                for child in node.children.iter().rev() {
                    stack.push((child, false));
                }
            }
        }
        done.pop()
            .unwrap_or_else(|| Node::leaf(NodeKind::Error, 0, 0))
    }
}

impl PartialEq for Node {
    fn eq(&self, other: &Node) -> bool {
        let mut stack: Vec<(&Node, &Node)> = vec![(self, other)];
        while let Some((a, b)) = stack.pop() {
            if a.kind != b.kind
                || a.start != b.start
                || a.end != b.end
                || a.has_error != b.has_error
                || a.children.len() != b.children.len()
            {
                return false;
            }
            stack.extend(a.children.iter().zip(b.children.iter()));
        }
        true
    }
}
impl Eq for Node {}

impl std::fmt::Debug for Node {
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
            return f.write_str("Node { … }");
        }
        f.debug_struct("Node")
            .field("kind", &self.kind)
            .field("start", &self.start)
            .field("end", &self.end)
            .field("children", &self.children)
            .field("has_error", &self.has_error)
            .finish()
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        // Drain children iteratively; each drained node is
        // childless by the time it drops, so its own drop is
        // shallow.
        let mut stack: Vec<Node> = std::mem::take(&mut self.children);
        while let Some(mut node) = stack.pop() {
            stack.append(&mut node.children);
        }
    }
}

impl Node {
    fn leaf(kind: NodeKind, start: usize, end: usize) -> Node {
        Node {
            kind,
            start,
            end,
            children: Vec::new(),
            has_error: kind == NodeKind::Error,
        }
    }
    pub fn len(&self) -> usize {
        self.end.saturating_sub(self.start)
    }
    pub fn is_empty(&self) -> bool {
        self.end <= self.start
    }
    pub fn is_leaf(&self) -> bool {
        self.children.is_empty()
    }
    pub fn contains(&self, byte: usize) -> bool {
        byte >= self.start && byte < self.end
    }
    /// Total nodes in this subtree (including self), capped.
    pub fn node_count(&self) -> usize {
        let mut total = 0usize;
        let mut stack: Vec<&Node> = vec![self];
        while let Some(n) = stack.pop() {
            total = total.saturating_add(1).min(MAX_NODES);
            for c in &n.children {
                stack.push(c);
            }
        }
        total
    }
    pub fn max_depth(&self) -> usize {
        let mut best = 0usize;
        let mut stack: Vec<(&Node, usize)> = vec![(self, 0)];
        while let Some((n, d)) = stack.pop() {
            best = best.max(d);
            for c in &n.children {
                stack.push((c, d.saturating_add(1)));
            }
        }
        best
    }
    fn shift(&mut self, delta: isize) {
        // Iterative: a forged (pub-field) tree may be arbitrarily
        // deep, and recursion would overflow the stack. Callers
        // validate first, so depth here is already capped; the
        // explicit stack keeps even an unvalidated shift safe.
        let adj = |v: usize| -> usize {
            if delta >= 0 {
                v.saturating_add(delta as usize)
            } else {
                v.saturating_sub(delta.unsigned_abs())
            }
        };
        let mut stack: Vec<&mut Node> = vec![self];
        while let Some(n) = stack.pop() {
            n.start = adj(n.start);
            n.end = adj(n.end);
            for c in &mut n.children {
                stack.push(c);
            }
        }
    }
    /// Verify children partition `[start, end)` with no gaps/overlaps.
    /// Iterative and depth/node-count capped, so a forged tree with
    /// pub-field children cannot overflow the stack or run unbounded.
    pub fn validate(&self) -> Result<(), String> {
        // Parser trees nest at most MAX_DEPTH groups plus leaves.
        const MAX_VALIDATE_DEPTH: usize = MAX_DEPTH + 16;
        let mut count = 0usize;
        let mut stack: Vec<(&Node, usize)> = vec![(self, 0)];
        while let Some((node, depth)) = stack.pop() {
            count += 1;
            if count > MAX_NODES {
                return Err("tree node count exceeds cap".to_string());
            }
            if depth > MAX_VALIDATE_DEPTH {
                return Err("tree depth exceeds cap".to_string());
            }
            if node.end < node.start {
                return Err(format!("node {}..{} inverted", node.start, node.end));
            }
            if node.end > MAX_INPUT_BYTES {
                return Err(format!(
                    "node {}..{} exceeds input cap",
                    node.start, node.end
                ));
            }
            let mut cursor = node.start;
            for c in &node.children {
                if c.start != cursor {
                    return Err(format!("gap/overlap at {} (expected {})", c.start, cursor));
                }
                if c.end < c.start || c.end > node.end {
                    return Err(format!(
                        "child {}..{} outside parent {}..{}",
                        c.start, c.end, node.start, node.end
                    ));
                }
                cursor = c.end;
                stack.push((c, depth + 1));
            }
            if !node.children.is_empty() && cursor != node.end {
                return Err(format!(
                    "children end at {cursor}, node ends at {}",
                    node.end
                ));
            }
        }
        Ok(())
    }
}

/// One text edit in old-text byte coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edit {
    pub start: usize,
    pub old_end: usize,
    pub new_end: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReuseStats {
    pub reused_nodes: usize,
    pub reused_bytes: usize,
    pub reparsed_bytes: usize,
    pub total_nodes: usize,
}

impl ReuseStats {
    pub fn reuse_ratio(&self) -> f64 {
        let total = self.reused_bytes.saturating_add(self.reparsed_bytes);
        if total == 0 {
            1.0
        } else {
            self.reused_bytes as f64 / total as f64
        }
    }
    pub fn summary(&self) -> String {
        format!(
            "reused {} node(s)/{} byte(s), reparsed {} byte(s) ({:.0}% reuse)",
            self.reused_nodes,
            self.reused_bytes,
            self.reparsed_bytes,
            self.reuse_ratio() * 100.0
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tree {
    pub root: Node,
    pub text_len: usize,
    pub version: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TreeStats {
    pub nodes: usize,
    pub leaves: usize,
    pub named: usize,
    pub errors: usize,
    pub max_depth: usize,
    pub blocks: usize,
    pub strings: usize,
    pub comments: usize,
    pub identifiers: usize,
    pub keywords: usize,
    pub text_len: usize,
}

impl TreeStats {
    pub fn summary(&self) -> String {
        format!(
            "{} node(s), depth {}, {} error(s), {} block(s), {} identifier(s)",
            self.nodes, self.max_depth, self.errors, self.blocks, self.identifiers
        )
    }
}

struct Parser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    nodes: usize,
}

impl<'a> Parser<'a> {
    fn ch(&self, at: usize) -> Option<char> {
        self.text.get(at..)?.chars().next()
    }
    fn bump(&mut self) -> bool {
        // Reserve headroom for the root, the error leaf a
        // failed bump produces, and closing punctuation of
        // enclosing groups, so the finished tree (root
        // included) never exceeds MAX_NODES (proof16:
        // group punctuation was never bumped and trees held
        // ~3x the cap).
        const LIMIT: usize = MAX_NODES - 2 * MAX_DEPTH - 2;
        if self.nodes >= LIMIT {
            return false;
        }
        self.nodes += 1;
        true
    }

    /// Parse a sequence until `close` (consumed by caller) or EOF.
    /// Returns nodes partitioning `[start, returned_pos)`.
    fn seq(&mut self, mut pos: usize, close: Option<u8>, depth: usize) -> (Vec<Node>, usize) {
        let mut out: Vec<Node> = Vec::new();
        while pos < self.bytes.len() {
            let b = self.bytes[pos];
            if Some(b) == close {
                break;
            }
            if !self.bump() {
                out.push(Node::leaf(NodeKind::Error, pos, self.bytes.len()));
                return (out, self.bytes.len());
            }
            let (node, next) = self.one(pos, depth);
            // Defensive: always make progress.
            let next = if next <= pos {
                pos.saturating_add(1).min(self.bytes.len())
            } else {
                next
            };
            out.push(node);
            pos = next;
        }
        (out, pos)
    }

    fn group(
        &mut self,
        pos: usize,
        kind: NodeKind,
        open: u8,
        close: u8,
        depth: usize,
    ) -> (Node, usize) {
        if depth >= MAX_DEPTH {
            // Consume to EOF as one error node rather than recursing.
            return (
                Node::leaf(NodeKind::Error, pos, self.bytes.len()),
                self.bytes.len(),
            );
        }
        self.bump(); // opening punctuation
        let mut children = vec![Node::leaf(NodeKind::Punctuation, pos, pos + 1)];
        let (inner, after) = self.seq(pos + 1, Some(close), depth + 1);
        children.extend(inner);
        let mut has_error = children.iter().any(|c| c.has_error);
        let end = if after < self.bytes.len() && self.bytes[after] == close {
            self.bump(); // closing punctuation
            children.push(Node::leaf(NodeKind::Punctuation, after, after + 1));
            after + 1
        } else {
            has_error = true;
            after
        };
        let _ = open;
        (
            Node {
                kind: if has_error && end == after && after >= self.bytes.len() {
                    kind
                } else {
                    kind
                },
                start: pos,
                end,
                children,
                has_error,
            },
            end,
        )
    }

    fn quoted(&mut self, pos: usize, quote: u8, kind: NodeKind) -> (Node, usize) {
        let mut i = pos + 1;
        let mut closed = false;
        while i < self.bytes.len() {
            match self.bytes[i] {
                b'\\' => {
                    i = i.saturating_add(2).min(self.bytes.len());
                }
                b'\n' if quote != b'`' => break,
                c if c == quote => {
                    i += 1;
                    closed = true;
                    break;
                }
                _ => {
                    let step = self.ch(i).map(|c| c.len_utf8()).unwrap_or(1);
                    i = i.saturating_add(step);
                }
            }
        }
        let mut node = Node::leaf(kind, pos, i);
        node.has_error = !closed;
        (node, i)
    }

    fn one(&mut self, pos: usize, depth: usize) -> (Node, usize) {
        let b = self.bytes[pos];
        let rest = &self.text[pos..];
        match b {
            b'{' => self.group(pos, NodeKind::Block, b'{', b'}', depth),
            b'(' => self.group(pos, NodeKind::ParenGroup, b'(', b')', depth),
            b'[' => self.group(pos, NodeKind::BracketGroup, b'[', b']', depth),
            b'}' | b')' | b']' => (Node::leaf(NodeKind::Error, pos, pos + 1), pos + 1),
            b'"' | b'`' => self.quoted(pos, b, NodeKind::StringLiteral),
            b'\'' => {
                // Char literal only when short and closed on the line;
                // otherwise an apostrophe in prose.
                let (node, end) = self.quoted(pos, b, NodeKind::CharLiteral);
                if !node.has_error && end - pos <= 12 {
                    (node, end)
                } else {
                    (Node::leaf(NodeKind::Punctuation, pos, pos + 1), pos + 1)
                }
            }
            b'/' if rest.starts_with("//") => {
                let end = rest.find('\n').map(|i| pos + i).unwrap_or(self.bytes.len());
                (Node::leaf(NodeKind::LineComment, pos, end), end)
            }
            b'/' if rest.starts_with("/*") => {
                // Nested block comments (Rust-style).
                let mut i = pos + 2;
                let mut nest = 1usize;
                // Compare bytes, never `&text[i..i + 2]`: slicing at
                // a byte offset inside a multi-byte char (e.g. the
                // 3-byte €) panics. Delimiter bytes cannot occur
                // inside a multi-byte UTF-8 sequence.
                while i + 1 < self.bytes.len() && nest > 0 {
                    if self.bytes[i] == b'/' && self.bytes[i + 1] == b'*' {
                        nest += 1;
                        i += 2;
                    } else if self.bytes[i] == b'*' && self.bytes[i + 1] == b'/' {
                        nest -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                if nest > 0 {
                    i = self.bytes.len();
                }
                let mut node = Node::leaf(NodeKind::BlockComment, pos, i);
                node.has_error = nest > 0;
                (node, i)
            }
            b'#' => {
                let end = rest.find('\n').map(|i| pos + i).unwrap_or(self.bytes.len());
                (Node::leaf(NodeKind::LineComment, pos, end), end)
            }
            _ if b.is_ascii_whitespace() => {
                let mut i = pos;
                while i < self.bytes.len() && self.bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                (Node::leaf(NodeKind::Trivia, pos, i), i)
            }
            _ if b.is_ascii_digit() => {
                let mut i = pos;
                while i < self.bytes.len()
                    && (self.bytes[i].is_ascii_alphanumeric()
                        || matches!(self.bytes[i], b'.' | b'_'))
                {
                    // Stop `1.foo` swallowing the dot when followed by ident.
                    if self.bytes[i] == b'.'
                        && self
                            .bytes
                            .get(i + 1)
                            .map(|c| c.is_ascii_alphabetic() || *c == b'_')
                            .unwrap_or(false)
                    {
                        break;
                    }
                    i += 1;
                }
                (Node::leaf(NodeKind::Number, pos, i), i)
            }
            _ => {
                if let Some(c) = self.ch(pos) {
                    if c.is_alphabetic() || c == '_' || c == '$' {
                        let mut i = pos;
                        while i < self.bytes.len() {
                            match self.ch(i) {
                                Some(d) if d.is_alphanumeric() || d == '_' || d == '$' => {
                                    i += d.len_utf8();
                                }
                                _ => break,
                            }
                        }
                        let word = &self.text[pos..i];
                        let kind = if KEYWORDS.contains(&word) {
                            NodeKind::Keyword
                        } else {
                            NodeKind::Identifier
                        };
                        return (Node::leaf(kind, pos, i), i);
                    }
                    if "+-*/%=<>!&|^~?:".contains(c) {
                        let mut i = pos;
                        while i < self.bytes.len()
                            && "+-*/%=<>!&|^~?:".contains(self.bytes[i] as char)
                        {
                            i += 1;
                        }
                        return (Node::leaf(NodeKind::Operator, pos, i), i);
                    }
                    let end = pos + c.len_utf8();
                    return (Node::leaf(NodeKind::Punctuation, pos, end), end);
                }
                (Node::leaf(NodeKind::Error, pos, pos + 1), pos + 1)
            }
        }
    }
}

/// Parse `text` into a lossless tree. Errors are nodes, not failures;
/// only oversized input is refused.
pub fn parse(text: &str) -> Result<Tree, String> {
    if text.len() > MAX_INPUT_BYTES {
        return Err(format!(
            "input {} byte(s) exceeds cap {MAX_INPUT_BYTES}",
            text.len()
        ));
    }
    let mut p = Parser {
        text,
        bytes: text.as_bytes(),
        nodes: 0,
    };
    let (children, _) = p.seq(0, None, 0);
    let has_error = children.iter().any(|c| c.has_error);
    Ok(Tree {
        root: Node {
            kind: NodeKind::Root,
            start: 0,
            end: text.len(),
            children,
            has_error,
        },
        text_len: text.len(),
        version: 1,
    })
}

impl Tree {
    pub fn stats(&self) -> TreeStats {
        let mut s = TreeStats {
            text_len: self.text_len,
            max_depth: self.root.max_depth(),
            ..Default::default()
        };
        let mut stack: Vec<&Node> = vec![&self.root];
        while let Some(n) = stack.pop() {
            s.nodes += 1;
            if n.is_leaf() {
                s.leaves += 1;
            }
            if n.kind.is_named() {
                s.named += 1;
            }
            match n.kind {
                NodeKind::Error => s.errors += 1,
                NodeKind::Block => s.blocks += 1,
                NodeKind::StringLiteral | NodeKind::CharLiteral => s.strings += 1,
                NodeKind::LineComment | NodeKind::BlockComment => s.comments += 1,
                NodeKind::Identifier => s.identifiers += 1,
                NodeKind::Keyword => s.keywords += 1,
                _ => {}
            }
            for c in &n.children {
                stack.push(c);
            }
        }
        s
    }

    /// Path of child indices from the root to the smallest node
    /// containing `byte` (empty path = root itself). `byte` at EOF
    /// resolves to the last leaf.
    pub fn path_at(&self, byte: usize) -> Vec<usize> {
        let byte = byte.min(self.text_len.saturating_sub(1));
        let mut path = Vec::new();
        let mut node = &self.root;
        // Depth-capped: a forged tree may nest unboundedly.
        while path.len() <= MAX_DEPTH + 16 {
            let idx = node
                .children
                .iter()
                .position(|c| c.contains(byte) || (byte == c.start && c.is_empty()));
            match idx {
                Some(i) => {
                    path.push(i);
                    node = &node.children[i];
                    if node.is_leaf() {
                        break;
                    }
                }
                None => break,
            }
        }
        path
    }

    pub fn node_at_path<'a>(&'a self, path: &[usize]) -> Option<&'a Node> {
        let mut node = &self.root;
        for &i in path {
            node = node.children.get(i)?;
        }
        Some(node)
    }

    /// Smallest node containing `byte`.
    pub fn node_at(&self, byte: usize) -> &Node {
        let path = self.path_at(byte);
        self.node_at_path(&path).unwrap_or(&self.root)
    }

    /// Ancestor chain (root first) for the node at `byte`.
    pub fn ancestors_at(&self, byte: usize) -> Vec<&Node> {
        let path = self.path_at(byte);
        let mut out = vec![&self.root];
        let mut node = &self.root;
        for &i in &path {
            if let Some(c) = node.children.get(i) {
                out.push(c);
                node = c;
            }
        }
        out
    }

    /// Nearest enclosing delimiter group at `byte`, if any.
    pub fn enclosing_group(&self, byte: usize) -> Option<&Node> {
        self.ancestors_at(byte)
            .into_iter()
            .rev()
            .find(|n| n.kind.is_delimiter_group())
    }

    /// Next/previous named sibling of the node at `path`.
    pub fn sibling(&self, path: &[usize], forward: bool) -> Option<Vec<usize>> {
        let (&last, parent_path) = path.split_last()?;
        let parent = self.node_at_path(parent_path)?;
        let mut i = last;
        loop {
            if forward {
                i = i.checked_add(1)?;
                if i >= parent.children.len() {
                    return None;
                }
            } else {
                i = i.checked_sub(1)?;
            }
            if parent.children.get(i)?.kind.is_named() {
                let mut p = parent_path.to_vec();
                p.push(i);
                return Some(p);
            }
        }
    }

    /// All nodes of `kind`, in document order (capped).
    pub fn find_all(&self, kind: NodeKind, cap: usize) -> Vec<&Node> {
        let cap = cap.min(MAX_NODES);
        let mut out = Vec::new();
        let mut stack: Vec<&Node> = vec![&self.root];
        // Iterative pre-order preserving order via reversed push.
        while let Some(n) = stack.pop() {
            if n.kind == kind && out.len() < cap {
                out.push(n);
            }
            for c in n.children.iter().rev() {
                stack.push(c);
            }
        }
        out
    }

    /// Leaf ranges in order; concatenating `text[range]` is lossless.
    pub fn leaves(&self) -> Vec<(NodeKind, usize, usize)> {
        let mut out = Vec::new();
        let mut stack: Vec<&Node> = vec![&self.root];
        while let Some(n) = stack.pop() {
            if n.is_leaf() && n.kind != NodeKind::Root {
                out.push((n.kind, n.start, n.end));
            }
            for c in n.children.iter().rev() {
                stack.push(c);
            }
        }
        out
    }

    pub fn is_lossless(&self, text: &str) -> bool {
        if text.len() != self.text_len {
            return false;
        }
        let mut rebuilt = String::with_capacity(text.len());
        for (_, s, e) in self.leaves() {
            match text.get(s..e) {
                Some(part) => rebuilt.push_str(part),
                None => return false,
            }
        }
        rebuilt == text
    }

    /// Tree-sitter-style s-expression, truncated at the byte cap.
    pub fn sexp(&self) -> String {
        fn render(node: &Node, out: &mut String, depth: usize) {
            if out.len() >= MAX_SEXP_BYTES || depth > MAX_DEPTH {
                return;
            }
            if node.is_leaf() {
                if node.kind.is_named() {
                    out.push('(');
                    out.push_str(node.kind.name());
                    out.push(')');
                }
                return;
            }
            out.push('(');
            out.push_str(node.kind.name());
            for c in &node.children {
                if c.kind.is_named() {
                    out.push(' ');
                    render(c, out, depth + 1);
                }
            }
            out.push(')');
        }
        let mut out = String::new();
        render(&self.root, &mut out, 0);
        if out.len() > MAX_SEXP_BYTES {
            out.truncate(MAX_SEXP_BYTES);
            out.push_str("…");
        }
        out
    }

    /// Incremental reparse after `edit` transformed the old text into
    /// `new_text`. Reuses untouched top-level subtrees.
    pub fn apply_edit(&self, edit: Edit, new_text: &str) -> Result<(Tree, ReuseStats), String> {
        if new_text.len() > MAX_INPUT_BYTES {
            return Err("new text exceeds cap".to_string());
        }
        if edit.start > edit.old_end || edit.old_end > self.text_len {
            return Err("edit range outside old text".to_string());
        }
        if edit.start > edit.new_end || edit.new_end > new_text.len() {
            return Err("edit range outside new text".to_string());
        }
        let expected = self
            .text_len
            .checked_sub(edit.old_end - edit.start)
            .and_then(|n| n.checked_add(edit.new_end - edit.start))
            .ok_or("edit arithmetic overflow")?;
        if expected != new_text.len() {
            return Err(format!(
                "edit implies {} byte(s), new text has {}",
                expected,
                new_text.len()
            ));
        }
        if !new_text.is_char_boundary(edit.start) || !new_text.is_char_boundary(edit.new_end) {
            return Err("edit range is not on char boundaries in new text".to_string());
        }
        // `Tree`/`Node` fields are pub, so `self` may be forged:
        // child offsets could lie outside the text, overlap, or nest
        // unboundedly, and slicing/cloning/shifting them could panic
        // or overflow. Validate partition, ranges and depth before
        // touching any child; a forged tree falls back to full parse.
        let forged = self.text_len > MAX_INPUT_BYTES
            || self.root.start != 0
            || self.root.end != self.text_len
            || self.root.validate().is_err();
        if forged {
            let tree = parse(new_text)?;
            let stats = ReuseStats {
                reused_nodes: 0,
                reused_bytes: 0,
                reparsed_bytes: new_text.len(),
                total_nodes: tree.root.node_count(),
            };
            return Ok((tree, stats));
        }
        let delta = new_text.len() as isize - self.text_len as isize;
        let mut children: Vec<Node> = Vec::new();
        let mut reused_nodes = 0usize;
        let mut reused_bytes = 0usize;
        let mut after: Vec<Node> = Vec::new();
        let mut damaged_start: Option<usize> = None;
        for child in &self.root.children {
            // A child touching the edit boundary is not reused:
            // deleting the separator in "a b" -> "ab" left two
            // identifier leaves where a full parse has one, and
            // losslessness could not detect the wrong shape
            // (proof14). Boundary neighbours reparse with the
            // damaged region; interior children still reuse.
            if child.end < edit.start {
                reused_nodes += child.node_count();
                reused_bytes += child.len();
                children.push(child.clone());
            } else if child.start > edit.old_end {
                let mut shifted = child.clone();
                shifted.shift(delta);
                reused_nodes += shifted.node_count();
                reused_bytes += shifted.len();
                after.push(shifted);
            } else if damaged_start.is_none() {
                damaged_start = Some(child.start.min(edit.start));
            }
        }
        let region_start = children.last().map(|c| c.end).unwrap_or(0);
        let region_end = after.first().map(|c| c.start).unwrap_or(new_text.len());
        let _ = damaged_start;
        if region_start > region_end
            || region_end > new_text.len()
            || !new_text.is_char_boundary(region_start)
            || !new_text.is_char_boundary(region_end)
        {
            // Child offsets from a forged/mismatched tree may land
            // inside a multi-byte char; slicing there would panic.
            // Fall back to a full parse rather than risk corruption.
            let tree = parse(new_text)?;
            let stats = ReuseStats {
                reused_nodes: 0,
                reused_bytes: 0,
                reparsed_bytes: new_text.len(),
                total_nodes: tree.root.node_count(),
            };
            return Ok((tree, stats));
        }
        // Reparse only the damaged region as a fragment. Offsets in
        // the fragment are relative; shift them into place.
        let fragment = &new_text[region_start..region_end];
        let mut frag_tree = parse(fragment)?;
        // An error node touching a reuse boundary means a
        // construct may span it (e.g. the edit opened an
        // unclosed block comment that a full parse would
        // extend over the reused suffix, or the reused
        // prefix ends inside one the edit closes).
        // Losslessness/partition checks cannot detect that,
        // so fall back to a full parse.
        let boundary_error = children.last().is_some_and(|c| c.has_error)
            || (!after.is_empty() && frag_tree.root.children.last().is_some_and(|c| c.has_error))
            || (region_start > 0 && frag_tree.root.children.first().is_some_and(|c| c.has_error));
        if boundary_error {
            let full = parse(new_text)?;
            let stats = ReuseStats {
                reused_nodes: 0,
                reused_bytes: 0,
                reparsed_bytes: new_text.len(),
                total_nodes: full.root.node_count(),
            };
            return Ok((full, stats));
        }
        for mut child in std::mem::take(&mut frag_tree.root.children) {
            child.shift(region_start as isize);
            children.push(child);
        }
        children.extend(after);
        let has_error = children.iter().any(|c| c.has_error);
        let tree = Tree {
            root: Node {
                kind: NodeKind::Root,
                start: 0,
                end: new_text.len(),
                children,
                has_error,
            },
            text_len: new_text.len(),
            version: self.version.saturating_add(1),
        };
        // A fragment parse can disagree with a full parse when the
        // edit opened/closed a construct spanning the boundary
        // (e.g. inserted `/*`). Verify losslessness + partition; on
        // any doubt, fall back to full parse with zero reuse.
        if tree.root.validate().is_err() || !tree.is_lossless(new_text) {
            let full = parse(new_text)?;
            let stats = ReuseStats {
                reused_nodes: 0,
                reused_bytes: 0,
                reparsed_bytes: new_text.len(),
                total_nodes: full.root.node_count(),
            };
            return Ok((full, stats));
        }
        let stats = ReuseStats {
            reused_nodes,
            reused_bytes,
            reparsed_bytes: region_end - region_start,
            total_nodes: tree.root.node_count(),
        };
        Ok((tree, stats))
    }
}

/// Convenience: node text, refusing out-of-range/non-boundary spans.
pub fn node_text<'a>(text: &'a str, node: &Node) -> Option<&'a str> {
    text.get(node.start..node.end)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str =
        "fn main() {\n    let s = \"hi {there}\"; // greet\n    if x > 1 { print(s); }\n}\n";

    #[test]
    fn lossless_and_valid() {
        let t = parse(SAMPLE).unwrap();
        assert!(t.is_lossless(SAMPLE));
        t.root.validate().unwrap();
        assert!(!t.root.has_error);
    }

    #[test]
    fn kinds_counted() {
        let t = parse(SAMPLE).unwrap();
        let s = t.stats();
        assert!(s.blocks >= 2);
        assert_eq!(s.strings, 1);
        assert_eq!(s.comments, 1);
        assert!(s.keywords >= 3);
        assert_eq!(s.errors, 0);
    }

    #[test]
    fn braces_inside_string_and_comment_ignored() {
        let t = parse("let a = \"}\"; // }\nlet b = 1;").unwrap();
        assert!(!t.root.has_error);
        assert_eq!(t.stats().blocks, 0);
    }

    #[test]
    fn unclosed_block_is_error_not_failure() {
        let t = parse("fn f() { let x = 1;").unwrap();
        assert!(t.root.has_error);
        assert!(t.is_lossless("fn f() { let x = 1;"));
    }

    #[test]
    fn stray_close_is_error_node() {
        let t = parse("a } b").unwrap();
        assert_eq!(t.stats().errors, 1);
        assert!(t.is_lossless("a } b"));
    }

    #[test]
    fn nested_block_comment() {
        let text = "/* outer /* inner */ still */ let x = 1;";
        let t = parse(text).unwrap();
        assert_eq!(t.stats().comments, 1);
        assert!(!t.root.has_error);
        assert!(t.is_lossless(text));
    }

    #[test]
    fn node_at_finds_identifier() {
        let t = parse(SAMPLE).unwrap();
        let at = SAMPLE.find("main").unwrap() + 1;
        assert_eq!(t.node_at(at).kind, NodeKind::Identifier);
        assert_eq!(node_text(SAMPLE, t.node_at(at)), Some("main"));
    }

    #[test]
    fn enclosing_group() {
        let t = parse(SAMPLE).unwrap();
        let at = SAMPLE.find("print").unwrap();
        let g = t.enclosing_group(at).unwrap();
        assert_eq!(g.kind, NodeKind::Block);
    }

    #[test]
    fn siblings_skip_trivia() {
        let t = parse("alpha beta gamma").unwrap();
        let path = t.path_at(0);
        let next = t.sibling(&path, true).unwrap();
        assert_eq!(t.node_at_path(&next).unwrap().start, 6);
        let prev = t.sibling(&next, false).unwrap();
        assert_eq!(prev, path);
        assert!(t.sibling(&path, false).is_none());
    }

    #[test]
    fn find_all_identifiers() {
        let t = parse("foo(bar, foo)").unwrap();
        assert_eq!(t.find_all(NodeKind::Identifier, 100).len(), 3);
        assert_eq!(t.find_all(NodeKind::Identifier, 2).len(), 2);
    }

    #[test]
    fn sexp_shape() {
        let t = parse("fn f() {}").unwrap();
        let s = t.sexp();
        assert!(s.starts_with("(root"));
        assert!(s.contains("(keyword)"));
        assert!(s.contains("(block)"));
    }

    #[test]
    fn incremental_reuse_before_and_after() {
        let old = "let a = 1;\nlet b = 2;\nlet c = 3;\n";
        let t = parse(old).unwrap();
        let new = "let a = 1;\nlet b = 22;\nlet c = 3;\n";
        let at = old.find("2;").unwrap();
        let (t2, stats) = t
            .apply_edit(
                Edit {
                    start: at,
                    old_end: at + 1,
                    new_end: at + 2,
                },
                new,
            )
            .unwrap();
        assert!(t2.is_lossless(new));
        t2.root.validate().unwrap();
        assert!(stats.reused_bytes > 0, "{}", stats.summary());
        assert!(stats.reuse_ratio() > 0.0);
        assert_eq!(t2.version, t.version + 1);
    }

    #[test]
    fn incremental_insert_at_start() {
        let old = "let a = 1;\n";
        let t = parse(old).unwrap();
        let new = "// hi\nlet a = 1;\n";
        let (t2, _) = t
            .apply_edit(
                Edit {
                    start: 0,
                    old_end: 0,
                    new_end: 6,
                },
                new,
            )
            .unwrap();
        assert!(t2.is_lossless(new));
        assert_eq!(t2.stats().comments, 1);
    }

    #[test]
    fn incremental_delete_all() {
        let old = "let a = 1;";
        let t = parse(old).unwrap();
        let (t2, _) = t
            .apply_edit(
                Edit {
                    start: 0,
                    old_end: old.len(),
                    new_end: 0,
                },
                "",
            )
            .unwrap();
        assert_eq!(t2.text_len, 0);
        assert!(t2.is_lossless(""));
    }

    #[test]
    fn edit_validation() {
        let t = parse("abc").unwrap();
        assert!(t
            .apply_edit(
                Edit {
                    start: 2,
                    old_end: 9,
                    new_end: 2
                },
                "ab"
            )
            .is_err());
        assert!(t
            .apply_edit(
                Edit {
                    start: 0,
                    old_end: 1,
                    new_end: 5
                },
                "xyz"
            )
            .is_err());
    }

    #[test]
    fn deep_nesting_capped_not_stack_overflow() {
        let text = "(".repeat(5000);
        let t = parse(&text).unwrap();
        assert!(t.root.has_error);
        assert!(t.is_lossless(&text));
        assert!(t.stats().max_depth <= MAX_DEPTH + 2);
    }

    #[test]
    fn unicode_identifiers_and_lossless() {
        let text = "let café = \"☕\"; let π = 3;";
        let t = parse(text).unwrap();
        assert!(t.is_lossless(text));
        assert!(t.stats().identifiers >= 2);
    }

    #[test]
    fn numbers_and_operators() {
        let t = parse("x = 1.5e3 + 0xFF; y = a.b;").unwrap();
        assert_eq!(t.find_all(NodeKind::Number, 10).len(), 2);
        assert!(!t.find_all(NodeKind::Operator, 10).is_empty());
    }

    #[test]
    fn char_literal_vs_apostrophe() {
        let t = parse("let c = 'x'; don't").unwrap();
        assert_eq!(t.find_all(NodeKind::CharLiteral, 10).len(), 1);
        assert!(t.is_lossless("let c = 'x'; don't"));
    }

    #[test]
    fn oversized_input_refused() {
        let big = "a".repeat(MAX_INPUT_BYTES + 1);
        assert!(parse(&big).is_err());
    }

    #[test]
    fn empty_input() {
        let t = parse("").unwrap();
        assert_eq!(t.stats().nodes, 1);
        assert!(t.is_lossless(""));
        assert_eq!(t.node_at(0).kind, NodeKind::Root);
    }

    #[test]
    fn block_comment_non_ascii_does_not_panic() {
        // Regression: `&text[i..i + 2]` panicked inside 3-byte chars.
        for text in ["/* é */ let x = 1;", "/* € */ let x = 1;", "/* 🎉 */ x"] {
            let t = parse(text).unwrap();
            assert_eq!(t.stats().comments, 1, "{text}");
            assert!(t.is_lossless(text), "{text}");
            t.root.validate().unwrap();
        }
    }

    #[test]
    fn forged_tree_apply_edit_falls_back_not_panics() {
        // Child range far outside the root/text (pub fields).
        let forged = Tree {
            root: Node {
                kind: NodeKind::Root,
                start: 0,
                end: 3,
                children: vec![Node::leaf(NodeKind::Identifier, 0, 100)],
                has_error: false,
            },
            text_len: 3,
            version: 1,
        };
        assert!(forged.root.validate().is_err());
        let (t, stats) = forged
            .apply_edit(
                Edit {
                    start: 3,
                    old_end: 3,
                    new_end: 4,
                },
                "abcx",
            )
            .unwrap();
        assert!(t.is_lossless("abcx"));
        assert_eq!(stats.reused_nodes, 0);

        // Partition-valid but child offsets split a multi-byte char.
        let split = Tree {
            root: Node {
                kind: NodeKind::Root,
                start: 0,
                end: 3,
                children: vec![
                    Node::leaf(NodeKind::Identifier, 0, 1),
                    Node::leaf(NodeKind::Identifier, 1, 3),
                ],
                has_error: false,
            },
            text_len: 3,
            version: 1,
        };
        let (t, _) = split
            .apply_edit(
                Edit {
                    start: 0,
                    old_end: 0,
                    new_end: 1,
                },
                "zéx",
            )
            .unwrap();
        assert!(t.is_lossless("zéx"));
        t.root.validate().unwrap();
    }

    #[test]
    fn forged_deep_tree_validate_capped() {
        // 1_000-deep forged nesting: validate must error iteratively,
        // not overflow the stack recursing.
        let mut node = Node::leaf(NodeKind::Identifier, 0, 1);
        for _ in 0..1_000 {
            node = Node {
                kind: NodeKind::Block,
                start: 0,
                end: 1,
                children: vec![node],
                has_error: false,
            };
        }
        assert!(node.validate().is_err());
        // Gap in partition is also rejected.
        let gap = Node {
            kind: NodeKind::Root,
            start: 0,
            end: 4,
            children: vec![Node::leaf(NodeKind::Identifier, 1, 4)],
            has_error: false,
        };
        assert!(gap.validate().is_err());
    }

    #[test]
    fn ancestors_chain() {
        let t = parse("a { b { c } }").unwrap();
        let chain = t.ancestors_at(8);
        assert_eq!(chain.first().unwrap().kind, NodeKind::Root);
        assert!(chain.iter().any(|n| n.kind == NodeKind::Block));
    }

    #[test]
    fn proof6_apply_edit_opened_comment_swallows_suffix() {
        // The fragment /*x is an unclosed comment; reusing
        // the suffix kept `c` as an identifier a full parse
        // does not produce.
        let old = "a b c";
        let t = parse(old).unwrap();
        let new = "a /*x c";
        let (t2, stats) = t
            .apply_edit(
                Edit {
                    start: 2,
                    old_end: 3,
                    new_end: 5,
                },
                new,
            )
            .unwrap();
        let full = parse(new).unwrap();
        let kinds = |t: &Tree| {
            t.root
                .children
                .iter()
                .map(|c| c.kind.name())
                .collect::<Vec<_>>()
        };
        assert_eq!(kinds(&t2), kinds(&full));
        assert_eq!(stats.reused_bytes, 0);
    }
    #[test]
    fn proof7_node_forged_depth_clone_eq_debug_drop() {
        // Derived Clone/Debug/PartialEq and the implicit Drop
        // recursed per level on a forged pub-field tree.
        let mut node = Node::leaf(NodeKind::Identifier, 0, 1);
        for _ in 0..50_000 {
            node = Node {
                kind: NodeKind::Block,
                start: 0,
                end: 1,
                children: vec![node],
                has_error: false,
            };
        }
        let cloned = node.clone();
        assert!(cloned == node);
        assert!(format!("{node:?}").len() < 100_000);
        drop(cloned);
        drop(node);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_apply_edit_boundary_tokens_merge() {
        let tree = parse("a b").unwrap();
        let (tree, _) = tree
            .apply_edit(
                Edit {
                    start: 1,
                    old_end: 2,
                    new_end: 1,
                },
                "ab",
            )
            .unwrap();
        assert_eq!(tree.leaves(), parse("ab").unwrap().leaves());
        // Deleting a separator between numbers merges too.
        let tree = parse("1 2").unwrap();
        let (tree, _) = tree
            .apply_edit(
                Edit {
                    start: 1,
                    old_end: 2,
                    new_end: 1,
                },
                "12",
            )
            .unwrap();
        assert_eq!(tree.leaves(), parse("12").unwrap().leaves());
    }
}
