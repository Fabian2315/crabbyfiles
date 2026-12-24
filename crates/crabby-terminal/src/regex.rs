//! A small, safe regular-expression engine for find-in-scrollback
//! (Leap-2). No external dependency, and deliberately **not** a
//! backtracker: patterns compile to a Thompson NFA and run as a
//! Pike VM, so hostile patterns like `(a+)+$` finish in time
//! linear in the line length instead of hanging the find bar.
//! Matching is leftmost-first (Perl-like priority: alternation
//! order and greedy/lazy quantifiers decide between matches at
//! the same start), over cell (char) columns like `search.rs`.
//!
//! Supported: literals, `.`, character classes (`[a-z]`, `[^…]`,
//! nested `[:alpha:]`-style POSIX classes), escapes (`\d \D \w
//! \W \s \S`, `\b \B`, `\A \z`, `\n \r \t \f \v \0`, `\xHH`,
//! `\u{…}`, escaped punctuation), anchors `^ $`, alternation,
//! groups `(…)` / `(?:…)`, inline case flags `(?i)`, `(?-i)`,
//! `(?i:…)`, and quantifiers `* + ? {m} {m,} {m,n}` with lazy
//! `?` suffixes.
//!
//! Honestly refused with a positioned error instead of silently
//! mis-matching: backreferences (`\1`), look-around (`(?=…)`,
//! `(?!…)`, `(?<…)`), named groups, possessive quantifiers
//! (`a*+`), and unknown letter escapes. Bounds: pattern length,
//! nesting depth, repeat counts and compiled size are capped
//! (see the `MAX_*` constants) so a pasted pattern cannot turn
//! into unbounded work on every output refresh.

use std::fmt;

/// Longest pattern accepted, in chars. The find field is a
/// one-line search box, not a program editor.
pub const MAX_PATTERN_CHARS: usize = 512;
/// Largest `{m,n}` bound accepted.
pub const MAX_REPEAT: usize = 1000;
/// Compiled-program cap; counted repeats expand, so this also
/// bounds expansion blow-up like `(a{1000}){1000}`.
pub const MAX_INSTRUCTIONS: usize = 4096;
/// Group nesting cap (parser recursion guard).
pub const MAX_DEPTH: usize = 64;

/// A pattern that cannot compile, with the char position in the
/// pattern where the problem sits, so the find bar can say what
/// is wrong instead of just showing "no results".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegexError {
    pub message: String,
    pub position: usize,
}

impl fmt::Display for RegexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (at pattern character {})",
            self.message,
            self.position + 1
        )
    }
}

impl std::error::Error for RegexError {}

fn err(message: impl Into<String>, position: usize) -> RegexError {
    RegexError {
        message: message.into(),
        position,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClassKind {
    Digit,
    Word,
    Space,
    Alpha,
    Alnum,
    Upper,
    Lower,
    Punct,
    XDigit,
    Cntrl,
    Print,
    Graph,
    Blank,
}

impl ClassKind {
    fn matches(self, c: char) -> bool {
        match self {
            ClassKind::Digit => c.is_numeric(),
            ClassKind::Word => c.is_alphanumeric() || c == '_',
            ClassKind::Space => c.is_whitespace(),
            ClassKind::Alpha => c.is_alphabetic(),
            ClassKind::Alnum => c.is_alphanumeric(),
            ClassKind::Upper => c.is_uppercase(),
            ClassKind::Lower => c.is_lowercase(),
            ClassKind::Punct => c.is_ascii_punctuation(),
            ClassKind::XDigit => c.is_ascii_hexdigit(),
            ClassKind::Cntrl => c.is_control(),
            ClassKind::Print => !c.is_control(),
            ClassKind::Graph => !c.is_control() && !c.is_whitespace(),
            ClassKind::Blank => c == ' ' || c == '\t',
        }
    }
    fn posix(name: &str) -> Option<ClassKind> {
        Some(match name {
            "digit" => ClassKind::Digit,
            "word" => ClassKind::Word,
            "space" => ClassKind::Space,
            "alpha" => ClassKind::Alpha,
            "alnum" => ClassKind::Alnum,
            "upper" => ClassKind::Upper,
            "lower" => ClassKind::Lower,
            "punct" => ClassKind::Punct,
            "xdigit" => ClassKind::XDigit,
            "cntrl" => ClassKind::Cntrl,
            "print" => ClassKind::Print,
            "graph" => ClassKind::Graph,
            "blank" => ClassKind::Blank,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, Default)]
struct ClassData {
    negated: bool,
    ranges: Vec<(char, char)>,
    /// (kind, positive): `\d` is (Digit, true), `\D` inside a
    /// class is (Digit, false).
    kinds: Vec<(ClassKind, bool)>,
    insensitive: bool,
}

impl ClassData {
    fn single_kind(kind: ClassKind, positive: bool, insensitive: bool) -> Self {
        ClassData {
            negated: false,
            ranges: Vec::new(),
            kinds: vec![(kind, positive)],
            insensitive,
        }
    }
    fn matches(&self, c: char) -> bool {
        // Case-insensitive classes test the char and its case
        // variants against the ranges (`[a]` matches `A`); kind
        // predicates like \d are case-free already.
        let mut variants = vec![c];
        if self.insensitive {
            variants.extend(c.to_lowercase());
            variants.extend(c.to_uppercase());
        }
        let inside = variants
            .iter()
            .any(|&v| self.ranges.iter().any(|&(lo, hi)| lo <= v && v <= hi))
            || self
                .kinds
                .iter()
                .any(|&(kind, positive)| kind.matches(c) == positive);
        inside != self.negated
    }
}

#[derive(Clone, Debug)]
enum Predicate {
    Literal(char, bool), // char, case-insensitive
    Any,
    Class(ClassData),
}

impl Predicate {
    fn matches(&self, c: char) -> bool {
        match self {
            Predicate::Literal(want, false) => c == *want,
            Predicate::Literal(want, true) => {
                // Full lowercase comparison so e.g. 'K' matches
                // the Kelvin sign's fold the way plain find's
                // folding does; expansions compare as sequences.
                c.to_lowercase().eq(want.to_lowercase())
            }
            Predicate::Any => c != '\n',
            Predicate::Class(data) => data.matches(c),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Assert {
    StartOfLine,
    EndOfLine,
    WordBoundary(bool), // true = \b, false = \B
}

#[derive(Clone, Debug)]
enum Node {
    Empty,
    Pred(Predicate),
    Assert(Assert),
    Concat(Vec<Node>),
    Alt(Vec<Node>),
    Repeat {
        node: Box<Node>,
        min: usize,
        max: Option<usize>,
        greedy: bool,
    },
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
    insensitive: bool,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn peek_at(&self, offset: usize) -> Option<char> {
        self.chars.get(self.pos + offset).copied()
    }
    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }
    fn eat(&mut self, want: char) -> bool {
        if self.peek() == Some(want) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_alt(&mut self) -> Result<Node, RegexError> {
        let mut branches = vec![self.parse_concat()?];
        while self.eat('|') {
            branches.push(self.parse_concat()?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap())
        } else {
            Ok(Node::Alt(branches))
        }
    }

    fn parse_concat(&mut self) -> Result<Node, RegexError> {
        let mut nodes = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            if let Some(node) = self.parse_repeat()? {
                nodes.push(node);
            }
        }
        match nodes.len() {
            0 => Ok(Node::Empty),
            1 => Ok(nodes.pop().unwrap()),
            _ => Ok(Node::Concat(nodes)),
        }
    }

    /// One atom plus its quantifier, if any. `None` for a bare
    /// inline-flag directive `(?i)`, which emits no node.
    fn parse_repeat(&mut self) -> Result<Option<Node>, RegexError> {
        let start = self.pos;
        let Some(atom) = self.parse_atom()? else {
            return Ok(None);
        };
        let (min, max) = match self.peek() {
            Some('*') => {
                self.pos += 1;
                (0, None)
            }
            Some('+') => {
                self.pos += 1;
                (1, None)
            }
            Some('?') => {
                self.pos += 1;
                (0, Some(1))
            }
            Some('{') if self.peek_at(1).is_some_and(|c| c.is_ascii_digit()) => {
                self.parse_counted(start)?
            }
            _ => return Ok(Some(atom)),
        };
        if matches!(atom, Node::Assert(_)) {
            return Err(err("quantifier cannot follow an anchor or boundary", start));
        }
        let greedy = if self.eat('?') {
            false
        } else if self.peek() == Some('+') {
            return Err(err("possessive quantifiers are not supported", self.pos));
        } else {
            true
        };
        // A second quantifier (a{2}{3}, a*{2}) is refused,
        // not read as literal text (proof23).
        if matches!(self.peek(), Some('*' | '+' | '?'))
            || (self.peek() == Some('{') && self.peek_at(1).is_some_and(|c| c.is_ascii_digit()))
        {
            return Err(err("double quantifier: nothing to repeat", self.pos));
        }
        Ok(Some(Node::Repeat {
            node: Box::new(atom),
            min,
            max,
            greedy,
        }))
    }

    fn parse_counted(&mut self, start: usize) -> Result<(usize, Option<usize>), RegexError> {
        // At '{' followed by a digit.
        self.pos += 1;
        let min = self.parse_count(start)?;
        let max = if self.eat(',') {
            if self.peek() == Some('}') {
                None
            } else {
                Some(self.parse_count(start)?)
            }
        } else {
            Some(min)
        };
        if !self.eat('}') {
            return Err(err("unterminated counted repeat, expected '}'", start));
        }
        if let Some(max) = max {
            if max < min {
                return Err(err("counted repeat maximum is below its minimum", start));
            }
        }
        Ok((min, max))
    }

    fn parse_count(&mut self, start: usize) -> Result<usize, RegexError> {
        let mut value: usize = 0;
        let mut any = false;
        while let Some(c) = self.peek() {
            let Some(d) = c.to_digit(10) else { break };
            any = true;
            value = value.saturating_mul(10).saturating_add(d as usize);
            if value > MAX_REPEAT {
                return Err(err(
                    format!("repeat count above the {MAX_REPEAT} limit"),
                    start,
                ));
            }
            self.pos += 1;
        }
        if any {
            Ok(value)
        } else {
            Err(err("expected a repeat count", start))
        }
    }

    fn parse_atom(&mut self) -> Result<Option<Node>, RegexError> {
        let start = self.pos;
        let c = self
            .bump()
            .ok_or_else(|| err("unexpected end of pattern", start))?;
        Ok(Some(match c {
            '(' => return self.parse_group(start),
            '[' => Node::Pred(Predicate::Class(self.parse_class(start)?)),
            '.' => Node::Pred(Predicate::Any),
            '^' => Node::Assert(Assert::StartOfLine),
            '$' => Node::Assert(Assert::EndOfLine),
            '*' | '+' | '?' => {
                return Err(err("quantifier has nothing to repeat", start));
            }
            '\\' => return self.parse_escape(start).map(Some),
            _ => Node::Pred(Predicate::Literal(c, self.insensitive)),
        }))
    }

    fn parse_group(&mut self, start: usize) -> Result<Option<Node>, RegexError> {
        if self.depth >= MAX_DEPTH {
            return Err(err("groups nested too deeply", start));
        }
        // (?…) forms.
        if self.eat('?') {
            match self.peek() {
                Some(':') => {
                    self.pos += 1;
                }
                Some('i') | Some('-') => {
                    // (?i) / (?-i) directive, or (?i:…) scoped.
                    let negate = self.eat('-');
                    if !self.eat('i') {
                        return Err(err("unsupported group flag, only (?i) is supported", start));
                    }
                    if self.eat(')') {
                        self.insensitive = !negate;
                        return Ok(None);
                    }
                    if !self.eat(':') {
                        return Err(err("expected ')' or ':' after (?i", start));
                    }
                    let saved = self.insensitive;
                    self.insensitive = !negate;
                    self.depth += 1;
                    let inner = self.parse_alt();
                    self.depth -= 1;
                    self.insensitive = saved;
                    let inner = inner?;
                    if !self.eat(')') {
                        return Err(err("unterminated group, expected ')'", start));
                    }
                    return Ok(Some(inner));
                }
                Some('=') | Some('!') | Some('<') => {
                    return Err(err("look-around is not supported", start));
                }
                Some('P') => {
                    return Err(err("named groups are not supported", start));
                }
                _ => return Err(err("unsupported group syntax", start)),
            }
        }
        // Inline (?i)/(?-i) directives are scoped to the
        // enclosing group: restore on exit (proof 12).
        let saved = self.insensitive;
        self.depth += 1;
        let inner = self.parse_alt();
        self.depth -= 1;
        self.insensitive = saved;
        let inner = inner?;
        if !self.eat(')') {
            return Err(err("unterminated group, expected ')'", start));
        }
        Ok(Some(inner))
    }

    fn parse_escape(&mut self, start: usize) -> Result<Node, RegexError> {
        let c = self
            .bump()
            .ok_or_else(|| err("trailing backslash", start))?;
        Ok(match c {
            'd' => class_node(ClassKind::Digit, true, self.insensitive),
            'D' => class_node(ClassKind::Digit, false, self.insensitive),
            'w' => class_node(ClassKind::Word, true, self.insensitive),
            'W' => class_node(ClassKind::Word, false, self.insensitive),
            's' => class_node(ClassKind::Space, true, self.insensitive),
            'S' => class_node(ClassKind::Space, false, self.insensitive),
            'b' => Node::Assert(Assert::WordBoundary(true)),
            'B' => Node::Assert(Assert::WordBoundary(false)),
            'A' => Node::Assert(Assert::StartOfLine),
            'z' => Node::Assert(Assert::EndOfLine),
            'n' => literal('\n', self.insensitive),
            'r' => literal('\r', self.insensitive),
            't' => literal('\t', self.insensitive),
            'f' => literal('\u{c}', self.insensitive),
            'v' => literal('\u{b}', self.insensitive),
            '0' => literal('\0', self.insensitive),
            'x' => literal(self.parse_hex(start, 2)?, self.insensitive),
            'u' => {
                if self.eat('{') {
                    let mut value: u32 = 0;
                    let mut any = false;
                    while let Some(c) = self.peek() {
                        let Some(d) = c.to_digit(16) else { break };
                        any = true;
                        value = value.saturating_mul(16).saturating_add(d);
                        if value > 0x10_FFFF {
                            return Err(err("unicode escape out of range", start));
                        }
                        self.pos += 1;
                    }
                    if !any || !self.eat('}') {
                        return Err(err("malformed \\u{…} escape", start));
                    }
                    let ch = char::from_u32(value)
                        .ok_or_else(|| err("unicode escape is not a character", start))?;
                    literal(ch, self.insensitive)
                } else {
                    literal(self.parse_hex(start, 4)?, self.insensitive)
                }
            }
            '1'..='9' => {
                return Err(err("backreferences are not supported", start));
            }
            c if !c.is_alphanumeric() => literal(c, self.insensitive),
            _ => {
                return Err(err(format!("unsupported escape \\{c}"), start));
            }
        })
    }

    fn parse_hex(&mut self, start: usize, digits: usize) -> Result<char, RegexError> {
        let mut value: u32 = 0;
        for _ in 0..digits {
            let c = self
                .bump()
                .ok_or_else(|| err("truncated hex escape", start))?;
            let d = c
                .to_digit(16)
                .ok_or_else(|| err("hex escape needs hex digits", start))?;
            value = value * 16 + d;
        }
        char::from_u32(value).ok_or_else(|| err("hex escape is not a character", start))
    }

    fn parse_class(&mut self, start: usize) -> Result<ClassData, RegexError> {
        let mut data = ClassData {
            insensitive: self.insensitive,
            ..ClassData::default()
        };
        data.negated = self.eat('^');
        // A ']' right after '[' or '[^' is a literal.
        let mut first = true;
        loop {
            let Some(c) = self.peek() else {
                return Err(err("unterminated character class, expected ']'", start));
            };
            if c == ']' && !first {
                self.pos += 1;
                return Ok(data);
            }
            first = false;
            // POSIX class [:alpha:] — only when it really is
            // one; otherwise '[' is a literal member.
            if c == '[' && self.peek_at(1) == Some(':') {
                if let Some(kind) = self.try_parse_posix() {
                    data.kinds.push((kind, true));
                    // [[:alpha:]-z] is a range attempt with a
                    // class endpoint, like [a-\d] (proof23).
                    if self.peek() == Some('-') && self.peek_at(1).is_some_and(|next| next != ']') {
                        return Err(err("range start cannot be a class", start));
                    }
                    continue;
                }
                // proof21: a POSIX-shaped class that is not a
                // known kind ([[:^alpha:]], [[:foo:]]) silently
                // became a literal class; refuse it honestly.
                let mut i = self.pos + 2;
                if self.chars.get(i) == Some(&'^') {
                    i += 1;
                }
                let name_start = i;
                while self.chars.get(i).is_some_and(|c| c.is_ascii_alphabetic()) {
                    i += 1;
                }
                if i > name_start
                    && self.chars.get(i) == Some(&':')
                    && self.chars.get(i + 1) == Some(&']')
                {
                    return Err(err("unknown or negated POSIX character class", start));
                }
            }
            let lo = match self.parse_class_char(start, &mut data)? {
                Some(ch) => ch,
                None => {
                    // [\d-z]: mirror of [a-\d], refused
                    // rather than reinterpreted (proof23).
                    if self.peek() == Some('-') && self.peek_at(1).is_some_and(|next| next != ']') {
                        return Err(err("range start cannot be a class like \\d", start));
                    }
                    continue;
                }
            };
            // Range, unless '-' is last before ']'.
            if self.peek() == Some('-') && self.peek_at(1).is_some_and(|next| next != ']') {
                self.pos += 1; // '-'
                let hi = self
                    .parse_class_char(start, &mut data)?
                    .ok_or_else(|| err("range end cannot be a class like \\d", start))?;
                if hi < lo {
                    return Err(err("character range is reversed", start));
                }
                data.ranges.push((lo, hi));
            } else {
                data.ranges.push((lo, lo));
            }
        }
    }

    fn try_parse_posix(&mut self) -> Option<ClassKind> {
        // At "[:". Scan for ":]" with a plausible name between.
        let mut i = self.pos + 2;
        let mut name = String::new();
        while let Some(&c) = self.chars.get(i) {
            if c == ':' && self.chars.get(i + 1) == Some(&']') {
                let kind = ClassKind::posix(&name)?;
                self.pos = i + 2;
                return Some(kind);
            }
            if !c.is_ascii_alphabetic() || name.len() > 8 {
                return None;
            }
            name.push(c);
            i += 1;
        }
        None
    }

    /// One class member: `Some(char)` for a literal/range
    /// endpoint, `None` when a `\d`-style kind was pushed into
    /// `data` instead.
    fn parse_class_char(
        &mut self,
        start: usize,
        data: &mut ClassData,
    ) -> Result<Option<char>, RegexError> {
        let c = self
            .bump()
            .ok_or_else(|| err("unterminated character class", start))?;
        if c != '\\' {
            return Ok(Some(c));
        }
        let e = self
            .bump()
            .ok_or_else(|| err("trailing backslash in character class", start))?;
        Ok(Some(match e {
            'd' | 'D' | 'w' | 'W' | 's' | 'S' => {
                let (kind, positive) = match e {
                    'd' => (ClassKind::Digit, true),
                    'D' => (ClassKind::Digit, false),
                    'w' => (ClassKind::Word, true),
                    'W' => (ClassKind::Word, false),
                    's' => (ClassKind::Space, true),
                    _ => (ClassKind::Space, false),
                };
                data.kinds.push((kind, positive));
                return Ok(None);
            }
            'b' => '\u{8}', // backspace inside a class, as in Perl
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'f' => '\u{c}',
            'v' => '\u{b}',
            '0' => '\0',
            'x' => self.parse_hex(start, 2)?,
            '1'..='9' => return Err(err("backreferences are not supported", start)),
            c if !c.is_alphanumeric() => c,
            _ => {
                return Err(err(
                    format!("unsupported escape \\{c} in character class"),
                    start,
                ))
            }
        }))
    }
}

fn literal(c: char, insensitive: bool) -> Node {
    Node::Pred(Predicate::Literal(c, insensitive))
}
fn class_node(kind: ClassKind, positive: bool, insensitive: bool) -> Node {
    Node::Pred(Predicate::Class(ClassData::single_kind(
        kind,
        positive,
        insensitive,
    )))
}

#[derive(Clone, Debug)]
enum Inst {
    Pred(Predicate),
    Assert(Assert),
    Split(usize, usize), // prefer first target
    Jmp(usize),
    Match,
}

/// True when `node` compiles to no instructions at all
/// (empty group, concat/repeat of empties). Counted repeats
/// of such a node must compile it once, not `min` times:
/// the instruction cap never fires on zero-emission copies,
/// so `(((?:){1000}){1000}){1000}` otherwise costs the
/// *product* of the repeat counts (proof round 6).
fn compiles_to_nothing(node: &Node) -> bool {
    match node {
        Node::Empty => true,
        Node::Concat(nodes) => nodes.iter().all(compiles_to_nothing),
        Node::Repeat { node, .. } => compiles_to_nothing(node),
        // Alt emits split/jump even for empty branches, and
        // Pred/Assert emit one instruction: the instruction
        // cap bounds repeats of those.
        Node::Alt(_) | Node::Pred(_) | Node::Assert(_) => false,
    }
}

struct Compiler {
    prog: Vec<Inst>,
}

impl Compiler {
    fn emit(&mut self, inst: Inst) -> Result<usize, RegexError> {
        if self.prog.len() >= MAX_INSTRUCTIONS {
            return Err(err(
                format!("pattern compiles past the {MAX_INSTRUCTIONS}-instruction limit"),
                0,
            ));
        }
        self.prog.push(inst);
        Ok(self.prog.len() - 1)
    }

    fn compile(&mut self, node: &Node) -> Result<(), RegexError> {
        match node {
            Node::Empty => Ok(()),
            Node::Pred(pred) => {
                self.emit(Inst::Pred(pred.clone()))?;
                Ok(())
            }
            Node::Assert(assert) => {
                self.emit(Inst::Assert(*assert))?;
                Ok(())
            }
            Node::Concat(nodes) => {
                for node in nodes {
                    self.compile(node)?;
                }
                Ok(())
            }
            Node::Alt(branches) => {
                // Split b1, next-branch; b1; Jmp end; …; last.
                let mut jmp_fixups = Vec::new();
                for (i, branch) in branches.iter().enumerate() {
                    if i + 1 == branches.len() {
                        self.compile(branch)?;
                    } else {
                        let split = self.emit(Inst::Split(0, 0))?;
                        let body = self.prog.len();
                        self.compile(branch)?;
                        let jmp = self.emit(Inst::Jmp(0))?;
                        jmp_fixups.push(jmp);
                        let next_branch = self.prog.len();
                        self.prog[split] = Inst::Split(body, next_branch);
                    }
                }
                let end = self.prog.len();
                for jmp in jmp_fixups {
                    self.prog[jmp] = Inst::Jmp(end);
                }
                Ok(())
            }
            Node::Repeat {
                node,
                min,
                max,
                greedy,
            } => {
                if compiles_to_nothing(node) {
                    // Any number of copies of nothing is
                    // nothing; compiling `min` copies is the
                    // expansion blowup above.
                    return Ok(());
                }
                for _ in 0..*min {
                    self.compile(node)?;
                }
                match max {
                    None => {
                        // Star over one more copy.
                        let split = self.emit(Inst::Split(0, 0))?;
                        let body = self.prog.len();
                        self.compile(node)?;
                        self.emit(Inst::Jmp(split))?;
                        let end = self.prog.len();
                        self.prog[split] = if *greedy {
                            Inst::Split(body, end)
                        } else {
                            Inst::Split(end, body)
                        };
                    }
                    Some(max) => {
                        // (max-min) sequential optionals; each
                        // prefers to run (greedy) or skip (lazy),
                        // which composes to the usual priority.
                        let mut splits = Vec::new();
                        for _ in *min..*max {
                            let split = self.emit(Inst::Split(0, 0))?;
                            splits.push(split);
                            let body = self.prog.len();
                            self.compile(node)?;
                            self.prog[split] = if *greedy {
                                Inst::Split(body, usize::MAX)
                            } else {
                                Inst::Split(usize::MAX, body)
                            };
                        }
                        let end = self.prog.len();
                        for split in splits {
                            if let Inst::Split(a, b) = &mut self.prog[split] {
                                if *a == usize::MAX {
                                    *a = end;
                                }
                                if *b == usize::MAX {
                                    *b = end;
                                }
                            }
                        }
                    }
                }
                Ok(())
            }
        }
    }
}

/// A compiled pattern, ready to search lines with.
pub struct Regex {
    prog: Vec<Inst>,
}

impl Regex {
    /// Compile `pattern`. `insensitive` is the find bar's case
    /// decision for the whole pattern (smart/sensitive/ignore
    /// already resolved by the caller); `(?i)` / `(?-i)` inside
    /// the pattern override it from where they appear.
    pub fn new(pattern: &str, insensitive: bool) -> Result<Regex, RegexError> {
        // Cap before collecting: an unbounded pattern must
        // not allocate whole to discover it is overlong.
        let chars: Vec<char> = pattern.chars().take(MAX_PATTERN_CHARS + 1).collect();
        if chars.len() > MAX_PATTERN_CHARS {
            return Err(err(
                format!("pattern longer than {MAX_PATTERN_CHARS} characters"),
                MAX_PATTERN_CHARS,
            ));
        }
        let mut parser = Parser {
            chars,
            pos: 0,
            insensitive,
            depth: 0,
        };
        let node = parser.parse_alt()?;
        if parser.pos != parser.chars.len() {
            // parse_concat stops at an unmatched ')'.
            return Err(err("unmatched ')'", parser.pos));
        }
        let mut compiler = Compiler { prog: Vec::new() };
        compiler.compile(&node)?;
        compiler.emit(Inst::Match)?;
        Ok(Regex {
            prog: compiler.prog,
        })
    }

    /// Leftmost-first match in `line` at or after cell column
    /// `from`, as `(start, end)` cell columns. Empty matches
    /// are returned as-is; the caller decides whether to skip
    /// them (find does — highlighting nothing helps nobody).
    pub fn search_from(&self, line: &[char], from: usize) -> Option<(usize, usize)> {
        let len = line.len();
        if from > len {
            return None;
        }
        // Thread lists hold (pc, match-start) in priority order.
        let mut clist: Vec<(usize, usize)> = Vec::new();
        let mut matched: Option<(usize, usize)> = None;
        for pos in from..=len {
            if matched.is_none() {
                // Inject a new start thread at the lowest
                // priority (appended last): earlier starts win.
                let mut visited: Vec<bool> = vec![false; self.prog.len()];
                for &(pc, _) in &clist {
                    visited[pc] = true;
                }
                self.add_thread(&mut clist, &mut visited, 0, pos, pos, line);
            }
            let mut nlist: Vec<(usize, usize)> = Vec::new();
            let mut visited: Vec<bool> = vec![false; self.prog.len()];
            for &(pc, start) in &clist {
                match &self.prog[pc] {
                    Inst::Match => {
                        matched = Some((start, pos));
                        // Cut every lower-priority thread; the
                        // higher-priority ones already stepped
                        // into nlist may still extend the match.
                        break;
                    }
                    Inst::Pred(pred) => {
                        if pos < len && pred.matches(line[pos]) {
                            self.add_thread(&mut nlist, &mut visited, pc + 1, pos + 1, start, line);
                        }
                    }
                    // Closure resolved these; they never sit in
                    // a thread list.
                    Inst::Assert(_) | Inst::Split(..) | Inst::Jmp(_) => {}
                }
            }
            if nlist.is_empty() && matched.is_some() {
                break;
            }
            clist = nlist;
        }
        matched
    }

    /// Epsilon closure: follow splits/jumps/asserts from `pc`
    /// at line position `pos`, appending the reachable
    /// Pred/Match instructions to `list` in priority order.
    /// `visited` dedupes by pc — the first (highest-priority)
    /// thread to reach an instruction is the one that counts,
    /// which is what keeps the VM linear.
    fn add_thread(
        &self,
        list: &mut Vec<(usize, usize)>,
        visited: &mut [bool],
        pc: usize,
        pos: usize,
        start: usize,
        line: &[char],
    ) {
        // Explicit stack, pushed in reverse priority order, so
        // a deep split chain cannot overflow the call stack.
        let mut stack = vec![pc];
        while let Some(pc) = stack.pop() {
            if visited[pc] {
                continue;
            }
            visited[pc] = true;
            match &self.prog[pc] {
                Inst::Split(a, b) => {
                    stack.push(*b);
                    stack.push(*a);
                }
                Inst::Jmp(target) => stack.push(*target),
                Inst::Assert(assert) => {
                    if assert_holds(*assert, line, pos) {
                        stack.push(pc + 1);
                    }
                }
                Inst::Pred(_) | Inst::Match => list.push((pc, start)),
            }
        }
    }
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn assert_holds(assert: Assert, line: &[char], pos: usize) -> bool {
    match assert {
        Assert::StartOfLine => pos == 0,
        Assert::EndOfLine => pos == line.len(),
        Assert::WordBoundary(want) => {
            let before = pos > 0 && is_word(line[pos - 1]);
            let after = pos < line.len() && is_word(line[pos]);
            (before != after) == want
        }
    }
}

/// Whether `pattern` contains an uppercase literal (outside
/// escapes like `\D`, whose case means something else), for the
/// find bar's smart-case decision in regex mode.
pub fn has_uppercase_literal(pattern: &str) -> bool {
    let mut chars = pattern.chars().take(MAX_PATTERN_CHARS + 1).peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                // Hex/unicode escapes are literals too:
                // `\x41` is 'A' for smart-case purposes
                // (proof 14). Class escapes (\D etc.) keep
                // being skipped.
                match chars.next() {
                    Some('x') => {
                        let hex: String = chars.by_ref().take(2).collect();
                        if let Ok(value) = u32::from_str_radix(&hex, 16) {
                            if char::from_u32(value).is_some_and(|c| c.is_uppercase()) {
                                return true;
                            }
                        }
                    }
                    Some('u') => {
                        let value = if chars.peek() == Some(&'{') {
                            chars.next();
                            let hex: String = chars.by_ref().take_while(|c| *c != '}').collect();
                            u32::from_str_radix(&hex, 16).ok()
                        } else {
                            let hex: String = chars.by_ref().take(4).collect();
                            u32::from_str_radix(&hex, 16).ok()
                        };
                        if value
                            .and_then(char::from_u32)
                            .is_some_and(|c| c.is_uppercase())
                        {
                            return true;
                        }
                    }
                    _ => {}
                }
            }
            c if c.is_uppercase() => return true,
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find(pattern: &str, line: &str) -> Option<(usize, usize)> {
        let re = Regex::new(pattern, false).unwrap();
        let cells: Vec<char> = line.chars().collect();
        re.search_from(&cells, 0)
    }
    fn find_i(pattern: &str, line: &str) -> Option<(usize, usize)> {
        let re = Regex::new(pattern, true).unwrap();
        let cells: Vec<char> = line.chars().collect();
        re.search_from(&cells, 0)
    }

    #[test]
    fn literals_dot_and_anchors() {
        assert_eq!(find("error", "an error here"), Some((3, 8)));
        assert_eq!(find("e.ror", "error"), Some((0, 5)));
        assert_eq!(find("^error", "error: x"), Some((0, 5)));
        assert_eq!(find("^error", "an error"), None);
        assert_eq!(find("error$", "an error"), Some((3, 8)));
        assert_eq!(find("error$", "error: x"), None);
        assert_eq!(find(r"\Aerror\z", "error"), Some((0, 5)));
        assert_eq!(find("zz", "error"), None);
        assert_eq!(find("", "error"), Some((0, 0)));
    }

    #[test]
    fn alternation_is_leftmost_first() {
        // Perl priority, not longest-match: first branch wins.
        assert_eq!(find("a|ab", "ab"), Some((0, 1)));
        assert_eq!(find("ab|a", "ab"), Some((0, 2)));
        assert_eq!(find("cat|dog|bird", "hot dog"), Some((4, 7)));
        assert_eq!(find("(foo|foobar)", "foobar!"), Some((0, 3)));
        // With a continuation the longer branch still wins when
        // the short one cannot complete the match.
        assert_eq!(find("(foo|foobar)!", "foobar!"), Some((0, 7)));
        assert_eq!(find("(foobar|foo)!", "foobar!"), Some((0, 7)));
        // Leftmost start wins over branch order: "abc" starts
        // at 0, the first branch's "b" only at 1.
        assert_eq!(find("b|abc", "abc"), Some((0, 3)));
    }

    #[test]
    fn quantifiers_greedy_and_lazy() {
        assert_eq!(find("a*", "aaa"), Some((0, 3)));
        assert_eq!(find("a+?", "aaa"), Some((0, 1)));
        assert_eq!(find("a*?b", "aab"), Some((0, 3)));
        assert_eq!(find("colou?r", "color"), Some((0, 5)));
        assert_eq!(find("colou?r", "colour"), Some((0, 6)));
        assert_eq!(find("a{2,3}", "aaaa"), Some((0, 3)));
        assert_eq!(find("a{2,3}?", "aaaa"), Some((0, 2)));
        assert_eq!(find("a{3}", "aa"), None);
        assert_eq!(find("a{2,}", "aaaa"), Some((0, 4)));
        assert_eq!(find("(ab)+", "ababab"), Some((0, 6)));
        assert_eq!(find("x{0}", "x"), Some((0, 0)));
        // A '{' that is not a counted repeat is a literal.
        assert_eq!(find("a{,3}", "a{,3}"), Some((0, 5)));
        assert_eq!(find("a{b}", "a{b}"), Some((0, 4)));
    }

    #[test]
    fn classes_and_escapes() {
        assert_eq!(find("[0-9]+", "abc123def"), Some((3, 6)));
        assert_eq!(find("[^0-9]+", "123abc456"), Some((3, 6)));
        assert_eq!(find(r"\d{4}-\d{2}", "on 2026-12-17"), Some((3, 10)));
        assert_eq!(find(r"\w+", "  hi_there!"), Some((2, 10)));
        assert_eq!(find(r"\s+", "a \t b"), Some((1, 4)));
        assert_eq!(find(r"\S+", "  word  "), Some((2, 6)));
        assert_eq!(find(r"[\d.]+", "v1.2.3"), Some((1, 6)));
        assert_eq!(find(r"[]a]+", "]a]b"), Some((0, 3)));
        assert_eq!(find(r"[a-]+", "a-a-b"), Some((0, 4)));
        assert_eq!(find(r"[-a]+", "-a-b"), Some((0, 3)));
        assert_eq!(find("[[:alpha:]]+", "123abc"), Some((3, 6)));
        assert_eq!(find("[[:xdigit:]]+", "zz deadBEEF"), Some((3, 11)));
        assert_eq!(find(r"error\.log", "error.log"), Some((0, 9)));
        assert_eq!(find(r"error\.log", "errorXlog"), None);
        assert_eq!(find(r"\x41+", "bAAA"), Some((1, 4)));
        assert_eq!(find(r"\u{1F980}", "a🦀b"), Some((1, 2)));
        assert_eq!(find(r"\bword\b", "a word here"), Some((2, 6)));
        assert_eq!(find(r"\bword\b", "swordfish"), None);
        assert_eq!(find(r"\Bord", "word"), Some((1, 4)));
    }

    #[test]
    fn case_handling() {
        assert_eq!(find("error", "ERROR"), None);
        assert_eq!(find_i("error", "ERROR"), Some((0, 5)));
        assert_eq!(find_i("[a-f]+", "XYZABC"), Some((3, 6)));
        assert_eq!(find("(?i)error", "ERROR"), Some((0, 5)));
        assert_eq!(find("(?i)error(?-i)X", "errorx"), None);
        assert_eq!(find("(?i)error(?-i)X", "ERRORX"), Some((0, 6)));
        assert_eq!(find("(?i:err)or", "ERROR"), None);
        assert_eq!(find("(?i:err)or", "ERRor"), Some((0, 5)));
        assert!(has_uppercase_literal("Error"));
        assert!(has_uppercase_literal("[A-Z]"));
        assert!(!has_uppercase_literal(r"\D+ error"));
        assert!(!has_uppercase_literal("error"));
    }

    #[test]
    fn catastrophic_patterns_stay_linear() {
        // The classic backtracking bomb; the Pike VM just runs.
        let line = format!("{}b", "a".repeat(64));
        assert_eq!(find("(a+)+$", &line), None);
        // (a|a)* can match empty at end-of-line, so $ holds there.
        assert_eq!(find("(a|a)*$", &line), Some((65, 65)));
        assert_eq!(find("(x+x+)+y", &"x".repeat(48)), None);
        let ok = "a".repeat(64);
        assert_eq!(find("(a+)+$", &ok), Some((0, 64)));
    }

    #[test]
    fn errors_are_positioned_and_honest() {
        for (pattern, needle) in [
            ("(abc", "unterminated group"),
            ("abc)", "unmatched"),
            ("[abc", "unterminated character class"),
            ("[z-a]", "reversed"),
            ("a{3,2}", "below"),
            ("a{1001}", "limit"),
            ("*abc", "nothing to repeat"),
            ("a**", "nothing to repeat"),
            ("a*+", "possessive"),
            (r"(a)\1", "backreferences"),
            ("(?=abc)", "look-around"),
            ("(?P<n>a)", "named groups"),
            (r"\q", "unsupported escape"),
            ("abc\\", "trailing backslash"),
            ("^*", "anchor"),
        ] {
            let e = Regex::new(pattern, false).err().unwrap();
            assert!(
                e.message.contains(needle),
                "{pattern}: {:?} should mention {needle}",
                e.message
            );
            assert!(e.position <= pattern.chars().count());
        }
        // Expansion cap: counted repeats of groups.
        assert!(Regex::new("(a{100}){100}", false).is_err());
        // Pattern length cap.
        assert!(Regex::new(&"a".repeat(MAX_PATTERN_CHARS + 1), false).is_err());
        // Nesting cap.
        let deep = format!("{}a{}", "(".repeat(100), ")".repeat(100));
        assert!(Regex::new(&deep, false).is_err());
    }

    #[test]
    fn search_from_offsets_and_unicode_cells() {
        let re = Regex::new("crab", false).unwrap();
        let cells: Vec<char> = "🦀 crab crab".chars().collect();
        assert_eq!(re.search_from(&cells, 0), Some((2, 6)));
        assert_eq!(re.search_from(&cells, 6), Some((7, 11)));
        assert_eq!(re.search_from(&cells, 11), None);
        assert_eq!(re.search_from(&cells, 99), None);
    }
}
