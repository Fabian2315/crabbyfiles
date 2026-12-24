//! Linear-time regular expressions: Thompson NFA + Pike VM.
//!
//! Unlike a backtracking engine this never exhibits exponential
//! blow-up on hostile patterns like `(a+)+$` — simulation keeps a
//! set of NFA threads (at most one per instruction) and advances one
//! input character at a time, so matching is O(pattern × text).
//! Thread priority order reproduces leftmost-first (Perl-like)
//! semantics for alternation and greedy/lazy quantifiers, and the
//! Pike VM carries capture slots per thread, so groups work too.
//!
//! Supported: literals, `.`, classes `[...]`/`[^...]` with ranges,
//! escapes `\d \w \s \D \W \S \n \t \r \\ \.` etc., anchors `^ $`,
//! word boundaries `\b \B`, groups `(...)`, `(?:...)`,
//! `(?P<name>...)`, alternation `|`, quantifiers `* + ? {m} {m,}
//! {m,n}` with lazy `?` suffix. No backreferences or look-around —
//! those are exactly what would break the linear-time guarantee,
//! and the parser rejects them with a clear error.
//!
//! Caps bound pattern size, compiled instructions, group count,
//! repeat expansion and input size; all arithmetic is checked.

pub const MAX_PATTERN_BYTES: usize = 16_384;
pub const MAX_INSTRUCTIONS: usize = 65_536;
pub const MAX_GROUPS: usize = 64;
pub const MAX_REPEAT: usize = 1_000;
/// Compile-work budget: repeat expansion of nodes that emit no
/// instructions (empty groups) never trips MAX_INSTRUCTIONS, so
/// nested empty repeats like `(?:(?:(?:){1000}){1000}){1000}`
/// would loop ~1e9 times. Every compile() visit charges one step.
pub const MAX_COMPILE_STEPS: usize = 4 * MAX_INSTRUCTIONS;
pub const MAX_INPUT_BYTES: usize = 4_000_000;
pub const MAX_MATCHES: usize = 100_000;

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClassItem {
    Range(char, char),
    Digit(bool),
    Word(bool),
    Space(bool),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Pred {
    Char(char),
    Any {
        newline: bool,
    },
    Class {
        items: Vec<ClassItem>,
        negated: bool,
    },
}

impl Pred {
    fn matches(&self, c: char) -> bool {
        match self {
            Pred::Char(want) => c == *want,
            Pred::Any { newline } => *newline || c != '\n',
            Pred::Class { items, negated } => {
                let mut hit = false;
                for item in items {
                    let m = match item {
                        ClassItem::Range(lo, hi) => c >= *lo && c <= *hi,
                        ClassItem::Digit(pos) => c.is_ascii_digit() == *pos,
                        ClassItem::Word(pos) => (c.is_alphanumeric() || c == '_') == *pos,
                        ClassItem::Space(pos) => c.is_whitespace() == *pos,
                    };
                    if m {
                        hit = true;
                        break;
                    }
                }
                hit != *negated
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Ast {
    Empty,
    Pred(Pred),
    Assert(Assert),
    Concat(Vec<Ast>),
    Alt(Vec<Ast>),
    Repeat {
        node: Box<Ast>,
        min: usize,
        max: Option<usize>,
        greedy: bool,
    },
    Group {
        index: usize,
        node: Box<Ast>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Assert {
    StartText,
    EndText,
    WordBoundary,
    NotWordBoundary,
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
    groups: usize,
    names: Vec<Option<String>>,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }
    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn err(&self, msg: &str) -> String {
        format!("regex error at {}: {msg}", self.pos)
    }

    fn parse_alt(&mut self) -> Result<Ast, String> {
        let mut branches = vec![self.parse_concat()?];
        while self.eat('|') {
            branches.push(self.parse_concat()?);
            if branches.len() > 1_024 {
                return Err(self.err("too many alternation branches"));
            }
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap_or(Ast::Empty))
        } else {
            Ok(Ast::Alt(branches))
        }
    }

    fn parse_concat(&mut self) -> Result<Ast, String> {
        let mut items = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            items.push(self.parse_repeat()?);
            if items.len() > MAX_INSTRUCTIONS {
                return Err(self.err("pattern too large"));
            }
        }
        match items.len() {
            0 => Ok(Ast::Empty),
            1 => Ok(items.pop().unwrap_or(Ast::Empty)),
            _ => Ok(Ast::Concat(items)),
        }
    }

    fn parse_repeat(&mut self) -> Result<Ast, String> {
        let atom = self.parse_atom()?;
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
            Some('{') => match self.try_parse_braces()? {
                Some(pair) => pair,
                None => return Ok(atom), // literal '{'
            },
            _ => return Ok(atom),
        };
        if matches!(atom, Ast::Assert(_)) {
            return Err(self.err("quantifier on zero-width assertion"));
        }
        let greedy = !self.eat('?');
        // A second quantifier directly after is an error, not a nest.
        if matches!(self.peek(), Some('*' | '+' | '?')) {
            return Err(self.err("double quantifier"));
        }
        if self.peek() == Some('{') {
            let save = self.pos;
            if self.try_parse_braces()?.is_some() {
                return Err(self.err("double quantifier"));
            }
            self.pos = save;
        }
        Ok(Ast::Repeat {
            node: Box::new(atom),
            min,
            max,
            greedy,
        })
    }

    fn try_parse_braces(&mut self) -> Result<Option<(usize, Option<usize>)>, String> {
        // At '{'. Only a quantifier if it parses as {m}, {m,} or {m,n}.
        let save = self.pos;
        self.pos += 1;
        // Ok(None): not a number. Err: a number, but over
        // MAX_REPEAT — that must be an error, not a silent
        // fall back to matching "{1001}" literally.
        let read_num = |p: &mut Parser| -> Result<Option<usize>, String> {
            let start = p.pos;
            let mut value: usize = 0;
            let mut over_cap = false;
            while let Some(c) = p.peek() {
                if let Some(d) = c.to_digit(10) {
                    match value
                        .checked_mul(10)
                        .and_then(|v| v.checked_add(d as usize))
                    {
                        Some(v) => {
                            value = v;
                            if value > MAX_REPEAT {
                                over_cap = true;
                            }
                        }
                        None => over_cap = true,
                    }
                    p.pos += 1;
                } else {
                    break;
                }
            }
            if p.pos == start {
                Ok(None)
            } else if over_cap {
                Err(p.err("repeat count exceeds cap"))
            } else {
                Ok(Some(value))
            }
        };
        let min = match read_num(self)? {
            Some(v) => v,
            None => {
                self.pos = save;
                return Ok(None);
            }
        };
        let max = if self.eat(',') {
            if self.peek() == Some('}') {
                None
            } else {
                match read_num(self)? {
                    Some(v) => Some(v),
                    None => {
                        self.pos = save;
                        return Ok(None);
                    }
                }
            }
        } else {
            Some(min)
        };
        if !self.eat('}') {
            self.pos = save;
            return Ok(None);
        }
        if let Some(m) = max {
            if m < min {
                return Err(self.err("repeat max < min"));
            }
        }
        Ok(Some((min, max)))
    }

    fn parse_atom(&mut self) -> Result<Ast, String> {
        match self.next() {
            None => Err(self.err("unexpected end of pattern")),
            Some('(') => {
                self.depth += 1;
                if self.depth > 128 {
                    return Err(self.err("groups nested too deeply"));
                }
                let result = self.parse_group();
                self.depth -= 1;
                result
            }
            Some('[') => self.parse_class().map(Ast::Pred),
            Some('.') => Ok(Ast::Pred(Pred::Any { newline: false })),
            Some('^') => Ok(Ast::Assert(Assert::StartText)),
            Some('$') => Ok(Ast::Assert(Assert::EndText)),
            Some('\\') => self.parse_escape(false),
            Some(c @ ('*' | '+' | '?')) => {
                Err(self.err(&format!("quantifier '{c}' with nothing to repeat")))
            }
            Some(c) => Ok(Ast::Pred(Pred::Char(c))),
        }
    }

    fn parse_group(&mut self) -> Result<Ast, String> {
        // '(' already consumed.
        let mut capture: Option<Option<String>> = Some(None);
        if self.eat('?') {
            match self.next() {
                Some(':') => capture = None,
                Some('P') => {
                    if !self.eat('<') {
                        return Err(self.err("expected '<' after (?P"));
                    }
                    let mut name = String::new();
                    loop {
                        match self.next() {
                            Some('>') => break,
                            Some(c) if c.is_alphanumeric() || c == '_' => {
                                name.push(c);
                                if name.len() > 64 {
                                    return Err(self.err("group name too long"));
                                }
                            }
                            _ => return Err(self.err("bad group name")),
                        }
                    }
                    if name.is_empty() {
                        return Err(self.err("empty group name"));
                    }
                    if self
                        .names
                        .iter()
                        .any(|n| n.as_deref() == Some(name.as_str()))
                    {
                        return Err(self.err("duplicate group name"));
                    }
                    capture = Some(Some(name));
                }
                Some('=') | Some('!') => {
                    return Err(self.err("look-around is not supported (linear-time engine)"))
                }
                _ => return Err(self.err("unsupported group syntax")),
            }
        }
        let index = match &capture {
            Some(name) => {
                self.groups += 1;
                if self.groups > MAX_GROUPS {
                    return Err(self.err("too many capture groups"));
                }
                self.names.push(name.clone());
                Some(self.groups)
            }
            None => None,
        };
        let inner = self.parse_alt()?;
        if !self.eat(')') {
            return Err(self.err("unclosed group"));
        }
        Ok(match index {
            Some(i) => Ast::Group {
                index: i,
                node: Box::new(inner),
            },
            None => inner,
        })
    }

    fn parse_escape(&mut self, in_class: bool) -> Result<Ast, String> {
        let c = self.next().ok_or_else(|| self.err("trailing backslash"))?;
        let class = |item: ClassItem| {
            Ast::Pred(Pred::Class {
                items: vec![item],
                negated: false,
            })
        };
        Ok(match c {
            'd' => class(ClassItem::Digit(true)),
            'D' => class(ClassItem::Digit(false)),
            'w' => class(ClassItem::Word(true)),
            'W' => class(ClassItem::Word(false)),
            's' => class(ClassItem::Space(true)),
            'S' => class(ClassItem::Space(false)),
            'b' if !in_class => Ast::Assert(Assert::WordBoundary),
            'B' if !in_class => Ast::Assert(Assert::NotWordBoundary),
            'n' => Ast::Pred(Pred::Char('\n')),
            't' => Ast::Pred(Pred::Char('\t')),
            'r' => Ast::Pred(Pred::Char('\r')),
            '0' => Ast::Pred(Pred::Char('\0')),
            '1'..='9' => {
                return Err(self.err("backreferences are not supported (linear-time engine)"))
            }
            other if other.is_ascii_punctuation() || other == ' ' => Ast::Pred(Pred::Char(other)),
            other => return Err(self.err(&format!("unknown escape \\{other}"))),
        })
    }

    fn parse_class(&mut self) -> Result<Pred, String> {
        // '[' already consumed.
        let negated = self.eat('^');
        let mut items: Vec<ClassItem> = Vec::new();
        let mut first = true;
        loop {
            let c = self
                .next()
                .ok_or_else(|| self.err("unclosed character class"))?;
            if c == ']' && !first {
                break;
            }
            first = false;
            let lo = if c == '\\' {
                match self.parse_escape(true)? {
                    Ast::Pred(Pred::Class { items: sub, .. }) => {
                        items.extend(sub);
                        // Escape items bypassed the size cap
                        // below: [\D x4000] built a 4000-item
                        // class scanned per position (proof13).
                        if items.len() > 1_024 {
                            return Err(self.err("character class too large"));
                        }
                        continue;
                    }
                    Ast::Pred(Pred::Char(ch)) => ch,
                    _ => return Err(self.err("bad escape in class")),
                }
            } else {
                c
            };
            // Range? '-' followed by something other than ']'.
            if self.peek() == Some('-')
                && self.chars.get(self.pos + 1).copied() != Some(']')
                && self.chars.get(self.pos + 1).is_some()
            {
                self.pos += 1; // '-'
                let hi_c = self.next().ok_or_else(|| self.err("unclosed class"))?;
                let hi = if hi_c == '\\' {
                    match self.parse_escape(true)? {
                        Ast::Pred(Pred::Char(ch)) => ch,
                        _ => return Err(self.err("bad range end in class")),
                    }
                } else {
                    hi_c
                };
                if hi < lo {
                    return Err(self.err("class range end before start"));
                }
                items.push(ClassItem::Range(lo, hi));
            } else {
                items.push(ClassItem::Range(lo, lo));
            }
            if items.len() > 1_024 {
                return Err(self.err("character class too large"));
            }
        }
        Ok(Pred::Class { items, negated })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Inst {
    Pred(Pred),
    Split(usize, usize),
    Jmp(usize),
    Save(usize),
    Assert(Assert),
    Match,
}

struct Compiler {
    prog: Vec<Inst>,
    steps: usize,
}

impl Compiler {
    fn emit(&mut self, inst: Inst) -> Result<usize, String> {
        if self.prog.len() >= MAX_INSTRUCTIONS {
            return Err("compiled program too large".to_string());
        }
        self.prog.push(inst);
        Ok(self.prog.len() - 1)
    }

    fn compile(&mut self, ast: &Ast) -> Result<(), String> {
        self.steps += 1;
        if self.steps > MAX_COMPILE_STEPS {
            return Err("compiled program too large (compile-step budget)".to_string());
        }
        match ast {
            Ast::Empty => Ok(()),
            Ast::Pred(p) => {
                // Charge the class clone (proof25): repeat
                // expansion cloned a large class into every
                // instruction inside the step budget.
                if let Pred::Class { items, .. } = p {
                    self.steps = self.steps.saturating_add(items.len());
                    if self.steps > MAX_COMPILE_STEPS {
                        return Err("compiled program too large (compile-step budget)".to_string());
                    }
                }
                self.emit(Inst::Pred(p.clone()))?;
                Ok(())
            }
            Ast::Assert(a) => {
                self.emit(Inst::Assert(*a))?;
                Ok(())
            }
            Ast::Concat(items) => {
                for item in items {
                    self.compile(item)?;
                }
                Ok(())
            }
            Ast::Group { index, node } => {
                self.emit(Inst::Save(index * 2))?;
                self.compile(node)?;
                self.emit(Inst::Save(index * 2 + 1))?;
                Ok(())
            }
            Ast::Alt(branches) => self.compile_alt(branches),
            Ast::Repeat {
                node,
                min,
                max,
                greedy,
            } => self.compile_repeat(node, *min, *max, *greedy),
        }
    }

    fn compile_alt(&mut self, branches: &[Ast]) -> Result<(), String> {
        // Chain: Split(L1, next-branch) L1: branch; Jmp(end); ...
        let mut jmp_fixups = Vec::new();
        for (i, branch) in branches.iter().enumerate() {
            if i + 1 == branches.len() {
                self.compile(branch)?;
            } else {
                let split_at = self.emit(Inst::Split(0, 0))?;
                let branch_start = self.prog.len();
                self.compile(branch)?;
                let jmp_at = self.emit(Inst::Jmp(0))?;
                jmp_fixups.push(jmp_at);
                let next_branch = self.prog.len();
                self.prog[split_at] = Inst::Split(branch_start, next_branch);
            }
        }
        let end = self.prog.len();
        for at in jmp_fixups {
            self.prog[at] = Inst::Jmp(end);
        }
        Ok(())
    }

    fn compile_repeat(
        &mut self,
        node: &Ast,
        min: usize,
        max: Option<usize>,
        greedy: bool,
    ) -> Result<(), String> {
        // Expand the mandatory copies, then either a star (unbounded)
        // or (max-min) optional copies. Expansion is bounded by
        // MAX_REPEAT and the instruction cap.
        for _ in 0..min {
            self.compile(node)?;
        }
        match max {
            None => {
                if min == 0 {
                    // Star: L: Split(body, end) / body / Jmp(L) / end:
                    let split_at = self.emit(Inst::Split(0, 0))?;
                    let body = self.prog.len();
                    self.compile(node)?;
                    self.emit(Inst::Jmp(split_at))?;
                    let end = self.prog.len();
                    self.prog[split_at] = if greedy {
                        Inst::Split(body, end)
                    } else {
                        Inst::Split(end, body)
                    };
                } else {
                    // Plus-tail: body already emitted once (min>=1
                    // copies); loop back over one more copy:
                    // L: Split(body, end); body; Jmp(L); end:
                    // Equivalent to (node)* after the mandatory part.
                    let split_at = self.emit(Inst::Split(0, 0))?;
                    let body = self.prog.len();
                    self.compile(node)?;
                    self.emit(Inst::Jmp(split_at))?;
                    let end = self.prog.len();
                    self.prog[split_at] = if greedy {
                        Inst::Split(body, end)
                    } else {
                        Inst::Split(end, body)
                    };
                }
            }
            Some(m) => {
                // Optional copies, each guarded by a split whose exit
                // jumps to the very end (so `a{0,3}` prefers 3, then
                // 2, ... under greedy priority).
                let mut splits = Vec::new();
                for _ in min..m {
                    let split_at = self.emit(Inst::Split(0, 0))?;
                    splits.push(split_at);
                    let body = self.prog.len();
                    self.compile(node)?;
                    // Provisional; exit target fixed below.
                    self.prog[split_at] = Inst::Split(body, usize::MAX);
                }
                let end = self.prog.len();
                for at in splits {
                    if let Inst::Split(body, _) = self.prog[at] {
                        self.prog[at] = if greedy {
                            Inst::Split(body, end)
                        } else {
                            Inst::Split(end, body)
                        };
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub start: usize,
    pub end: usize,
    /// Capture spans by group index (0 = whole match); `None` when a
    /// group did not participate.
    pub groups: Vec<Option<(usize, usize)>>,
}

impl Match {
    pub fn as_str<'a>(&self, text: &'a str) -> &'a str {
        text.get(self.start..self.end).unwrap_or("")
    }
    pub fn group<'a>(&self, text: &'a str, index: usize) -> Option<&'a str> {
        let (s, e) = self.groups.get(index).copied().flatten()?;
        text.get(s..e)
    }
    pub fn summary(&self) -> String {
        format!(
            "match {}..{} ({} group(s))",
            self.start,
            self.end,
            self.groups.len()
        )
    }
}

#[derive(Debug, Clone)]
pub struct Regex {
    prog: Vec<Inst>,
    groups: usize,
    names: Vec<Option<String>>,
    pattern: String,
}

/// Capture slots shared between threads by Rc: cloning a
/// 130-slot Vec at every split made matching cost
/// O(text x threads x groups); copy-on-write at Save keeps
/// the common path to a refcount bump.
type Captures = std::rc::Rc<Vec<Option<usize>>>;

#[derive(Clone)]
struct Thread {
    pc: usize,
    caps: Captures,
}

impl Regex {
    pub fn new(pattern: &str) -> Result<Regex, String> {
        if pattern.len() > MAX_PATTERN_BYTES {
            return Err(format!(
                "pattern {} byte(s) exceeds cap {MAX_PATTERN_BYTES}",
                pattern.len()
            ));
        }
        let mut parser = Parser {
            chars: pattern.chars().collect(),
            pos: 0,
            groups: 0,
            names: Vec::new(),
            depth: 0,
        };
        let ast = parser.parse_alt()?;
        if parser.pos != parser.chars.len() {
            return Err(parser.err("unexpected trailing characters (unbalanced ')'?)"));
        }
        let mut compiler = Compiler {
            prog: Vec::new(),
            steps: 0,
        };
        compiler.emit(Inst::Save(0))?;
        compiler.compile(&ast)?;
        compiler.emit(Inst::Save(1))?;
        compiler.emit(Inst::Match)?;
        Ok(Regex {
            prog: compiler.prog,
            groups: parser.groups,
            names: parser.names,
            pattern: pattern.to_string(),
        })
    }

    pub fn pattern(&self) -> &str {
        &self.pattern
    }
    pub fn group_count(&self) -> usize {
        self.groups
    }
    pub fn group_index(&self, name: &str) -> Option<usize> {
        self.names
            .iter()
            .position(|n| n.as_deref() == Some(name))
            .map(|i| i + 1)
    }
    pub fn instruction_count(&self) -> usize {
        self.prog.len()
    }

    fn assert_holds(&self, a: Assert, text: &str, byte_pos: usize) -> bool {
        match a {
            Assert::StartText => byte_pos == 0,
            Assert::EndText => byte_pos == text.len(),
            Assert::WordBoundary | Assert::NotWordBoundary => {
                let before = text[..byte_pos].chars().next_back();
                let after = text[byte_pos..].chars().next();
                let is_word =
                    |c: Option<char>| c.map(|c| c.is_alphanumeric() || c == '_').unwrap_or(false);
                let boundary = is_word(before) != is_word(after);
                boundary == (a == Assert::WordBoundary)
            }
        }
    }

    /// Epsilon closure: add thread at `pc` (following splits/jumps/
    /// saves/asserts in priority order) to `list`. `visited` (by pc,
    /// generation-stamped) guarantees each instruction enters a step's
    /// list at most once — the heart of the linear-time bound.
    #[allow(clippy::too_many_arguments)]
    fn add_thread(
        &self,
        list: &mut Vec<Thread>,
        visited: &mut [u32],
        generation: u32,
        pc: usize,
        caps: Captures,
        text: &str,
        byte_pos: usize,
    ) {
        // Explicit stack; push lower priority first so higher
        // priority is processed (and appended) first.
        let mut stack: Vec<(usize, Captures)> = vec![(pc, caps)];
        while let Some((pc, caps)) = stack.pop() {
            if pc >= self.prog.len() || visited[pc] == generation {
                continue;
            }
            visited[pc] = generation;
            match &self.prog[pc] {
                Inst::Jmp(to) => stack.push((*to, caps)),
                Inst::Split(a, b) => {
                    stack.push((*b, caps.clone()));
                    stack.push((*a, caps));
                }
                Inst::Save(slot) => {
                    let mut caps = caps;
                    if *slot < caps.len() {
                        std::rc::Rc::make_mut(&mut caps)[*slot] = Some(byte_pos);
                    }
                    stack.push((pc + 1, caps));
                }
                Inst::Assert(a) => {
                    if self.assert_holds(*a, text, byte_pos) {
                        stack.push((pc + 1, caps));
                    }
                }
                Inst::Pred(_) | Inst::Match => list.push(Thread { pc, caps }),
            }
        }
    }

    /// Leftmost-first search starting at or after byte `from`
    /// (must be a char boundary; rounded up otherwise).
    pub fn find_from(&self, text: &str, from: usize) -> Option<Match> {
        if text.len() > MAX_INPUT_BYTES {
            return None;
        }
        let mut start = from.min(text.len());
        while start < text.len() && !text.is_char_boundary(start) {
            start += 1;
        }
        let slot_count = (self.groups + 1) * 2;
        let mut visited = vec![0u32; self.prog.len()];
        let mut generation = 0u32;
        let mut clist: Vec<Thread> = Vec::new();
        let mut matched: Option<Captures> = None;

        // Positions to step through: each char boundary >= start,
        // plus EOF, iterated lazily. Materialising them into a Vec
        // made `find_iter` quadratic: every match rebuilt a
        // positions list for the whole remaining text. We seed a
        // new start thread at each position (lowest priority) until
        // a match is found; after that, only higher-priority
        // threads already running may extend it.
        let mut positions = text[start..]
            .char_indices()
            .map(|(i, _)| start + i)
            .chain(std::iter::once(text.len()))
            .peekable();

        while let Some(byte_pos) = positions.next() {
            generation = generation.wrapping_add(1);
            if matched.is_none() {
                let caps: Captures = std::rc::Rc::new(vec![None; slot_count]);
                // Seed into a scratch list, then append after existing
                // threads: earlier starts outrank later starts.
                let mut seeded = Vec::new();
                self.add_thread(
                    &mut seeded,
                    &mut visited,
                    generation,
                    0,
                    caps,
                    text,
                    byte_pos,
                );
                // Existing threads were added under the previous
                // generation; re-mark them so this step's closure
                // for stepped threads dedupes correctly. Simpler and
                // still correct: rebuild clist = old threads (their
                // pcs are already epsilon-closed for the *previous*
                // position; Pred/Match threads carry over as-is).
                for t in &clist {
                    if t.pc < visited.len() {
                        visited[t.pc] = generation;
                    }
                }
                clist.extend(seeded);
            }
            // Record a match if the highest-priority thread is Match;
            // lower-priority threads are cut (leftmost-first).
            if let Some(idx) = clist.iter().position(|t| self.prog[t.pc] == Inst::Match) {
                matched = Some(clist[idx].caps.clone());
                clist.truncate(idx);
                if clist.is_empty() {
                    break;
                }
            }
            let Some(&next_pos) = positions.peek() else {
                break;
            };
            let ch = text[byte_pos..].chars().next()?;
            let mut nlist: Vec<Thread> = Vec::new();
            let next_gen = generation.wrapping_add(1);
            for thread in clist.drain(..) {
                if let Inst::Pred(pred) = &self.prog[thread.pc] {
                    if pred.matches(ch) {
                        self.add_thread(
                            &mut nlist,
                            &mut visited,
                            next_gen,
                            thread.pc + 1,
                            thread.caps,
                            text,
                            next_pos,
                        );
                    }
                }
            }
            generation = next_gen;
            clist = nlist;
            if clist.is_empty() && matched.is_some() {
                break;
            }
        }

        let caps = matched?;
        let start = caps.first().copied().flatten()?;
        let end = caps.get(1).copied().flatten()?;
        let mut groups = Vec::with_capacity(self.groups + 1);
        for g in 0..=self.groups {
            let s = caps.get(g * 2).copied().flatten();
            let e = caps.get(g * 2 + 1).copied().flatten();
            groups.push(match (s, e) {
                (Some(s), Some(e)) if e >= s => Some((s, e)),
                _ => None,
            });
        }
        Some(Match { start, end, groups })
    }

    pub fn find(&self, text: &str) -> Option<Match> {
        self.find_from(text, 0)
    }
    pub fn is_match(&self, text: &str) -> bool {
        self.find(text).is_some()
    }

    /// All non-overlapping matches. Empty matches advance one char.
    pub fn find_iter(&self, text: &str, cap: usize) -> Vec<Match> {
        let cap = cap.min(MAX_MATCHES);
        let mut out = Vec::new();
        let mut from = 0usize;
        while out.len() < cap && from <= text.len() {
            match self.find_from(text, from) {
                Some(m) => {
                    let next = if m.end > m.start {
                        m.end
                    } else {
                        // Skip one char past an empty match.
                        text[m.end..]
                            .chars()
                            .next()
                            .map(|c| m.end + c.len_utf8())
                            .unwrap_or(text.len() + 1)
                    };
                    out.push(m);
                    from = next;
                }
                None => break,
            }
        }
        out
    }

    pub fn count(&self, text: &str) -> usize {
        // Exact count, not find_iter's storage cap reported
        // as the total (proof11). Counting stores nothing;
        // work stays bounded by the input cap.
        if text.len() > MAX_INPUT_BYTES {
            return 0;
        }
        let mut count = 0usize;
        let mut from = 0usize;
        while from <= text.len() {
            match self.find_from(text, from) {
                Some(m) => {
                    count += 1;
                    from = if m.end > m.start {
                        m.end
                    } else {
                        text[m.end..]
                            .chars()
                            .next()
                            .map(|c| m.end + c.len_utf8())
                            .unwrap_or(text.len() + 1)
                    };
                }
                None => break,
            }
        }
        count
    }

    /// Replace all matches; `$1`..`$9`, `$0`, `$$` and `${name}` in
    /// the replacement expand to captures (missing groups expand to
    /// nothing). Output is capped.
    pub fn replace_all(&self, text: &str, replacement: &str) -> String {
        // Over-cap input: find_iter would report no matches
        // and the tail-append below would echo the whole
        // oversized text as if replaced. Return it unchanged
        // explicitly — same bytes, honest path, no scan.
        if text.len() > MAX_INPUT_BYTES {
            return text.to_string();
        }
        let matches = self.find_iter(text, MAX_MATCHES);
        if matches.len() >= MAX_MATCHES {
            // One more match past the cap means replacing only
            // the capped prefix would return a partially
            // replaced document as success (proof11); refuse
            // whole by returning the input unchanged.
            if let Some(last) = matches.last() {
                let from = if last.end > last.start {
                    last.end
                } else {
                    text[last.end..]
                        .chars()
                        .next()
                        .map(|c| last.end + c.len_utf8())
                        .unwrap_or(text.len() + 1)
                };
                if from <= text.len() && self.find_from(text, from).is_some() {
                    return text.to_string();
                }
            }
        }
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        for m in &matches {
            if m.start < cursor {
                continue;
            }
            out.push_str(&text[cursor..m.start]);
            self.expand_replacement(replacement, text, m, &mut out);
            cursor = m.end;
            if out.len() > MAX_INPUT_BYTES {
                // Output cap hit mid-expansion: a truncated
                // result is not a successful replace; refuse
                // whole with the input unchanged (proof11).
                return text.to_string();
            }
        }
        // The tail append was unchecked (proof16): a match
        // at the start plus a near-cap tail returned output
        // far past MAX_INPUT_BYTES as success. Refuse whole,
        // like the mid-expansion cap above.
        let tail = &text[cursor.min(text.len())..];
        if out.len().saturating_add(tail.len()) > MAX_INPUT_BYTES {
            return text.to_string();
        }
        out.push_str(tail);
        out
    }

    fn expand_replacement(&self, repl: &str, text: &str, m: &Match, out: &mut String) {
        let mut chars = repl.chars().peekable();
        while let Some(c) = chars.next() {
            // Bound expansion itself: one match with a huge
            // replacement (or $0 of a huge match, repeated)
            // must not allocate past the output cap before
            // the caller's post-match check runs.
            if out.len() > MAX_INPUT_BYTES {
                return;
            }
            if c != '$' {
                out.push(c);
                continue;
            }
            match chars.peek().copied() {
                Some('$') => {
                    chars.next();
                    out.push('$');
                }
                Some('{') => {
                    chars.next();
                    let mut name = String::new();
                    for nc in chars.by_ref() {
                        if nc == '}' {
                            break;
                        }
                        name.push(nc);
                    }
                    if let Some(idx) = self.group_index(&name) {
                        if let Some(s) = m.group(text, idx) {
                            out.push_str(s);
                        }
                    }
                }
                Some(d) if d.is_ascii_digit() => {
                    chars.next();
                    let idx = d as usize - '0' as usize;
                    if let Some(s) = m.group(text, idx) {
                        out.push_str(s);
                    }
                }
                _ => out.push('$'),
            }
        }
    }

    /// Split text around matches (empty matches produce no split
    /// point inside a character; capped).
    pub fn split(&self, text: &str, cap: usize) -> Vec<String> {
        let mut out = Vec::new();
        let mut cursor = 0usize;
        for m in self.find_iter(text, cap.min(MAX_MATCHES)) {
            if m.start == m.end {
                continue;
            }
            out.push(text[cursor..m.start].to_string());
            cursor = m.end;
        }
        out.push(text[cursor.min(text.len())..].to_string());
        out
    }
}

/// Summary of a search, for agent/audit reporting (counts only).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RegexReport {
    pub matches: usize,
    pub first_start: Option<usize>,
    pub first_end: Option<usize>,
    pub groups: usize,
    pub instructions: usize,
    pub truncated: bool,
}

impl RegexReport {
    pub fn summary(&self) -> String {
        format!(
            "{} match(es), {} group(s), {} instruction(s){}",
            self.matches,
            self.groups,
            self.instructions,
            if self.truncated { " (truncated)" } else { "" }
        )
    }
}

pub fn search_report(pattern: &str, text: &str, cap: usize) -> Result<RegexReport, String> {
    let re = Regex::new(pattern)?;
    if text.len() > MAX_INPUT_BYTES {
        // No scan happened; never report that as "0 matches,
        // all clear".
        return Ok(RegexReport {
            matches: 0,
            first_start: None,
            first_end: None,
            groups: re.group_count(),
            instructions: re.instruction_count(),
            truncated: true,
        });
    }
    let matches = re.find_iter(text, cap.saturating_add(1));
    let mut truncated = matches.len() > cap;
    if !truncated && matches.len() >= MAX_MATCHES {
        // find_iter itself capped: probe for one more match
        // past the last reported one before claiming complete.
        if let Some(last) = matches.last() {
            let from = if last.end > last.start {
                last.end
            } else {
                text[last.end..]
                    .chars()
                    .next()
                    .map(|c| last.end + c.len_utf8())
                    .unwrap_or(text.len() + 1)
            };
            if from <= text.len() && re.find_from(text, from).is_some() {
                truncated = true;
            }
        }
    }
    let first = matches.first();
    Ok(RegexReport {
        matches: matches.len().min(cap),
        first_start: first.map(|m| m.start),
        first_end: first.map(|m| m.end),
        groups: re.group_count(),
        instructions: re.instruction_count(),
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find(pat: &str, text: &str) -> Option<(usize, usize)> {
        Regex::new(pat)
            .unwrap()
            .find(text)
            .map(|m| (m.start, m.end))
    }

    #[test]
    fn literal_search() {
        assert_eq!(find("world", "hello world"), Some((6, 11)));
        assert_eq!(find("xyz", "hello"), None);
    }

    #[test]
    fn dot_and_classes() {
        assert_eq!(find("h.llo", "hallo"), Some((0, 5)));
        assert_eq!(find("[a-c]+", "xyzabcab"), Some((3, 8)));
        assert_eq!(find("[^0-9]+", "123abc456"), Some((3, 6)));
        assert_eq!(find("[]a]+", "]a]b"), Some((0, 3)));
    }

    #[test]
    fn escapes() {
        assert_eq!(find(r"\d+", "ab123cd"), Some((2, 5)));
        assert_eq!(find(r"\w+", "  hi_1 !"), Some((2, 6)));
        assert_eq!(find(r"\s+", "a \t b"), Some((1, 4)));
        assert_eq!(find(r"a\.b", "a.b axb"), Some((0, 3)));
        assert_eq!(find(r"\D+", "12ab34"), Some((2, 4)));
    }

    #[test]
    fn anchors_and_boundaries() {
        assert_eq!(find("^abc", "abcdef"), Some((0, 3)));
        assert_eq!(find("^abc", "xabc"), None);
        assert_eq!(find("abc$", "xabc"), Some((1, 4)));
        assert_eq!(find(r"\bcat\b", "concatenate cat"), Some((12, 15)));
        assert_eq!(find(r"\Bcat", "concatenate"), Some((3, 6)));
    }

    #[test]
    fn alternation_leftmost_first() {
        // Perl semantics: first branch wins, not longest.
        assert_eq!(find("a|ab", "ab"), Some((0, 1)));
        assert_eq!(find("ab|a", "ab"), Some((0, 2)));
    }

    #[test]
    fn greedy_and_lazy() {
        assert_eq!(find("<.*>", "<a><b>"), Some((0, 6)));
        assert_eq!(find("<.*?>", "<a><b>"), Some((0, 3)));
        assert_eq!(find("a+", "aaa"), Some((0, 3)));
        assert_eq!(find("a+?", "aaa"), Some((0, 1)));
        assert_eq!(find("colou?r", "color colour"), Some((0, 5)));
    }

    #[test]
    fn bounded_repeats() {
        assert_eq!(find("a{2,3}", "aaaaa"), Some((0, 3)));
        assert_eq!(find("a{2,3}?", "aaaaa"), Some((0, 2)));
        assert_eq!(find("a{3}", "aaaaa"), Some((0, 3)));
        assert_eq!(find("a{2,}", "aaaaa"), Some((0, 5)));
        assert_eq!(find("a{2,4}b", "aaab"), Some((0, 4)));
        assert_eq!(find("x{0}", "abc"), Some((0, 0)));
        // Not a quantifier: literal braces.
        assert_eq!(find("a{b}", "a{b}"), Some((0, 4)));
    }

    #[test]
    fn nested_empty_repeats_hit_compile_budget() {
        // Chief repro: empty nodes emit nothing, so the instruction
        // cap alone never trips and expansion is ~1e9 iterations.
        assert!(Regex::new("(?:(?:(?:){1000}){1000}){1000}").is_err());
        assert!(Regex::new("(?:(?:){1000}){1000}").is_err());
        // Legit large-but-emitting expansion still compiles.
        assert!(Regex::new("a{1000}").is_ok());
        assert_eq!(find("(?:){1000}", "abc"), Some((0, 0)));
    }

    #[test]
    fn captures() {
        let re = Regex::new(r"(\d{4})-(\d{2})-(\d{2})").unwrap();
        let m = re.find("date: 2026-12-18!").unwrap();
        assert_eq!(m.group("date: 2026-12-18!", 1), Some("2026"));
        assert_eq!(m.group("date: 2026-12-18!", 2), Some("12"));
        assert_eq!(m.group("date: 2026-12-18!", 3), Some("18"));
    }

    #[test]
    fn named_and_noncapturing_groups() {
        let re = Regex::new(r"(?P<word>\w+)@(?:example)\.(?P<tld>\w+)").unwrap();
        let text = "mail bob@example.com end";
        let m = re.find(text).unwrap();
        assert_eq!(m.group(text, re.group_index("word").unwrap()), Some("bob"));
        assert_eq!(m.group(text, re.group_index("tld").unwrap()), Some("com"));
        assert_eq!(re.group_count(), 2);
    }

    #[test]
    fn optional_group_not_participating() {
        let re = Regex::new(r"a(b)?c").unwrap();
        let m = re.find("ac").unwrap();
        assert_eq!(m.group("ac", 1), None);
        let m2 = re.find("abc").unwrap();
        assert_eq!(m2.group("abc", 1), Some("b"));
    }

    #[test]
    fn find_iter_and_count() {
        let re = Regex::new(r"\d+").unwrap();
        let ms = re.find_iter("a1 b22 c333", 100);
        assert_eq!(ms.len(), 3);
        assert_eq!(ms[1].as_str("a1 b22 c333"), "22");
        assert_eq!(re.count("no digits"), 0);
        // Empty matches advance.
        let re2 = Regex::new("x*").unwrap();
        assert_eq!(re2.find_iter("ab", 100).len(), 3);
    }

    #[test]
    fn replace_all_with_captures() {
        let re = Regex::new(r"(\w+)@(\w+)").unwrap();
        assert_eq!(re.replace_all("bob@example", "$2/$1"), "example/bob");
        let re2 = Regex::new(r"(?P<y>\d{4})-(?P<m>\d{2})").unwrap();
        assert_eq!(re2.replace_all("2026-12", "${m}/${y}"), "12/2026");
        let re3 = Regex::new("a").unwrap();
        assert_eq!(re3.replace_all("banana", "$$"), "b$n$n$");
    }

    #[test]
    fn split_on_pattern() {
        let re = Regex::new(r"\s*,\s*").unwrap();
        assert_eq!(re.split("a, b ,c", 100), vec!["a", "b", "c"]);
    }

    #[test]
    fn catastrophic_pattern_is_linear() {
        // Classic ReDoS: backtrackers hang; Pike VM returns quickly.
        let re = Regex::new(r"(a+)+$").unwrap();
        let text = format!("{}b", "a".repeat(200));
        assert!(!re.is_match(&text));
        let re2 = Regex::new(r"(a|aa)+$").unwrap();
        assert!(!re2.is_match(&text));
        assert!(re.is_match(&"a".repeat(200)));
    }

    #[test]
    fn parse_errors() {
        for pat in [
            "(abc", "[abc", "a**", "*a", r"\1", "(?=a)b", "a{3,2}", "\\", "(?P<>a)",
        ] {
            assert!(Regex::new(pat).is_err(), "{pat}");
        }
    }

    #[test]
    fn unicode_text() {
        let re = Regex::new("café|☕+").unwrap();
        let text = "un café ☕☕!";
        let ms = re.find_iter(text, 10);
        assert_eq!(ms.len(), 2);
        assert_eq!(ms[1].as_str(text), "☕☕");
    }

    #[test]
    fn nested_groups_capture() {
        let re = Regex::new(r"((a)(b))+").unwrap();
        let m = re.find("xabab").unwrap();
        assert_eq!(m.group("xabab", 1), Some("ab"));
        assert_eq!(m.group("xabab", 2), Some("a"));
    }

    #[test]
    fn search_report_counts() {
        let r = search_report(r"\d+", "a1 b2 c3", 2).unwrap();
        assert_eq!(r.matches, 2);
        assert!(r.truncated);
        assert_eq!(r.first_start, Some(1));
        assert!(search_report("(", "x", 1).is_err());
    }

    #[test]
    fn caps_enforced() {
        assert!(Regex::new(&"a".repeat(MAX_PATTERN_BYTES + 1)).is_err());
        assert!(
            Regex::new("a{1001}").is_err() || Regex::new("a{1001}").unwrap().find("a").is_none()
        );
        let deep = format!("{}a{}", "(".repeat(200), ")".repeat(200));
        assert!(Regex::new(&deep).is_err());
    }

    #[test]
    fn empty_pattern_and_text() {
        assert_eq!(find("", "abc"), Some((0, 0)));
        assert_eq!(find("a*", ""), Some((0, 0)));
        assert_eq!(find("a+", ""), None);
    }

    #[test]
    fn find_iter_many_matches_scales_linearly() {
        // Regression: find_from rebuilt a positions Vec for the
        // whole remaining text per match, so `a` over N a's was
        // O(N^2) (~5e9 entries at this size). Completion of this
        // test in suite time is the scaling assertion.
        let text = "a".repeat(100_000);
        let re = Regex::new("a").unwrap();
        let ms = re.find_iter(&text, MAX_MATCHES);
        assert_eq!(ms.len(), 100_000);
        assert_eq!((ms[0].start, ms[0].end), (0, 1));
        assert_eq!((ms[99_999].start, ms[99_999].end), (99_999, 100_000));
        // Resuming mid-text and at EOF stays correct.
        assert_eq!(re.find_from(&text, 99_999).unwrap().start, 99_999);
        assert!(re.find_from(&text, 100_000).is_none());
        assert!(re.find_from(&text, usize::MAX).is_none());
    }

    #[test]
    fn star_of_group_backtracks_via_threads() {
        // Needs the NFA to give back characters: (a*)ab on "aaab".
        let re = Regex::new(r"(a*)ab").unwrap();
        let m = re.find("aaab").unwrap();
        assert_eq!((m.start, m.end), (0, 4));
        assert_eq!(m.group("aaab", 1), Some("aa"));
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_count_and_replace_not_silently_capped() {
        let re = Regex::new("a").unwrap();
        let text = "a".repeat(MAX_MATCHES + 5);
        assert_eq!(
            re.count(&text),
            MAX_MATCHES + 5,
            "count capped but reported exact"
        );
        // Replace past the match cap must refuse whole (unchanged),
        // not return a partially-replaced document as success.
        let out = re.replace_all(&text, "b");
        assert!(
            out == text || out == "b".repeat(MAX_MATCHES + 5),
            "partial replace: {} b's",
            out.matches('b').count()
        );
        // Ordinary replace still works.
        assert_eq!(re.replace_all("banana", "o"), "bonono");
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_class_escape_flood_capped() {
        let pattern = format!("[{}]", r"\D".repeat(4000));
        assert!(Regex::new(&pattern).is_err());
    }
}
