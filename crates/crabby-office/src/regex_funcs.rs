//! Excel `REGEXTEST` / `REGEXEXTRACT` / `REGEXREPLACE`
//! pattern engine: a bounded, pure-Rust backtracking regular
//! expression implementation (no new dependencies), written
//! for Sheets formula evaluation.
//!
//! Dialect (the PCRE core Excel exposes): literals, `.`,
//! character classes (ranges, negation, POSIX `[:alpha:]`
//! classes, `\d\w\s` and negations inside or outside),
//! anchors `^ $ \A \z \b \B`, capturing / non-capturing /
//! named groups, alternation, greedy and lazy quantifiers
//! (`* + ? {n} {n,} {n,m}`), backreferences (`\1`, `\k<name>`),
//! lookahead (`(?=...)`, `(?!...)`), inline flags (`(?i)`,
//! `(?i:...)`, also `m` multiline and `s` dotall), `\Q...\E`
//! literal quoting, and the usual character escapes
//! (`\n \r \t \f \v \0 \xHH \x{...} \uHHHH`).
//!
//! Honest limits: lookbehind, atomic grouping (parsed as a
//! plain non-capturing group), possessive quantifiers (parsed
//! as greedy) and `\K` are not supported — lookbehind is a
//! compile error, never a silent mis-match. Matching is
//! backtracking with a hard step budget, so a catastrophic
//! pattern (`(a+)+$` on a long non-match) exhausts the budget
//! and reports an error instead of hanging the recalc; the
//! sheet layer maps that to `#VALUE!`. Case-insensitive
//! comparison folds with Unicode lowercase. `\d` is a Unicode
//! decimal digit, `\w` is alphanumeric or `_`, `\s` is Unicode
//! whitespace. Positions are Unicode scalar (char) indices, so
//! a match never splits a character.

use std::cell::Cell;

/// Longest pattern accepted, in chars. Excel cell text caps at
/// 32,767 chars; a pattern anywhere near that is hostile or a
/// paste error, and the parser is recursive.
pub const MAX_PATTERN_CHARS: usize = 8_192;
/// Most capture groups accepted.
pub const MAX_GROUPS: usize = 256;
/// Backtracking step budget per search. Exhaustion is an
/// error (`#VALUE!` in the sheet), never a hang.
pub const MAX_STEPS: u64 = 2_000_000;
/// Most matches `find_all` will materialise (spill cap is
/// enforced again by the sheet layer).
pub const MAX_MATCHES: usize = 100_000;

#[derive(Clone, Copy, Default)]
struct Flags {
    ci: bool,
    multiline: bool,
    dotall: bool,
}

#[derive(Clone, Debug)]
enum ClassItem {
    Range(char, char),
    Digit(bool),
    Word(bool),
    Space(bool),
    Posix(&'static str, bool),
}

#[derive(Clone, Debug)]
enum Node {
    Empty,
    Char(char, bool),
    Any(bool),
    Class {
        negated: bool,
        ci: bool,
        items: Vec<ClassItem>,
    },
    StartText,
    EndText,
    StartLine(bool),
    EndLine(bool),
    WordBoundary(bool),
    Group(Option<usize>, Box<Node>),
    Alt(Vec<Node>),
    Concat(Vec<Node>),
    Repeat {
        node: Box<Node>,
        min: u32,
        max: Option<u32>,
        greedy: bool,
    },
    Backref(usize, bool),
    Lookahead(bool, Box<Node>),
}

pub struct Regex {
    root: Node,
    pub group_count: usize,
    names: Vec<Option<String>>,
}

/// One match: char-index range plus capture-group ranges
/// (`groups[0]` is group 1; `None` = did not participate).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Match {
    pub start: usize,
    pub end: usize,
    pub groups: Vec<Option<(usize, usize)>>,
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
    group_count: usize,
    names: Vec<Option<String>>,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn peek2(&self) -> Option<char> {
        self.chars.get(self.pos + 1).copied()
    }
    fn bump(&mut self) -> Option<char> {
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

    fn parse_alt(&mut self, flags: Flags) -> Result<Node, ()> {
        let mut branches = vec![self.parse_concat(flags)?];
        while self.eat('|') {
            branches.push(self.parse_concat(flags)?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap())
        } else {
            Ok(Node::Alt(branches))
        }
    }

    fn parse_concat(&mut self, mut flags: Flags) -> Result<Node, ()> {
        let mut nodes = Vec::new();
        loop {
            match self.peek() {
                None | Some('|') | Some(')') => break,
                _ => {}
            }
            // Inline flag directive `(?i)` / `(?i-m)`: applies
            // to the rest of the enclosing group.
            if self.peek() == Some('(') && self.peek2() == Some('?') {
                if let Some(new_flags) = self.try_flag_directive(flags)? {
                    flags = new_flags;
                    continue;
                }
            }
            let atom = self.parse_atom(flags)?;
            let atom = self.parse_quantifier(atom)?;
            nodes.push(atom);
        }
        match nodes.len() {
            0 => Ok(Node::Empty),
            1 => Ok(nodes.pop().unwrap()),
            _ => Ok(Node::Concat(nodes)),
        }
    }

    /// If the input at `(` is a bare flag directive, consume it
    /// and return the updated flags; `Ok(None)` = not one.
    fn try_flag_directive(&mut self, flags: Flags) -> Result<Option<Flags>, ()> {
        let save = self.pos;
        self.pos += 2; // (?
        let mut out = flags;
        let mut negate = false;
        let mut saw = false;
        loop {
            match self.peek() {
                Some(c @ ('i' | 'm' | 's' | 'x')) => {
                    saw = true;
                    self.pos += 1;
                    let value = !negate;
                    match c {
                        'i' => out.ci = value,
                        'm' => out.multiline = value,
                        's' => out.dotall = value,
                        // `x` (extended) is accepted but not
                        // implemented as whitespace skipping;
                        // refuse rather than mis-match.
                        _ => return Err(()),
                    }
                }
                Some('-') if !negate => {
                    negate = true;
                    self.pos += 1;
                }
                Some(')') if saw => {
                    self.pos += 1;
                    return Ok(Some(out));
                }
                _ => {
                    self.pos = save;
                    return Ok(None);
                }
            }
        }
    }

    fn parse_quantifier(&mut self, atom: Node) -> Result<Node, ()> {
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
            Some('{') => match self.try_brace_quantifier()? {
                Some(bounds) => bounds,
                None => return Ok(atom),
            },
            _ => return Ok(atom),
        };
        if matches!(
            atom,
            Node::StartText
                | Node::EndText
                | Node::StartLine(_)
                | Node::EndLine(_)
                | Node::WordBoundary(_)
                | Node::Lookahead(..)
        ) {
            return Err(());
        }
        let mut greedy = true;
        match self.peek() {
            Some('?') => {
                greedy = false;
                self.pos += 1;
            }
            // Possessive marker: parsed as greedy (documented
            // limit); semantics differ only where backtracking
            // into the repeat would be needed.
            Some('+') => {
                self.pos += 1;
            }
            _ => {}
        }
        Ok(Node::Repeat {
            node: Box::new(atom),
            min,
            max,
            greedy,
        })
    }

    /// `{n}`, `{n,}`, `{n,m}` at the cursor; `Ok(None)` when the
    /// brace is not quantifier syntax (a literal `{`, as PCRE).
    fn try_brace_quantifier(&mut self) -> Result<Option<(u32, Option<u32>)>, ()> {
        let save = self.pos;
        self.pos += 1; // {
        let read_num = |p: &mut Parser| -> Option<u32> {
            let start = p.pos;
            let mut value: u64 = 0;
            while let Some(c) = p.peek() {
                if let Some(d) = c.to_digit(10) {
                    value = value * 10 + u64::from(d);
                    if value > 100_000 {
                        return None;
                    }
                    p.pos += 1;
                } else {
                    break;
                }
            }
            if p.pos == start {
                None
            } else {
                Some(value as u32)
            }
        };
        let Some(min) = read_num(self) else {
            self.pos = save;
            return Ok(None);
        };
        let max = if self.eat(',') {
            if self.peek() == Some('}') {
                None
            } else {
                match read_num(self) {
                    Some(m) => Some(m),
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
                return Err(());
            }
        }
        Ok(Some((min, max)))
    }

    fn parse_atom(&mut self, flags: Flags) -> Result<Node, ()> {
        match self.bump().ok_or(())? {
            '.' => Ok(Node::Any(flags.dotall)),
            '^' => Ok(Node::StartLine(flags.multiline)),
            '$' => Ok(Node::EndLine(flags.multiline)),
            '(' => self.parse_group(flags),
            '[' => self.parse_class(flags),
            '\\' => self.parse_escape(flags, false),
            c @ ('*' | '+' | '?') => {
                let _ = c;
                Err(())
            }
            c => Ok(Node::Char(c, flags.ci)),
        }
    }

    fn parse_group(&mut self, flags: Flags) -> Result<Node, ()> {
        let mut capture = true;
        let mut name: Option<String> = None;
        let mut inner_flags = flags;
        if self.eat('?') {
            match self.peek() {
                Some(':') => {
                    self.pos += 1;
                    capture = false;
                }
                Some('=') => {
                    self.pos += 1;
                    let inner = self.parse_alt(flags)?;
                    if !self.eat(')') {
                        return Err(());
                    }
                    return Ok(Node::Lookahead(false, Box::new(inner)));
                }
                Some('!') => {
                    self.pos += 1;
                    let inner = self.parse_alt(flags)?;
                    if !self.eat(')') {
                        return Err(());
                    }
                    return Ok(Node::Lookahead(true, Box::new(inner)));
                }
                Some('<') => {
                    // (?<name>...) capture, or lookbehind
                    // (?<= / (?<! which is refused.
                    if matches!(self.peek2(), Some('=') | Some('!')) {
                        return Err(());
                    }
                    self.pos += 1;
                    name = Some(self.read_group_name('>')?);
                }
                Some('\'') => {
                    self.pos += 1;
                    name = Some(self.read_group_name('\'')?);
                }
                Some('P') if self.peek2() == Some('<') => {
                    self.pos += 2;
                    name = Some(self.read_group_name('>')?);
                }
                Some('>') => {
                    // Atomic group: parsed as non-capturing
                    // (documented limit).
                    self.pos += 1;
                    capture = false;
                }
                Some(c) if "ims-".contains(c) => {
                    // Scoped flags (?i:...) / (?i-m:...).
                    let mut negate = false;
                    loop {
                        match self.bump() {
                            Some(f @ ('i' | 'm' | 's')) => {
                                let value = !negate;
                                match f {
                                    'i' => inner_flags.ci = value,
                                    'm' => inner_flags.multiline = value,
                                    _ => inner_flags.dotall = value,
                                }
                            }
                            Some('-') if !negate => negate = true,
                            Some(':') => break,
                            _ => return Err(()),
                        }
                    }
                    capture = false;
                }
                _ => return Err(()),
            }
        }
        let index = if capture {
            self.group_count += 1;
            if self.group_count > MAX_GROUPS {
                return Err(());
            }
            self.names.push(name);
            Some(self.group_count)
        } else {
            None
        };
        let inner = self.parse_alt(inner_flags)?;
        if !self.eat(')') {
            return Err(());
        }
        Ok(Node::Group(index, Box::new(inner)))
    }

    fn read_group_name(&mut self, close: char) -> Result<String, ()> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c == close {
                break;
            }
            if !(c.is_alphanumeric() || c == '_') {
                return Err(());
            }
            self.pos += 1;
        }
        if self.pos == start || !self.eat(close) {
            return Err(());
        }
        Ok(self.chars[start..self.pos - 1].iter().collect())
    }

    fn parse_class(&mut self, flags: Flags) -> Result<Node, ()> {
        let negated = self.eat('^');
        let mut items: Vec<ClassItem> = Vec::new();
        let mut first = true;
        loop {
            match self.peek() {
                None => return Err(()),
                Some(']') if !first => {
                    self.pos += 1;
                    break;
                }
                _ => {}
            }
            first = false;
            // POSIX class [:alpha:] / [:^alpha:].
            if self.peek() == Some('[') && self.peek2() == Some(':') {
                if let Some(item) = self.try_posix_class()? {
                    items.push(item);
                    continue;
                }
            }
            let lo = self.parse_class_char(flags)?;
            match lo {
                ClassChar::Item(item) => items.push(item),
                ClassChar::Ch(c) => {
                    if self.peek() == Some('-')
                        && self.peek2().is_some()
                        && self.peek2() != Some(']')
                    {
                        self.pos += 1; // -
                        let hi = match self.parse_class_char(flags)? {
                            ClassChar::Ch(h) => h,
                            ClassChar::Item(_) => return Err(()),
                        };
                        if hi < c {
                            return Err(());
                        }
                        items.push(ClassItem::Range(c, hi));
                    } else {
                        items.push(ClassItem::Range(c, c));
                    }
                }
            }
        }
        if items.is_empty() {
            return Err(());
        }
        Ok(Node::Class {
            negated,
            ci: flags.ci,
            items,
        })
    }

    fn try_posix_class(&mut self) -> Result<Option<ClassItem>, ()> {
        let save = self.pos;
        self.pos += 2; // [:
        let negated = self.eat('^');
        let start = self.pos;
        while self.peek().is_some_and(|c| c.is_ascii_alphabetic()) {
            self.pos += 1;
        }
        let name: String = self.chars[start..self.pos].iter().collect();
        if !(self.eat(':') && self.eat(']')) {
            self.pos = save;
            return Ok(None);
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
            "word" => "word",
            _ => return Err(()),
        };
        Ok(Some(ClassItem::Posix(known, negated)))
    }

    fn parse_class_char(&mut self, flags: Flags) -> Result<ClassChar, ()> {
        let c = self.bump().ok_or(())?;
        if c != '\\' {
            return Ok(ClassChar::Ch(c));
        }
        match self.parse_escape(flags, true)? {
            Node::Char(ch, _) => Ok(ClassChar::Ch(ch)),
            Node::Class { items, .. } if items.len() == 1 => {
                Ok(ClassChar::Item(items.into_iter().next().unwrap()))
            }
            _ => Err(()),
        }
    }

    /// Escape after a consumed `\`. `in_class` restricts the
    /// result to a single char or class item.
    fn parse_escape(&mut self, flags: Flags, in_class: bool) -> Result<Node, ()> {
        let c = self.bump().ok_or(())?;
        let class = |item: ClassItem| Node::Class {
            negated: false,
            ci: flags.ci,
            items: vec![item],
        };
        let node = match c {
            'd' => class(ClassItem::Digit(false)),
            'D' => class(ClassItem::Digit(true)),
            'w' => class(ClassItem::Word(false)),
            'W' => class(ClassItem::Word(true)),
            's' => class(ClassItem::Space(false)),
            'S' => class(ClassItem::Space(true)),
            'n' => Node::Char('\n', false),
            'r' => Node::Char('\r', false),
            't' => Node::Char('\t', false),
            'f' => Node::Char('\u{c}', false),
            'v' => Node::Char('\u{b}', false),
            'a' => Node::Char('\u{7}', false),
            'e' => Node::Char('\u{1b}', false),
            'b' if !in_class => Node::WordBoundary(false),
            'B' if !in_class => Node::WordBoundary(true),
            'b' => Node::Char('\u{8}', false),
            'A' if !in_class => Node::StartText,
            'z' if !in_class => Node::EndText,
            'Z' if !in_class => Node::EndLine(false),
            'x' => Node::Char(self.read_hex_escape()?, false),
            'u' => Node::Char(self.read_unicode_escape()?, false),
            'Q' if !in_class => {
                // \Q...\E literal run.
                let mut nodes = Vec::new();
                loop {
                    match self.peek() {
                        None => break,
                        Some('\\') if self.peek2() == Some('E') => {
                            self.pos += 2;
                            break;
                        }
                        Some(ch) => {
                            self.pos += 1;
                            nodes.push(Node::Char(ch, flags.ci));
                        }
                    }
                }
                match nodes.len() {
                    0 => Node::Empty,
                    1 => nodes.pop().unwrap(),
                    _ => Node::Concat(nodes),
                }
            }
            'k' if !in_class => {
                // \k<name> / \k'name' backreference; resolved
                // after parsing via a placeholder group index
                // encoded by name lookup at compile end. Names
                // must already be defined (Excel/PCRE allow
                // forward refs; a forward name is an error
                // here, documented in GAPS).
                let close = match self.bump() {
                    Some('<') => '>',
                    Some('\'') => '\'',
                    _ => return Err(()),
                };
                let name = self.read_group_name(close)?;
                let idx = self
                    .names
                    .iter()
                    .position(|n| n.as_deref() == Some(name.as_str()))
                    .ok_or(())?;
                Node::Backref(idx + 1, flags.ci)
            }
            '0' => {
                // Octal escape \0, \012, \077 (up to 3 digits
                // total including the leading zero).
                let mut value: u32 = 0;
                let mut digits = 1;
                while digits < 3 {
                    match self.peek().and_then(|d| d.to_digit(8)) {
                        Some(d) => {
                            value = value * 8 + d;
                            digits += 1;
                            self.pos += 1;
                        }
                        None => break,
                    }
                }
                Node::Char(char::from_u32(value).ok_or(())?, false)
            }
            '1'..='9' if !in_class => Node::Backref(c.to_digit(10).unwrap() as usize, flags.ci),
            c if c.is_ascii_punctuation() || c == ' ' => Node::Char(c, flags.ci),
            _ => return Err(()),
        };
        Ok(node)
    }

    fn read_hex_escape(&mut self) -> Result<char, ()> {
        if self.eat('{') {
            let start = self.pos;
            let mut value: u64 = 0;
            while let Some(d) = self.peek().and_then(|c| c.to_digit(16)) {
                value = value * 16 + u64::from(d);
                if value > 0x10_FFFF {
                    return Err(());
                }
                self.pos += 1;
            }
            if self.pos == start || !self.eat('}') {
                return Err(());
            }
            char::from_u32(value as u32).ok_or(())
        } else {
            let mut value: u32 = 0;
            for _ in 0..2 {
                let d = self.bump().and_then(|c| c.to_digit(16)).ok_or(())?;
                value = value * 16 + d;
            }
            char::from_u32(value).ok_or(())
        }
    }

    fn read_unicode_escape(&mut self) -> Result<char, ()> {
        if self.peek() == Some('{') {
            return self.read_hex_escape();
        }
        let mut value: u32 = 0;
        for _ in 0..4 {
            let d = self.bump().and_then(|c| c.to_digit(16)).ok_or(())?;
            value = value * 16 + d;
        }
        char::from_u32(value).ok_or(())
    }
}

enum ClassChar {
    Ch(char),
    Item(ClassItem),
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn class_item_matches(item: &ClassItem, c: char) -> bool {
    match item {
        ClassItem::Range(lo, hi) => *lo <= c && c <= *hi,
        ClassItem::Digit(neg) => (c.to_digit(10).is_some()) != *neg,
        ClassItem::Word(neg) => is_word(c) != *neg,
        ClassItem::Space(neg) => c.is_whitespace() != *neg,
        ClassItem::Posix(name, neg) => {
            let hit = match *name {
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
                "word" => is_word(c),
                _ => false,
            };
            hit != *neg
        }
    }
}

fn char_eq(a: char, b: char, ci: bool) -> bool {
    a == b || (ci && a.to_lowercase().eq(b.to_lowercase()))
}

struct Ctx<'a> {
    text: &'a [char],
    steps: Cell<u64>,
    exceeded: Cell<bool>,
}

impl Ctx<'_> {
    fn step(&self) -> bool {
        let n = self.steps.get() + 1;
        self.steps.set(n);
        if n > MAX_STEPS {
            self.exceeded.set(true);
            false
        } else {
            true
        }
    }
}

type Caps = Vec<Option<(usize, usize)>>;
type Cont<'a> = &'a dyn Fn(&Ctx, usize, &mut Caps) -> bool;

fn match_node(node: &Node, ctx: &Ctx, pos: usize, caps: &mut Caps, k: Cont) -> bool {
    if !ctx.step() {
        return false;
    }
    match node {
        Node::Empty => k(ctx, pos, caps),
        Node::Char(c, ci) => {
            pos < ctx.text.len() && char_eq(ctx.text[pos], *c, *ci) && k(ctx, pos + 1, caps)
        }
        Node::Any(dotall) => {
            pos < ctx.text.len() && (*dotall || ctx.text[pos] != '\n') && k(ctx, pos + 1, caps)
        }
        Node::Class { negated, ci, items } => {
            if pos >= ctx.text.len() {
                return false;
            }
            let c = ctx.text[pos];
            let mut hit = items.iter().any(|item| class_item_matches(item, c));
            if !hit && *ci {
                // Folded variants: check lower/upper forms of
                // the text char against the class ranges.
                hit = c
                    .to_lowercase()
                    .chain(c.to_uppercase())
                    .any(|v| items.iter().any(|item| class_item_matches(item, v)));
            }
            (hit != *negated) && k(ctx, pos + 1, caps)
        }
        Node::StartText => pos == 0 && k(ctx, pos, caps),
        Node::EndText => pos == ctx.text.len() && k(ctx, pos, caps),
        Node::StartLine(multiline) => {
            (pos == 0 || (*multiline && ctx.text[pos - 1] == '\n')) && k(ctx, pos, caps)
        }
        Node::EndLine(multiline) => {
            let at_end = pos == ctx.text.len()
                || (pos + 1 == ctx.text.len() && ctx.text[pos] == '\n')
                || (*multiline && pos < ctx.text.len() && ctx.text[pos] == '\n');
            at_end && k(ctx, pos, caps)
        }
        Node::WordBoundary(negated) => {
            let before = pos > 0 && is_word(ctx.text[pos - 1]);
            let after = pos < ctx.text.len() && is_word(ctx.text[pos]);
            ((before != after) != *negated) && k(ctx, pos, caps)
        }
        Node::Group(index, inner) => match index {
            None => match_node(inner, ctx, pos, caps, k),
            Some(idx) => {
                let slot = idx - 1;
                let saved = caps[slot];
                let matched = match_node(inner, ctx, pos, caps, &|ctx, end, caps| {
                    let prev = caps[slot];
                    caps[slot] = Some((pos, end));
                    if k(ctx, end, caps) {
                        true
                    } else {
                        caps[slot] = prev;
                        false
                    }
                });
                if !matched {
                    caps[slot] = saved;
                }
                matched
            }
        },
        Node::Alt(branches) => {
            for branch in branches {
                let saved = caps.clone();
                if match_node(branch, ctx, pos, caps, k) {
                    return true;
                }
                *caps = saved;
                if ctx.exceeded.get() {
                    return false;
                }
            }
            false
        }
        Node::Concat(nodes) => match_concat(nodes, 0, ctx, pos, caps, k),
        Node::Repeat {
            node,
            min,
            max,
            greedy,
        } => match_repeat(node, *min, *max, *greedy, 0, ctx, pos, caps, k),
        Node::Backref(idx, ci) => {
            let Some(Some((start, end))) = caps.get(idx - 1).copied() else {
                // A backreference to a group that has not
                // participated matches empty (PCRE behaviour
                // for an unset group in this position is a
                // failure in some modes; Excel follows the
                // empty-match convention for optional groups).
                return k(ctx, pos, caps);
            };
            let len = end - start;
            if pos + len > ctx.text.len() {
                return false;
            }
            let hit = (0..len).all(|i| char_eq(ctx.text[pos + i], ctx.text[start + i], *ci));
            hit && k(ctx, pos + len, caps)
        }
        Node::Lookahead(negated, inner) => {
            let saved = caps.clone();
            let hit = match_node(inner, ctx, pos, caps, &|_, _, _| true);
            if *negated {
                *caps = saved;
                !hit && !ctx.exceeded.get() && k(ctx, pos, caps)
            } else {
                hit && k(ctx, pos, caps)
            }
        }
    }
}

fn match_concat(
    nodes: &[Node],
    index: usize,
    ctx: &Ctx,
    pos: usize,
    caps: &mut Caps,
    k: Cont,
) -> bool {
    if index == nodes.len() {
        return k(ctx, pos, caps);
    }
    match_node(&nodes[index], ctx, pos, caps, &|ctx, next, caps| {
        match_concat(nodes, index + 1, ctx, next, caps, k)
    })
}

#[allow(clippy::too_many_arguments)]
fn match_repeat(
    node: &Node,
    min: u32,
    max: Option<u32>,
    greedy: bool,
    count: u32,
    ctx: &Ctx,
    pos: usize,
    caps: &mut Caps,
    k: Cont,
) -> bool {
    if !ctx.step() {
        return false;
    }
    let can_more = max.is_none_or(|m| count < m);
    let try_more = |ctx: &Ctx, caps: &mut Caps| -> bool {
        if !can_more {
            return false;
        }
        let saved = caps.clone();
        let matched = match_node(node, ctx, pos, caps, &|ctx, next, caps| {
            if next == pos {
                // Empty iteration: repeating it cannot make
                // progress; it satisfies any remaining minimum
                // (empty matches) and hands over.
                return k(ctx, pos, caps);
            }
            match_repeat(node, min, max, greedy, count + 1, ctx, next, caps, k)
        });
        if !matched {
            *caps = saved;
        }
        matched
    };
    if count < min {
        try_more(ctx, caps)
    } else if greedy {
        try_more(ctx, caps) || k(ctx, pos, caps)
    } else {
        k(ctx, pos, caps) || try_more(ctx, caps)
    }
}

fn validate_backrefs(node: &Node, group_count: usize) -> Result<(), ()> {
    match node {
        Node::Backref(idx, _) if *idx > group_count => Err(()),
        Node::Group(_, inner) | Node::Lookahead(_, inner) => validate_backrefs(inner, group_count),
        Node::Alt(branches) | Node::Concat(branches) => branches
            .iter()
            .try_for_each(|n| validate_backrefs(n, group_count)),
        Node::Repeat { node, .. } => validate_backrefs(node, group_count),
        _ => Ok(()),
    }
}

impl Regex {
    /// Compile `pattern`; `case_insensitive` is the sheet's
    /// `case_sensitivity` argument (inline `(?i)` / `(?-i)`
    /// still override locally). `Err(())` = invalid pattern or
    /// past a cap; the sheet maps it to `#VALUE!`.
    pub fn compile(pattern: &str, case_insensitive: bool) -> Result<Regex, ()> {
        let chars: Vec<char> = pattern.chars().collect();
        if chars.len() > MAX_PATTERN_CHARS {
            return Err(());
        }
        let mut parser = Parser {
            chars,
            pos: 0,
            group_count: 0,
            names: Vec::new(),
        };
        let flags = Flags {
            ci: case_insensitive,
            ..Flags::default()
        };
        let root = parser.parse_alt(flags)?;
        if parser.pos != parser.chars.len() {
            return Err(());
        }
        validate_backrefs(&root, parser.group_count)?;
        Ok(Regex {
            root,
            group_count: parser.group_count,
            names: parser.names,
        })
    }

    fn search_from(&self, text: &[char], from: usize) -> Result<Option<Match>, ()> {
        let ctx = Ctx {
            text,
            steps: Cell::new(0),
            exceeded: Cell::new(false),
        };
        for start in from..=text.len() {
            let mut caps: Caps = vec![None; self.group_count];
            let end_found: Cell<Option<usize>> = Cell::new(None);
            let matched = match_node(&self.root, &ctx, start, &mut caps, &|_, end, _| {
                end_found.set(Some(end));
                true
            });
            if ctx.exceeded.get() {
                return Err(());
            }
            if matched {
                return Ok(Some(Match {
                    start,
                    end: end_found.get().unwrap_or(start),
                    groups: caps,
                }));
            }
        }
        Ok(None)
    }

    pub fn is_match(&self, text: &str) -> Result<bool, ()> {
        let chars: Vec<char> = text.chars().collect();
        Ok(self.search_from(&chars, 0)?.is_some())
    }

    pub fn find_first(&self, text: &str) -> Result<Option<Match>, ()> {
        let chars: Vec<char> = text.chars().collect();
        self.search_from(&chars, 0)
    }

    /// All non-overlapping matches, left to right. An empty
    /// match advances one char (and is itself reported), the
    /// PCRE global-search convention.
    pub fn find_all(&self, text: &str) -> Result<Vec<Match>, ()> {
        let chars: Vec<char> = text.chars().collect();
        let mut out = Vec::new();
        let mut from = 0usize;
        while from <= chars.len() {
            let Some(m) = self.search_from(&chars, from)? else {
                break;
            };
            from = if m.end > m.start { m.end } else { m.end + 1 };
            out.push(m);
            if out.len() > MAX_MATCHES {
                return Err(());
            }
        }
        Ok(out)
    }

    /// Excel `REGEXREPLACE` core: `occurrence` 0 replaces
    /// every match, `n > 0` only the n-th, `n < 0` counts
    /// from the end. An occurrence past the match count
    /// leaves the text unchanged. Replacement references:
    /// `$0` / `$&` whole match, `$1`..`$99` groups (two digits
    /// when that group exists), `${name}` named groups, `$$`
    /// a literal dollar; a group that did not participate
    /// expands to empty.
    pub fn replace(&self, text: &str, replacement: &str, occurrence: i64) -> Result<String, ()> {
        let chars: Vec<char> = text.chars().collect();
        let matches = self.find_all(text)?;
        if matches.is_empty() {
            return Ok(text.to_string());
        }
        let chosen: Vec<bool> = matches
            .iter()
            .enumerate()
            .map(|(i, _)| {
                occurrence == 0
                    || (occurrence > 0 && i as i64 == occurrence - 1)
                    || (occurrence < 0 && i as i64 == matches.len() as i64 + occurrence)
            })
            .collect();
        let mut out = String::new();
        let mut cursor = 0usize;
        for (m, &take) in matches.iter().zip(&chosen) {
            out.extend(&chars[cursor..m.start]);
            if take {
                out.push_str(&self.expand(replacement, &chars, m));
            } else {
                out.extend(&chars[m.start..m.end]);
            }
            cursor = m.end;
        }
        out.extend(&chars[cursor..]);
        Ok(out)
    }

    fn expand(&self, replacement: &str, text: &[char], m: &Match) -> String {
        let chars: Vec<char> = replacement.chars().collect();
        let mut out = String::new();
        let mut i = 0usize;
        let group_text = |idx: usize, out: &mut String| {
            if idx == 0 {
                out.extend(&text[m.start..m.end]);
            } else if let Some(Some((s, e))) = m.groups.get(idx - 1) {
                out.extend(&text[*s..*e]);
            }
        };
        while i < chars.len() {
            if chars[i] != '$' || i + 1 >= chars.len() {
                out.push(chars[i]);
                i += 1;
                continue;
            }
            let next = chars[i + 1];
            match next {
                '$' => {
                    out.push('$');
                    i += 2;
                }
                '&' => {
                    group_text(0, &mut out);
                    i += 2;
                }
                '{' => {
                    let mut j = i + 2;
                    while j < chars.len() && chars[j] != '}' {
                        j += 1;
                    }
                    if j >= chars.len() {
                        out.push('$');
                        i += 1;
                        continue;
                    }
                    let name: String = chars[i + 2..j].iter().collect();
                    if let Ok(idx) = name.parse::<usize>() {
                        group_text(idx, &mut out);
                    } else if let Some(idx) = self
                        .names
                        .iter()
                        .position(|n| n.as_deref() == Some(name.as_str()))
                    {
                        group_text(idx + 1, &mut out);
                    }
                    i = j + 1;
                }
                d if d.is_ascii_digit() => {
                    let one = d.to_digit(10).unwrap() as usize;
                    let two = chars
                        .get(i + 2)
                        .and_then(|c| c.to_digit(10))
                        .map(|d2| one * 10 + d2 as usize);
                    match two {
                        Some(t) if t >= 1 && t <= self.group_count => {
                            group_text(t, &mut out);
                            i += 3;
                        }
                        _ => {
                            group_text(one, &mut out);
                            i += 2;
                        }
                    }
                }
                _ => {
                    out.push('$');
                    i += 1;
                }
            }
        }
        out
    }
}

/// Slice `text` by char indices (a match range).
pub fn slice_chars(text: &str, start: usize, end: usize) -> String {
    text.chars().skip(start).take(end - start).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn first(pattern: &str, text: &str) -> Option<String> {
        let re = Regex::compile(pattern, false).unwrap();
        re.find_first(text)
            .unwrap()
            .map(|m| slice_chars(text, m.start, m.end))
    }

    #[test]
    fn basics_classes_anchors_quantifiers() {
        assert_eq!(first(r"\d+", "ab123cd").as_deref(), Some("123"));
        assert_eq!(
            first(r"^\w+@\w+\.\w+$", "a@b.co").as_deref(),
            Some("a@b.co")
        );
        assert_eq!(first(r"^\w+@\w+$", "a@b.co"), None);
        assert_eq!(first(r"[a-c]{2,3}", "xabcy").as_deref(), Some("abc"));
        assert_eq!(first(r"[^0-9]+", "123abc456").as_deref(), Some("abc"));
        assert_eq!(first(r"a+?", "aaa").as_deref(), Some("a"));
        assert_eq!(first(r"<.*>", "<a><b>").as_deref(), Some("<a><b>"));
        assert_eq!(first(r"<.*?>", "<a><b>").as_deref(), Some("<a>"));
        assert_eq!(first(r"[]a]+", "]a]b").as_deref(), Some("]a]"));
        assert_eq!(first(r"[[:alpha:]]+", "12ab34").as_deref(), Some("ab"));
        assert_eq!(first(r"\bcat\b", "concatenate cat").as_deref(), Some("cat"));
        assert_eq!(first(r"colou?r", "color").as_deref(), Some("color"));
        assert_eq!(first(r"a{2,}", "baaaa").as_deref(), Some("aaaa"));
        assert_eq!(first(r"x{3}", "xx"), None);
        assert_eq!(first(r"a{", "a{").as_deref(), Some("a{"));
    }

    #[test]
    fn groups_alternation_backrefs_lookahead() {
        let re = Regex::compile(r"(\d{4})-(\d{2})-(\d{2})", false).unwrap();
        let m = re.find_first("on 2026-12-22 ok").unwrap().unwrap();
        let groups: Vec<String> = m
            .groups
            .iter()
            .map(|g| {
                let (s, e) = g.unwrap();
                slice_chars("on 2026-12-22 ok", s, e)
            })
            .collect();
        assert_eq!(groups, vec!["2026", "12", "22"]);
        assert_eq!(first(r"(cat|dog)s?", "hot dogs").as_deref(), Some("dogs"));
        assert_eq!(
            first(r"(\w+) \1", "the the cat").as_deref(),
            Some("the the")
        );
        assert_eq!(
            first(r"\d+(?= dollars)", "42 dollars").as_deref(),
            Some("42")
        );
        assert_eq!(first(r"\d+(?! dollars)", "42 euros").as_deref(), Some("42"));
        assert_eq!(
            first(r"(?<word>\w+) \k<word>", "go go").as_deref(),
            Some("go go")
        );
        // Optional group that did not participate.
        let re = Regex::compile(r"(a)|(b)", false).unwrap();
        let m = re.find_first("b").unwrap().unwrap();
        assert_eq!(m.groups, vec![None, Some((0, 1))]);
    }

    #[test]
    fn case_flags_and_modes() {
        assert!(Regex::compile("abc", true)
            .unwrap()
            .is_match("ABC")
            .unwrap());
        assert!(!Regex::compile("abc", false)
            .unwrap()
            .is_match("ABC")
            .unwrap());
        assert_eq!(first(r"(?i)abc", "ABC").as_deref(), Some("ABC"));
        assert_eq!(first(r"(?i:a)b", "Ab").as_deref(), Some("Ab"));
        assert_eq!(first(r"(?i:a)b", "AB"), None);
        assert_eq!(first(r"[a-f]+", "ABCDEF").as_deref(), None);
        let re = Regex::compile(r"[a-f]+", true).unwrap();
        assert!(re.is_match("ABCDEF").unwrap());
        assert_eq!(first(r"(?m)^b", "a\nb").as_deref(), Some("b"));
        assert_eq!(first(r"^b", "a\nb"), None);
        assert_eq!(first(r"(?s)a.b", "a\nb").as_deref(), Some("a\nb"));
        assert_eq!(first(r"a.b", "a\nb"), None);
        assert_eq!(first(r"a$", "a\n").as_deref(), Some("a"));
    }

    #[test]
    fn find_all_and_replace() {
        let re = Regex::compile(r"\d+", false).unwrap();
        let all: Vec<String> = re
            .find_all("a1 b22 c333")
            .unwrap()
            .iter()
            .map(|m| slice_chars("a1 b22 c333", m.start, m.end))
            .collect();
        assert_eq!(all, vec!["1", "22", "333"]);
        assert_eq!(re.replace("a1 b22", "[$0]", 0).unwrap(), "a[1] b[22]");
        assert_eq!(re.replace("a1 b22 c333", "X", 2).unwrap(), "a1 bX c333");
        assert_eq!(re.replace("a1 b22 c333", "X", -1).unwrap(), "a1 b22 cX");
        assert_eq!(re.replace("a1", "X", 9).unwrap(), "a1");
        let re = Regex::compile(r"(\w+)@(\w+)", false).unwrap();
        assert_eq!(
            re.replace("user@host", "$2/$1 $$ $&", 0).unwrap(),
            "host/user $ user@host"
        );
        let re = Regex::compile(r"(?<y>\d{4})-(?<m>\d{2})", false).unwrap();
        assert_eq!(re.replace("2026-12", "${m}/${y}", 0).unwrap(), "12/2026");
        // Empty matches terminate and interleave.
        let re = Regex::compile(r"x*", false).unwrap();
        assert_eq!(re.replace("ab", "-", 0).unwrap(), "-a-b-");
    }

    #[test]
    fn invalid_patterns_and_budget() {
        for bad in [
            "(", "[a-", "a**", "*a", r"(?<=a)b", r"\y", "(?P<>a)", "a{3,2}", r"\2", "[z-a]",
        ] {
            assert!(Regex::compile(bad, false).is_err(), "{bad}");
        }
        // Catastrophic backtracking exhausts the budget as an
        // error instead of hanging.
        let re = Regex::compile(r"(a+)+$", false).unwrap();
        let text = format!("{}b", "a".repeat(40));
        assert!(re.is_match(&text).is_err());
        // Escapes and literal quoting.
        assert_eq!(first(r"\Qa.b\E", "a.b").as_deref(), Some("a.b"));
        assert_eq!(first(r"\x41B", "AB").as_deref(), Some("AB"));
        assert_eq!(first("caf\\u00e9", "café").as_deref(), Some("café"));
    }
}
