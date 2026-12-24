//! A bounded regular-expression subset for snippet transforms
//! (`${1/regex/format/flags}`), implemented from scratch — no
//! regex crate, pure Rust, no dependencies.
//!
//! Why not a backtracking matcher: snippet bodies can come from
//! shared snippet packs, so a hostile or careless pattern must not
//! hang the editor. Patterns compile to a small instruction
//! program executed by a Pike VM (Thompson NFA simulation with
//! capture slots): matching is O(program × input) with
//! leftmost-first (Perl-like) priority for alternation and
//! greedy/lazy quantifiers, and a hard step budget on top. There
//! is no exponential backtracking to cap — `(a+)+$` against a long
//! non-matching input finishes in linear time.
//!
//! Supported (the constructs common VS Code transforms use):
//! - literals, `.` (not line terminators; `s` flag = dot-all)
//! - character classes `[a-z]`, `[^…]`, escapes inside classes,
//!   `\d \D \w \W \s \S` (ASCII `\d`/`\w`, JS `\s` set)
//! - anchors `^` `$` (`m` flag = multiline), `\b` `\B`
//! - groups `(…)`, `(?:…)`, named `(?<name>…)`, alternation `|`
//! - quantifiers `* + ? {n} {n,} {n,m}`, each with lazy `?` form;
//!   captures inside a repeated atom are cleared before each
//!   iteration, as in JS (`(?:(a)|b)+` on `ab` leaves `$1` unset)
//! - escapes `\n \r \t \f \v \0 \xHH \uHHHH \u{…} \cX`, escaped
//!   punctuation as the literal character
//! - flags `g` (global), `i` (case-insensitive), `m`, `s`, plus
//!   inline `(?i)` / `(?i:…)` / `(?-i:…)` directives for
//!   `i`/`m`/`s` (TextMate style; a bare directive applies to the
//!   rest of the enclosing group)
//!
//! Honest limits — these are errors, and the caller keeps the
//! transform literal with a warning rather than mangling text:
//! lookahead/lookbehind, backreferences (`\1`, `\k<name>`),
//! inline `x`/`u`/`g` flags, possessive quantifiers, octal
//! escapes, Unicode property escapes (`\p{…}`), patterns over
//! [`MAX_PATTERN_CHARS`], inputs over [`MAX_INPUT_CHARS`],
//! outputs over [`MAX_OUTPUT_BYTES`], and
//! programs over [`MAX_PROGRAM`] instructions (huge `{n,m}`
//! expansions). Case-insensitive matching uses JS RegExp
//! canonicalization (single-char uppercase; no multi-char folds
//! like ß→ss, and `k` does not match the Kelvin sign).

use std::fmt;

pub const MAX_PATTERN_CHARS: usize = 4096;
pub const MAX_INPUT_CHARS: usize = 65_536;
pub const MAX_PROGRAM: usize = 20_000;
pub const MAX_GROUPS: usize = 99;
/// Total VM steps (epsilon-closure visits + character steps,
/// plus capture-vector clone slots and the per-search visited
/// array) allowed for one whole transform application, across
/// all global matches. Generous for placeholder-sized inputs;
/// a transform that would exceed it errors instead of spinning.
pub const MAX_STEPS: usize = 4_000_000;
/// Cap on one transform's output. A format repeating a large
/// capture (`$1` × 2000 over a 64k input) errors instead of
/// allocating hundreds of megabytes.
pub const MAX_OUTPUT_BYTES: usize = 1_048_576;
const MAX_NESTING: usize = 100;
const MAX_REPEAT: u32 = 10_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegexError {
    /// Construct outside the supported subset (lookahead, …).
    Unsupported(String),
    /// Malformed pattern/format/flags.
    Invalid(String),
    /// Size/step budget exceeded.
    TooComplex(String),
}

impl fmt::Display for RegexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegexError::Unsupported(m) => write!(f, "unsupported regex construct: {m}"),
            RegexError::Invalid(m) => write!(f, "invalid regex: {m}"),
            RegexError::TooComplex(m) => write!(f, "regex too complex: {m}"),
        }
    }
}

impl std::error::Error for RegexError {}

type Result<T> = std::result::Result<T, RegexError>;

fn unsupported<T>(what: &str) -> Result<T> {
    Err(RegexError::Unsupported(what.to_string()))
}
fn invalid<T>(what: impl Into<String>) -> Result<T> {
    Err(RegexError::Invalid(what.into()))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flags {
    pub global: bool,
    pub ignore_case: bool,
    pub multiline: bool,
    pub dot_all: bool,
}

impl Flags {
    pub fn parse(s: &str) -> Result<Flags> {
        let mut f = Flags::default();
        for c in s.chars() {
            let slot = match c {
                'g' => &mut f.global,
                'i' => &mut f.ignore_case,
                'm' => &mut f.multiline,
                's' => &mut f.dot_all,
                other => return unsupported(&format!("flag '{other}'")),
            };
            if *slot {
                return invalid(format!("duplicate flag '{c}'"));
            }
            *slot = true;
        }
        Ok(f)
    }
}

// ---------------------------------------------------------------------
// AST
// ---------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Ast {
    Empty,
    /// A bare `(?i)`-style directive: matches empty, and a
    /// quantifier after it is an error (unlike `(?:)`).
    Directive,
    /// Literal char + case-insensitive snapshot (inline flags
    /// can change it mid-pattern).
    Char(char, bool),
    /// `.` + dot-all snapshot.
    AnyChar(bool),
    /// Class + case-insensitive snapshot.
    Class(Class, bool),
    /// Assertion + multiline snapshot (only `^`/`$` use it).
    Assert(Assert, bool),
    /// Capture group index (1-based) around the inner node.
    Group(usize, Box<Ast>),
    Concat(Vec<Ast>),
    Alt(Vec<Ast>),
    Repeat {
        node: Box<Ast>,
        min: u32,
        max: Option<u32>,
        greedy: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Assert {
    StartText,
    EndText,
    WordBoundary,
    NotWordBoundary,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Builtin {
    Digit,
    Word,
    Space,
}

impl Builtin {
    fn matches(self, c: char) -> bool {
        match self {
            Builtin::Digit => c.is_ascii_digit(),
            Builtin::Word => c.is_ascii_alphanumeric() || c == '_',
            // The JS \s set.
            Builtin::Space => matches!(
                c,
                '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
                    ..='\u{200a}'
                        | '\u{2028}'
                        | '\u{2029}'
                        | '\u{202f}'
                        | '\u{205f}'
                        | '\u{3000}'
                        | '\u{feff}'
            ),
        }
    }
}

#[derive(Clone, Debug)]
enum ClassItem {
    Range(char, char),
    Builtin(Builtin, bool), // bool = negated (\D etc.)
}

#[derive(Clone, Debug)]
struct Class {
    negated: bool,
    items: Vec<ClassItem>,
}

impl Class {
    fn matches(&self, c: char, ignore_case: bool) -> bool {
        let hit = self.matches_exact(c)
            || (ignore_case
                && fold_variants(c)
                    .any(|v| v != c && canonical(v) == canonical(c) && self.matches_exact(v)));
        hit != self.negated
    }
    fn matches_exact(&self, c: char) -> bool {
        self.items.iter().any(|item| match item {
            ClassItem::Range(lo, hi) => *lo <= c && c <= *hi,
            ClassItem::Builtin(b, neg) => b.matches(c) != *neg,
        })
    }
}

/// JS RegExp canonicalization (no `u` flag): the single-char
/// uppercase, unless that would cross into ASCII from above
/// (so `k` does not match U+212A KELVIN SIGN, and `ß`/`ẞ` differ).
fn canonical(c: char) -> char {
    let mut upper = c.to_uppercase();
    match (upper.next(), upper.next()) {
        (Some(u), None) if !((c as u32) >= 128 && (u as u32) < 128) => u,
        _ => c,
    }
}

/// Single-character case-fold variants of `c` (lower + upper,
/// plus the Greek sigma trio, which all canonicalize to `Σ`).
fn fold_variants(c: char) -> impl Iterator<Item = char> {
    let mut buf = [None, None, None, None, None];
    let mut lower = c.to_lowercase();
    if let (Some(a), None) = (lower.next(), lower.next()) {
        buf[0] = Some(a);
    }
    let mut upper = c.to_uppercase();
    if let (Some(a), None) = (upper.next(), upper.next()) {
        buf[1] = Some(a);
    }
    if matches!(c, 'σ' | 'ς' | 'Σ') {
        buf[2] = Some('σ');
        buf[3] = Some('ς');
        buf[4] = Some('Σ');
    }
    buf.into_iter().flatten()
}

fn chars_equal(a: char, b: char, ignore_case: bool) -> bool {
    a == b || (ignore_case && canonical(a) == canonical(b))
}

fn is_word(c: char) -> bool {
    Builtin::Word.matches(c)
}

fn is_line_terminator(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

// ---------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------

struct Parser {
    chars: Vec<char>,
    pos: usize,
    groups: usize,
    names: Vec<Option<String>>,
    depth: usize,
    /// Current `i`/`m`/`s` state; inline directives mutate it,
    /// group entry/exit saves and restores it.
    flags: Flags,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn peek2(&self) -> Option<char> {
        self.chars.get(self.pos + 1).copied()
    }
    fn bump(&mut self) -> Option<char> {
        let c = self.peek();
        if c.is_some() {
            self.pos += 1;
        }
        c
    }
    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_alt(&mut self) -> Result<Ast> {
        let mut branches = vec![self.parse_concat()?];
        while self.eat('|') {
            branches.push(self.parse_concat()?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap())
        } else {
            Ok(Ast::Alt(branches))
        }
    }

    fn parse_concat(&mut self) -> Result<Ast> {
        let mut nodes = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            nodes.push(self.parse_repeat()?);
        }
        match nodes.len() {
            0 => Ok(Ast::Empty),
            1 => Ok(nodes.pop().unwrap()),
            _ => Ok(Ast::Concat(nodes)),
        }
    }

    fn parse_repeat(&mut self) -> Result<Ast> {
        let atom = self.parse_atom()?;
        let quantifiable = !matches!(atom, Ast::Assert(..) | Ast::Directive);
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
            Some('{') => match self.try_parse_brace_quantifier()? {
                Some(mm) => mm,
                // Not a quantifier shape: '{' is a literal, handled
                // as its own atom on the next iteration.
                None => return Ok(atom),
            },
            _ => return Ok(atom),
        };
        if !quantifiable {
            return invalid("quantifier applied to an assertion");
        }
        let greedy = !self.eat('?');
        // A second quantifier (incl. possessive `a*+`) is an error,
        // as in JS.
        match self.peek() {
            Some('*' | '+') => return unsupported("stacked/possessive quantifier"),
            Some('?') => return invalid("stacked quantifier"),
            Some('{') => {
                // Only an error if it really is a quantifier shape.
                let save = self.pos;
                if self.try_parse_brace_quantifier()?.is_some() {
                    return invalid("stacked quantifier");
                }
                self.pos = save;
            }
            _ => {}
        }
        Ok(Ast::Repeat {
            node: Box::new(atom),
            min,
            max,
            greedy,
        })
    }

    /// At `{`: if it has quantifier shape `{n}`, `{n,}`, `{n,m}`,
    /// consume and return it; otherwise consume nothing.
    fn try_parse_brace_quantifier(&mut self) -> Result<Option<(u32, Option<u32>)>> {
        let save = self.pos;
        self.pos += 1; // {
        let Some(min) = self.parse_u32() else {
            self.pos = save;
            return Ok(None);
        };
        let max = if self.eat(',') {
            if self.peek() == Some('}') {
                None
            } else {
                match self.parse_u32() {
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
        if min > MAX_REPEAT || max.is_some_and(|m| m > MAX_REPEAT) {
            return Err(RegexError::TooComplex(format!(
                "repeat count over {MAX_REPEAT}"
            )));
        }
        if let Some(m) = max {
            if m < min {
                return invalid("repeat range {n,m} with m < n");
            }
        }
        Ok(Some((min, max)))
    }

    fn parse_u32(&mut self) -> Option<u32> {
        let start = self.pos;
        let mut n: u64 = 0;
        while let Some(c) = self.peek().filter(|c| c.is_ascii_digit()) {
            n = n.saturating_mul(10).saturating_add(c as u64 - '0' as u64);
            self.pos += 1;
            // No digit cap: stopping at 11 digits left a 12th
            // before '}', so a{999999999999} parsed as literal
            // text instead of TooComplex (proof13). Saturating
            // arithmetic keeps huge counts bounded.
        }
        if self.pos == start {
            None
        } else {
            Some(n.min(u32::MAX as u64) as u32)
        }
    }

    fn parse_atom(&mut self) -> Result<Ast> {
        let c = self
            .bump()
            .ok_or_else(|| RegexError::Invalid("unexpected end".into()))?;
        match c {
            '(' => self.parse_group(),
            '[' => Ok(Ast::Class(self.parse_class()?, self.flags.ignore_case)),
            '.' => Ok(Ast::AnyChar(self.flags.dot_all)),
            '^' => Ok(Ast::Assert(Assert::StartText, self.flags.multiline)),
            '$' => Ok(Ast::Assert(Assert::EndText, self.flags.multiline)),
            '*' | '+' | '?' => invalid(format!("'{c}' has nothing to repeat")),
            '\\' => self.parse_escape(false),
            other => Ok(Ast::Char(other, self.flags.ignore_case)),
        }
    }

    fn parse_group(&mut self) -> Result<Ast> {
        self.depth += 1;
        if self.depth > MAX_NESTING {
            return Err(RegexError::TooComplex("groups nested too deeply".into()));
        }
        let result = self.parse_group_inner();
        self.depth -= 1;
        result
    }

    /// Parse an inline-flag spec after `(?`: `[ims]*(-[ims]*)?`
    /// ending at `)` (bare directive, applies to the rest of the
    /// enclosing group) or `:` (scoped group). Returns
    /// `(new_flags, scoped)`. The caller restores the old flags
    /// at group exit either way.
    fn parse_inline_flags(&mut self) -> Result<(Flags, bool)> {
        let mut flags = self.flags;
        let mut seen: Vec<char> = Vec::new();
        let mut negating = false;
        loop {
            match self.peek() {
                Some(c @ ('i' | 'm' | 's')) => {
                    if seen.contains(&c) {
                        return invalid(format!("duplicate inline flag '{c}'"));
                    }
                    seen.push(c);
                    let slot = match c {
                        'i' => &mut flags.ignore_case,
                        'm' => &mut flags.multiline,
                        _ => &mut flags.dot_all,
                    };
                    *slot = !negating;
                    self.pos += 1;
                }
                Some('-') if !negating => {
                    negating = true;
                    self.pos += 1;
                }
                Some(')') => {
                    if seen.is_empty() {
                        return invalid("empty inline flag directive (?-)");
                    }
                    self.pos += 1;
                    return Ok((flags, false));
                }
                Some(':') => {
                    if seen.is_empty() {
                        return invalid("empty inline flag group (?-:…)");
                    }
                    self.pos += 1;
                    return Ok((flags, true));
                }
                Some(other) => {
                    return unsupported(&format!("inline flag '{other}'"));
                }
                None => return invalid("unclosed group '('"),
            }
        }
    }

    fn parse_group_inner(&mut self) -> Result<Ast> {
        // '(' already consumed. A bare directive inside a group
        // must not leak past its ')', so flags restore on exit.
        let saved_flags = self.flags;
        // Only a bare directive itself keeps its new flags; a
        // scoped group whose body happens to be a directive
        // still restores at its ')'. Detect the bare form
        // syntactically: `(?` + flag spec + `)`.
        let bare_directive = self.peek() == Some('?') && {
            let mut j = self.pos + 1;
            while self
                .chars
                .get(j)
                .is_some_and(|c| matches!(c, 'i' | 'm' | 's' | '-'))
            {
                j += 1;
            }
            j > self.pos + 1 && self.chars.get(j) == Some(&')')
        };
        let result = self.parse_group_body();
        if !bare_directive {
            self.flags = saved_flags;
        }
        result
    }

    fn parse_group_body(&mut self) -> Result<Ast> {
        let mut capture: Option<Option<String>> = Some(None);
        if self.eat('?') {
            match self.peek() {
                Some(':') => {
                    self.pos += 1;
                    capture = None;
                }
                Some('<') => {
                    match self.peek2() {
                        Some('=') | Some('!') => return unsupported("lookbehind (?<= / (?<!"),
                        _ => {
                            self.pos += 1; // <
                            let name = self.parse_group_name()?;
                            capture = Some(Some(name));
                        }
                    }
                }
                Some('=') | Some('!') => return unsupported("lookahead (?= / (?!"),
                Some('P') => return unsupported("(?P<name>…) group"),
                Some(c) if c.is_ascii_alphabetic() || c == '-' => {
                    let (flags, scoped) = self.parse_inline_flags()?;
                    self.flags = flags;
                    if !scoped {
                        return Ok(Ast::Directive);
                    }
                    capture = None;
                }
                _ => return unsupported("(?…) group construct"),
            }
        }
        let index = match &capture {
            Some(name) => {
                self.groups += 1;
                if self.groups > MAX_GROUPS {
                    return Err(RegexError::TooComplex(format!(
                        "more than {MAX_GROUPS} capture groups"
                    )));
                }
                if let Some(n) = name {
                    if self.names.iter().flatten().any(|x| x == n) {
                        return invalid(format!("duplicate group name '{n}'"));
                    }
                }
                self.names.push(name.clone());
                Some(self.groups)
            }
            None => None,
        };
        let inner = self.parse_alt()?;
        if !self.eat(')') {
            return invalid("unclosed group '('");
        }
        Ok(match index {
            Some(i) => Ast::Group(i, Box::new(inner)),
            None => inner,
        })
    }

    fn parse_group_name(&mut self) -> Result<String> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c == '>' {
                break;
            }
            if !(c.is_alphanumeric() || c == '_' || c == '$') {
                return invalid("bad character in group name");
            }
            self.pos += 1;
        }
        if self.pos == start || self.chars[start].is_numeric() || !self.eat('>') {
            return invalid("malformed group name");
        }
        Ok(self.chars[start..self.pos - 1].iter().collect())
    }

    fn parse_class(&mut self) -> Result<Class> {
        // '[' consumed. JS semantics: `[]` is an empty class,
        // `[^]` matches any character.
        let negated = self.eat('^');
        let mut items = Vec::new();
        loop {
            match self.peek() {
                None => return invalid("unclosed character class '['"),
                Some(']') => {
                    self.pos += 1;
                    break;
                }
                _ => {}
            }
            let lo = self.parse_class_item()?;
            // Range? Only when both sides are single chars and the
            // '-' is not last before ']'.
            if self.peek() == Some('-') && self.peek2().is_some_and(|c| c != ']') {
                if let ClassItem::Range(lo_c, _) = lo {
                    self.pos += 1; // -
                    let hi = self.parse_class_item()?;
                    if let ClassItem::Range(hi_c, _) = hi {
                        if hi_c < lo_c {
                            return invalid("character class range out of order");
                        }
                        items.push(ClassItem::Range(lo_c, hi_c));
                        continue;
                    }
                    // e.g. [a-\d]: '-' is a literal (JS Annex B).
                    items.push(ClassItem::Range(lo_c, lo_c));
                    items.push(ClassItem::Range('-', '-'));
                    items.push(hi);
                    continue;
                }
            }
            items.push(lo);
        }
        Ok(Class { negated, items })
    }

    fn parse_class_item(&mut self) -> Result<ClassItem> {
        if self.peek() == Some('\\') {
            self.pos += 1;
            return match self.parse_escape(true)? {
                Ast::Class(c, _) => {
                    // \d etc. arrive as a one-item class.
                    Ok(c.items.into_iter().next().unwrap())
                }
                Ast::Char(c, _) => Ok(ClassItem::Range(c, c)),
                _ => invalid("unsupported escape in character class"),
            };
        }
        let c = self.bump().unwrap();
        Ok(ClassItem::Range(c, c))
    }

    /// Escape after a consumed '\'. `in_class` switches \b to
    /// backspace and rejects assertions.
    fn parse_escape(&mut self, in_class: bool) -> Result<Ast> {
        let c = self
            .bump()
            .ok_or_else(|| RegexError::Invalid("trailing '\\'".into()))?;
        let builtin = |b: Builtin, neg: bool| {
            Ast::Class(
                Class {
                    negated: false,
                    items: vec![ClassItem::Builtin(b, neg)],
                },
                self.flags.ignore_case,
            )
        };
        Ok(match c {
            'd' => builtin(Builtin::Digit, false),
            'D' => builtin(Builtin::Digit, true),
            'w' => builtin(Builtin::Word, false),
            'W' => builtin(Builtin::Word, true),
            's' => builtin(Builtin::Space, false),
            'S' => builtin(Builtin::Space, true),
            'b' if in_class => Ast::Char('\u{8}', self.flags.ignore_case),
            'b' => Ast::Assert(Assert::WordBoundary, self.flags.multiline),
            'B' if !in_class => Ast::Assert(Assert::NotWordBoundary, self.flags.multiline),
            'n' => Ast::Char('\n', self.flags.ignore_case),
            'r' => Ast::Char('\r', self.flags.ignore_case),
            't' => Ast::Char('\t', self.flags.ignore_case),
            'f' => Ast::Char('\u{c}', self.flags.ignore_case),
            'v' => Ast::Char('\u{b}', self.flags.ignore_case),
            '0' => {
                if self.peek().is_some_and(|d| d.is_ascii_digit()) {
                    return unsupported("octal escape");
                }
                Ast::Char('\0', self.flags.ignore_case)
            }
            '1'..='9' => return unsupported("backreference/octal escape"),
            'k' => return unsupported("named backreference \\k<…>"),
            'p' | 'P' => return unsupported("Unicode property escape \\p{…}"),
            'x' => Ast::Char(self.parse_hex(2, "\\xHH")?, self.flags.ignore_case),
            'u' => {
                if self.eat('{') {
                    let mut n: u32 = 0;
                    let mut digits = 0;
                    while let Some(d) = self.peek().and_then(|c| c.to_digit(16)) {
                        n = n.saturating_mul(16).saturating_add(d);
                        digits += 1;
                        self.pos += 1;
                        if digits > 6 {
                            return invalid("\\u{…} too large");
                        }
                    }
                    if digits == 0 || !self.eat('}') {
                        return invalid("malformed \\u{…}");
                    }
                    match char::from_u32(n) {
                        Some(ch) => Ast::Char(ch, self.flags.ignore_case),
                        None => return invalid("\\u{…} is not a character"),
                    }
                } else {
                    Ast::Char(self.parse_hex(4, "\\uHHHH")?, self.flags.ignore_case)
                }
            }
            'c' => match self.bump() {
                Some(letter) if letter.is_ascii_alphabetic() => Ast::Char(
                    char::from_u32((letter as u32) & 0x1f).unwrap(),
                    self.flags.ignore_case,
                ),
                _ => return invalid("malformed \\cX escape"),
            },
            // Escaped punctuation (and anything else) is the
            // literal character: \/ \\ \. \$ \} \- …
            other => Ast::Char(other, self.flags.ignore_case),
        })
    }

    fn parse_hex(&mut self, digits: usize, what: &str) -> Result<char> {
        let mut n: u32 = 0;
        for _ in 0..digits {
            match self.peek().and_then(|c| c.to_digit(16)) {
                Some(d) => {
                    n = n * 16 + d;
                    self.pos += 1;
                }
                None => return invalid(format!("malformed {what} escape")),
            }
        }
        char::from_u32(n).ok_or_else(|| RegexError::Invalid(format!("{what} is not a character")))
    }
}

// ---------------------------------------------------------------------
// Compiler: AST -> instruction program with label fixups
// ---------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Inst {
    Char(char, bool), // char, ignore_case
    AnyChar(bool),    // dot_all
    Class(usize, bool),
    Split(usize, usize), // prefer first
    Jmp(usize),
    Save(usize),
    /// Clear a capture slot (repeat-iteration capture reset).
    Clear(usize),
    Assert(Assert, bool), // assertion, multiline
    Match,
}

/// Capture group indices appearing anywhere inside `ast`.
fn collect_groups(ast: &Ast, out: &mut Vec<usize>) {
    match ast {
        Ast::Group(index, inner) => {
            out.push(*index);
            collect_groups(inner, out);
        }
        Ast::Concat(nodes) | Ast::Alt(nodes) => {
            for node in nodes {
                collect_groups(node, out);
            }
        }
        Ast::Repeat { node, .. } => collect_groups(node, out),
        _ => {}
    }
}

struct Compiler {
    prog: Vec<Inst>,
    classes: Vec<Class>,
    labels: Vec<Option<usize>>,
    /// Compile-work budget. The program cap counts emitted
    /// instructions only, so exact repeats of an empty atom
    /// (`(((?:){1000}){1000}){1000}`) looped uncharged, and
    /// each repeat of a class cloned its whole item list
    /// uncharged. Charge per AST node compiled plus per
    /// cloned class item.
    work: usize,
}

/// Cap on charged compile work (nodes + cloned class items).
const MAX_COMPILE_WORK: usize = 1_000_000;

impl Compiler {
    fn new_label(&mut self) -> usize {
        self.labels.push(None);
        self.labels.len() - 1
    }
    fn place(&mut self, label: usize) {
        self.labels[label] = Some(self.prog.len());
    }
    fn emit(&mut self, inst: Inst) -> Result<()> {
        if self.prog.len() >= MAX_PROGRAM {
            return Err(RegexError::TooComplex(format!(
                "program over {MAX_PROGRAM} instructions (huge repeat expansion?)"
            )));
        }
        self.prog.push(inst);
        Ok(())
    }

    fn charge(&mut self, units: usize) -> Result<()> {
        self.work = self.work.saturating_add(units);
        if self.work > MAX_COMPILE_WORK {
            return Err(RegexError::TooComplex(format!(
                "compile work over {MAX_COMPILE_WORK} units (empty-repeat or class-clone expansion?)"
            )));
        }
        Ok(())
    }

    fn compile(&mut self, ast: &Ast) -> Result<()> {
        self.charge(1)?;
        match ast {
            Ast::Empty | Ast::Directive => Ok(()),
            Ast::Char(c, icase) => self.emit(Inst::Char(*c, *icase)),
            Ast::AnyChar(dot_all) => self.emit(Inst::AnyChar(*dot_all)),
            Ast::Class(class, icase) => {
                self.charge(class.items.len())?;
                self.classes.push(class.clone());
                self.emit(Inst::Class(self.classes.len() - 1, *icase))
            }
            Ast::Assert(a, multiline) => self.emit(Inst::Assert(*a, *multiline)),
            Ast::Group(index, inner) => {
                self.emit(Inst::Save(index * 2))?;
                self.compile(inner)?;
                self.emit(Inst::Save(index * 2 + 1))
            }
            Ast::Concat(nodes) => {
                for node in nodes {
                    self.compile(node)?;
                }
                Ok(())
            }
            Ast::Alt(branches) => {
                let end = self.new_label();
                for (i, branch) in branches.iter().enumerate() {
                    if i + 1 == branches.len() {
                        self.compile(branch)?;
                    } else {
                        let body = self.new_label();
                        let next = self.new_label();
                        self.emit(Inst::Split(body, next))?;
                        self.place(body);
                        self.compile(branch)?;
                        self.emit(Inst::Jmp(end))?;
                        self.place(next);
                    }
                }
                self.place(end);
                Ok(())
            }
            Ast::Repeat {
                node,
                min,
                max,
                greedy,
            } => self.compile_repeat(node, *min, *max, *greedy),
        }
    }

    fn compile_repeat(
        &mut self,
        node: &Ast,
        min: u32,
        max: Option<u32>,
        greedy: bool,
    ) -> Result<()> {
        // JS clears captures inside the repeated atom before
        // each iteration, so a group set by an earlier iteration
        // does not leak through a later one that took another
        // branch. Skipping an optional copy bypasses its clears.
        let mut groups = Vec::new();
        collect_groups(node, &mut groups);
        let iteration = |compiler: &mut Compiler| -> Result<()> {
            for group in &groups {
                compiler.emit(Inst::Clear(group * 2))?;
                compiler.emit(Inst::Clear(group * 2 + 1))?;
            }
            compiler.compile(node)
        };
        for _ in 0..min {
            iteration(self)?;
        }
        match max {
            None => {
                // Star over one more copy: a{2,} = a a a*.
                let loop_head = self.new_label();
                let body = self.new_label();
                let end = self.new_label();
                self.place(loop_head);
                self.emit(if greedy {
                    Inst::Split(body, end)
                } else {
                    Inst::Split(end, body)
                })?;
                self.place(body);
                iteration(self)?;
                self.emit(Inst::Jmp(loop_head))?;
                self.place(end);
                Ok(())
            }
            Some(max) => {
                // Optional copies, each skippable straight to the
                // end. Copies are identical, so this matches the
                // nested-optional priority for our purposes.
                let extra = max - min;
                if extra == 0 {
                    return Ok(());
                }
                let end = self.new_label();
                for _ in 0..extra {
                    let body = self.new_label();
                    self.emit(if greedy {
                        Inst::Split(body, end)
                    } else {
                        Inst::Split(end, body)
                    })?;
                    self.place(body);
                    iteration(self)?;
                }
                self.place(end);
                Ok(())
            }
        }
    }

    fn finish(mut self) -> Result<(Vec<Inst>, Vec<Class>)> {
        for inst in &mut self.prog {
            match inst {
                Inst::Split(a, b) => {
                    *a = self.labels[*a]
                        .ok_or_else(|| RegexError::Invalid("internal: unplaced label".into()))?;
                    *b = self.labels[*b]
                        .ok_or_else(|| RegexError::Invalid("internal: unplaced label".into()))?;
                }
                Inst::Jmp(a) => {
                    *a = self.labels[*a]
                        .ok_or_else(|| RegexError::Invalid("internal: unplaced label".into()))?;
                }
                _ => {}
            }
        }
        Ok((self.prog, self.classes))
    }
}

// ---------------------------------------------------------------------
// Pike VM
// ---------------------------------------------------------------------

/// One match: char-index range plus capture groups (index 0 is
/// the whole match). `None` = group did not participate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Match {
    pub start: usize,
    pub end: usize,
    pub groups: Vec<Option<(usize, usize)>>,
}

pub struct Regex {
    prog: Vec<Inst>,
    classes: Vec<Class>,
    groups: usize,
    names: Vec<Option<String>>,
    flags: Flags,
}

impl Regex {
    pub fn compile(pattern: &str, flags: &str) -> Result<Regex> {
        let flags = Flags::parse(flags)?;
        if pattern.chars().count() > MAX_PATTERN_CHARS {
            return Err(RegexError::TooComplex(format!(
                "pattern over {MAX_PATTERN_CHARS} characters"
            )));
        }
        let mut parser = Parser {
            chars: pattern.chars().collect(),
            pos: 0,
            groups: 0,
            names: Vec::new(),
            depth: 0,
            flags,
        };
        let ast = parser.parse_alt()?;
        if parser.pos != parser.chars.len() {
            // parse_concat stops at ')' — an unmatched close.
            return invalid("unmatched ')'");
        }
        let mut compiler = Compiler {
            prog: Vec::new(),
            classes: Vec::new(),
            labels: Vec::new(),
            work: 0,
        };
        compiler.emit(Inst::Save(0))?;
        compiler.compile(&ast)?;
        compiler.emit(Inst::Save(1))?;
        compiler.emit(Inst::Match)?;
        let (prog, classes) = compiler.finish()?;
        Ok(Regex {
            prog,
            classes,
            groups: parser.groups,
            names: parser.names,
            flags,
        })
    }

    pub fn flags(&self) -> Flags {
        self.flags
    }
    pub fn group_count(&self) -> usize {
        self.groups
    }
    pub fn group_names(&self) -> &[Option<String>] {
        &self.names
    }
    pub fn group_index(&self, name: &str) -> Option<usize> {
        self.names
            .iter()
            .position(|n| n.as_deref() == Some(name))
            .map(|i| i + 1)
    }

    fn assert_holds(&self, assert: Assert, multiline: bool, text: &[char], pos: usize) -> bool {
        match assert {
            // JS multiline anchors recognise every line
            // terminator, not just '\n'.
            Assert::StartText => pos == 0 || (multiline && is_line_terminator(text[pos - 1])),
            Assert::EndText => pos == text.len() || (multiline && is_line_terminator(text[pos])),
            Assert::WordBoundary | Assert::NotWordBoundary => {
                let before = pos > 0 && is_word(text[pos - 1]);
                let after = pos < text.len() && is_word(text[pos]);
                (before != after) == (assert == Assert::WordBoundary)
            }
        }
    }

    /// Leftmost-first search starting at char index `from`.
    /// `budget` is decremented per VM step and shared across a
    /// whole transform application.
    pub fn find_from(
        &self,
        text: &[char],
        from: usize,
        budget: &mut usize,
    ) -> Result<Option<Match>> {
        let slots = (self.groups + 1) * 2;
        // Thread lists hold (pc, captures). `visited` dedupes pcs
        // per list generation — the standard Pike VM cut that
        // keeps epsilon loops (e.g. `(a*)*`) finite. Zeroing it
        // is O(prog.len()) per call and `find_from` is called
        // once per global match, so charge that allocation to
        // the budget instead of letting many matches over a
        // large program zero it for free. (Reusing the array
        // across calls would need interior-mutable scratch on
        // the immutable `Regex`; charging keeps `find_from`
        // stateless and `Regex` shareable.)
        *budget = budget
            .checked_sub(self.prog.len())
            .ok_or_else(step_budget_error)?;
        let mut visited = vec![0u32; self.prog.len()];
        let mut generation = 1u32;
        let mut clist: Vec<(usize, Vec<Option<usize>>)> = Vec::new();
        let mut nlist: Vec<(usize, Vec<Option<usize>>)> = Vec::new();
        let mut matched: Option<Vec<Option<usize>>> = None;

        for pos in from..=text.len() {
            if matched.is_none() {
                // Inject a new start thread at lowest priority.
                let caps = vec![None; slots];
                self.add_thread(
                    &mut clist,
                    &mut visited,
                    generation,
                    0,
                    text,
                    pos,
                    caps,
                    &mut matched,
                    budget,
                )?;
            }
            if pos == text.len() {
                break;
            }
            generation += 1;
            let c = text[pos];
            // Step threads in priority order; a match found while
            // building nlist cuts all lower-priority threads.
            let current = std::mem::take(&mut clist);
            for (pc, caps) in current {
                // Charge class scans (proof25): a 1,364-range
                // class with fold variants did hundreds of
                // comparisons per position for one step.
                let charge = match &self.prog[pc] {
                    Inst::Class(i, icase) => {
                        self.classes[*i].items.len() * if *icase { 4 } else { 1 } + 1
                    }
                    _ => 1,
                };
                *budget = budget.checked_sub(charge).ok_or_else(step_budget_error)?;
                let consumes = match &self.prog[pc] {
                    Inst::Char(want, icase) => chars_equal(*want, c, *icase),
                    Inst::AnyChar(dot_all) => *dot_all || !is_line_terminator(c),
                    Inst::Class(i, icase) => self.classes[*i].matches(c, *icase),
                    _ => false,
                };
                if consumes {
                    let cut = self.add_thread(
                        &mut nlist,
                        &mut visited,
                        generation,
                        pc + 1,
                        text,
                        pos + 1,
                        caps,
                        &mut matched,
                        budget,
                    )?;
                    if cut {
                        break;
                    }
                }
            }
            clist = std::mem::take(&mut nlist);
            if clist.is_empty() && matched.is_some() {
                break;
            }
            generation += 1;
            // Re-mark clist pcs under the new generation so the
            // next injection dedupes against them.
            for (pc, _) in &clist {
                visited[*pc] = generation;
            }
        }

        Ok(matched.map(|caps| {
            let groups = (0..=self.groups)
                .map(|g| match (caps[g * 2], caps[g * 2 + 1]) {
                    (Some(s), Some(e)) => Some((s, e)),
                    _ => None,
                })
                .collect::<Vec<_>>();
            let (start, end) = groups[0].unwrap_or((from, from));
            Match { start, end, groups }
        }))
    }

    /// Epsilon closure: follow Jmp/Split/Save/Clear/Assert from
    /// `pc`, appending consuming threads to `list` in priority
    /// order. Returns true when a match was recorded and all
    /// lower-priority threads must be cut. Iterative with an
    /// explicit stack: a long optional/alternation chain
    /// (`(?:a|){0,4000}`) is a program-length epsilon chain and
    /// must not recurse on the call stack.
    #[allow(clippy::too_many_arguments)]
    fn add_thread(
        &self,
        list: &mut Vec<(usize, Vec<Option<usize>>)>,
        visited: &mut [u32],
        generation: u32,
        pc: usize,
        text: &[char],
        pos: usize,
        caps: Vec<Option<usize>>,
        matched: &mut Option<Vec<Option<usize>>>,
        budget: &mut usize,
    ) -> Result<bool> {
        // Depth-first in priority order: push the lower-priority
        // branch first so the preferred branch pops first, which
        // preserves the recursive version's visit order, visited
        // marking, and match cut exactly.
        let mut stack: Vec<(usize, Vec<Option<usize>>)> = vec![(pc, caps)];
        while let Some((pc, mut caps)) = stack.pop() {
            *budget = budget.checked_sub(1).ok_or_else(step_budget_error)?;
            if visited[pc] == generation {
                continue;
            }
            visited[pc] = generation;
            match &self.prog[pc] {
                Inst::Jmp(target) => stack.push((*target, caps)),
                Inst::Split(a, b) => {
                    let (a, b) = (*a, *b);
                    // Cloning the capture vector copies every
                    // slot; charge slots, not one step, or a
                    // many-group alternation allocates capture
                    // vectors far past what the budget allows.
                    *budget = budget
                        .checked_sub(caps.len())
                        .ok_or_else(step_budget_error)?;
                    stack.push((b, caps.clone()));
                    stack.push((a, caps));
                }
                Inst::Save(slot) => {
                    caps[*slot] = Some(pos);
                    stack.push((pc + 1, caps));
                }
                Inst::Clear(slot) => {
                    caps[*slot] = None;
                    stack.push((pc + 1, caps));
                }
                Inst::Assert(assert, multiline) => {
                    if self.assert_holds(*assert, *multiline, text, pos) {
                        stack.push((pc + 1, caps));
                    }
                }
                Inst::Match => {
                    *matched = Some(caps);
                    return Ok(true);
                }
                Inst::Char(..) | Inst::AnyChar(_) | Inst::Class(..) => {
                    list.push((pc, caps));
                }
            }
        }
        Ok(false)
    }

    /// Apply the transform: replace the first match (or every
    /// match with the `g` flag) in `input` using `format`.
    /// No match returns `input` unchanged (JS replace semantics,
    /// as in VS Code's documented examples).
    pub fn apply(&self, input: &str, format: &Format) -> Result<String> {
        // Cap before collecting: a huge variable value must
        // not materialise a Vec<char> four times its size
        // just to be refused.
        let text: Vec<char> = input.chars().take(MAX_INPUT_CHARS + 1).collect();
        if text.len() > MAX_INPUT_CHARS {
            return Err(RegexError::TooComplex(format!(
                "input over {MAX_INPUT_CHARS} characters"
            )));
        }
        let mut budget = MAX_STEPS;
        let mut out = String::new();
        let mut last = 0usize; // char index copied up to
        let mut search_from = 0usize;
        while let Some(m) = self.find_from(&text, search_from, &mut budget)? {
            let copied: String = text[last..m.start].iter().collect();
            if out.len() + copied.len() > MAX_OUTPUT_BYTES {
                return Err(RegexError::TooComplex(format!(
                    "transform output over {MAX_OUTPUT_BYTES} bytes"
                )));
            }
            out.push_str(&copied);
            let limit = MAX_OUTPUT_BYTES - out.len();
            out.push_str(&format.eval(self, &text, &m, limit)?);
            last = m.end;
            if !self.flags.global {
                break;
            }
            if m.end == m.start {
                // Empty match: copy one char and move past it, so
                // global replacement always terminates.
                if m.end >= text.len() {
                    break;
                }
                out.push(text[m.end]);
                last = m.end + 1;
                search_from = m.end + 1;
            } else {
                search_from = m.end;
            }
            if search_from > text.len() {
                break;
            }
        }
        let tail: String = text[last..].iter().collect();
        if out.len() + tail.len() > MAX_OUTPUT_BYTES {
            return Err(RegexError::TooComplex(format!(
                "transform output over {MAX_OUTPUT_BYTES} bytes"
            )));
        }
        out.push_str(&tail);
        Ok(out)
    }
}

fn step_budget_error() -> RegexError {
    RegexError::TooComplex(format!("step budget of {MAX_STEPS} exceeded"))
}

/// Convenience: compile + parse format + apply in one call.
pub fn apply_transform(pattern: &str, format: &str, flags: &str, input: &str) -> Result<String> {
    let regex = Regex::compile(pattern, flags)?;
    let format = Format::parse(format, regex.group_names())?;
    regex.apply(input, &format)
}

// ---------------------------------------------------------------------
// Format string: $1, ${1}, ${1:/upcase}, ${1:+if}, ${1:?if:else},
// ${1:-else}, ${1:else}; named groups as $name / ${name}.
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaseModifier {
    Upcase,
    Downcase,
    Capitalize,
    Camelcase,
    Pascalcase,
    Snakecase,
    Kebabcase,
}

impl CaseModifier {
    fn parse(s: &str) -> Option<CaseModifier> {
        Some(match s {
            "upcase" => CaseModifier::Upcase,
            "downcase" => CaseModifier::Downcase,
            "capitalize" => CaseModifier::Capitalize,
            "camelcase" => CaseModifier::Camelcase,
            "pascalcase" => CaseModifier::Pascalcase,
            "snakecase" => CaseModifier::Snakecase,
            "kebabcase" => CaseModifier::Kebabcase,
            _ => return None,
        })
    }

    pub fn apply(self, value: &str) -> String {
        match self {
            CaseModifier::Upcase => value.to_uppercase(),
            CaseModifier::Downcase => value.to_lowercase(),
            CaseModifier::Capitalize => {
                let mut chars = value.chars();
                match chars.next() {
                    Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                    None => String::new(),
                }
            }
            CaseModifier::Pascalcase => split_words(value)
                .iter()
                .map(|w| capitalize_word(w))
                .collect(),
            CaseModifier::Camelcase => {
                let pascal = CaseModifier::Pascalcase.apply(value);
                let mut chars = pascal.chars();
                match chars.next() {
                    Some(first) => first.to_lowercase().collect::<String>() + chars.as_str(),
                    None => String::new(),
                }
            }
            CaseModifier::Snakecase => split_words(value)
                .iter()
                .map(|w| w.to_lowercase())
                .collect::<Vec<_>>()
                .join("_"),
            CaseModifier::Kebabcase => split_words(value)
                .iter()
                .map(|w| w.to_lowercase())
                .collect::<Vec<_>>()
                .join("-"),
        }
    }
}

fn capitalize_word(word: &str) -> String {
    let lower = word.to_lowercase();
    CaseModifier::Capitalize.apply(&lower)
}

/// Split into words on non-alphanumeric separators and case
/// transitions (`fooBar` → foo, Bar; `XMLHttp` → XML, Http).
/// Digits stay attached to the preceding word.
fn split_words(value: &str) -> Vec<String> {
    let chars: Vec<char> = value.chars().collect();
    let mut words = Vec::new();
    let mut current = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if !c.is_alphanumeric() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            continue;
        }
        if c.is_uppercase() && !current.is_empty() {
            let prev = chars[i - 1];
            let next_is_lower = chars.get(i + 1).is_some_and(|n| n.is_lowercase());
            // lower→Upper boundary, or acronym end (XML|Http).
            if prev.is_lowercase()
                || prev.is_ascii_digit()
                || (prev.is_uppercase() && next_is_lower)
            {
                words.push(std::mem::take(&mut current));
            }
        }
        current.push(c);
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum GroupRef {
    Index(usize),
    Name(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Conditional {
    If(String),
    IfElse(String, String),
    Else(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum FormatPart {
    Text(String),
    Ref {
        group: GroupRef,
        modifier: Option<CaseModifier>,
        conditional: Option<Conditional>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Format {
    parts: Vec<FormatPart>,
}

impl Format {
    /// Parse a format string. `group_names` lets `$name` resolve
    /// only when it really is a named group; otherwise `$name`
    /// stays literal text.
    pub fn parse(format: &str, group_names: &[Option<String>]) -> Result<Format> {
        if format.chars().count() > MAX_PATTERN_CHARS {
            return Err(RegexError::TooComplex("format string too long".into()));
        }
        let chars: Vec<char> = format.chars().collect();
        let mut parts: Vec<FormatPart> = Vec::new();
        let mut text = String::new();
        let mut i = 0;
        let known_name = |name: &str| group_names.iter().flatten().any(|n| n == name);
        while i < chars.len() {
            match chars[i] {
                '\\' => {
                    // Format escapes: \/ \\ \$ \} are the literal
                    // char; anything else keeps both characters.
                    match chars.get(i + 1) {
                        Some(&e @ ('/' | '\\' | '$' | '}')) => {
                            text.push(e);
                            i += 2;
                        }
                        _ => {
                            text.push('\\');
                            i += 1;
                        }
                    }
                }
                '$' => {
                    let next = chars.get(i + 1).copied();
                    match next {
                        Some('{') => {
                            let (part, consumed) = parse_braced_ref(&chars[i + 2..], &known_name)?;
                            if !text.is_empty() {
                                parts.push(FormatPart::Text(std::mem::take(&mut text)));
                            }
                            parts.push(part);
                            i += 2 + consumed;
                        }
                        Some(c) if c.is_ascii_digit() => {
                            let mut j = i + 1;
                            let mut n: usize = 0;
                            while let Some(d) = chars.get(j).filter(|c| c.is_ascii_digit()) {
                                // saturating_mul then plain `+`
                                // overflowed (panic in debug) on
                                // a long digit run (proof11).
                                n = n
                                    .saturating_mul(10)
                                    .saturating_add(*d as usize - '0' as usize);
                                j += 1;
                            }
                            if n > MAX_GROUPS {
                                return invalid(format!(
                                    "format group index {n} over {MAX_GROUPS}"
                                ));
                            }
                            if !text.is_empty() {
                                parts.push(FormatPart::Text(std::mem::take(&mut text)));
                            }
                            parts.push(FormatPart::Ref {
                                group: GroupRef::Index(n),
                                modifier: None,
                                conditional: None,
                            });
                            i = j;
                        }
                        Some(c) if c.is_alphabetic() || c == '_' || c == '$' => {
                            let mut j = i + 1;
                            while chars
                                .get(j)
                                .is_some_and(|c| c.is_alphanumeric() || *c == '_' || *c == '$')
                            {
                                j += 1;
                            }
                            let name: String = chars[i + 1..j].iter().collect();
                            if known_name(&name) {
                                if !text.is_empty() {
                                    parts.push(FormatPart::Text(std::mem::take(&mut text)));
                                }
                                parts.push(FormatPart::Ref {
                                    group: GroupRef::Name(name),
                                    modifier: None,
                                    conditional: None,
                                });
                                i = j;
                            } else {
                                text.push('$');
                                i += 1;
                            }
                        }
                        _ => {
                            text.push('$');
                            i += 1;
                        }
                    }
                }
                c => {
                    text.push(c);
                    i += 1;
                }
            }
        }
        if !text.is_empty() {
            parts.push(FormatPart::Text(text));
        }
        Ok(Format { parts })
    }

    /// Evaluate against one match. `limit` bounds the bytes
    /// this replacement may add to the transform output;
    /// exceeding it is an error, not a huge allocation. Capture
    /// text is materialised only when it will actually be
    /// emitted (a `${1:+if}` test needs only non-emptiness).
    fn eval(&self, regex: &Regex, text: &[char], m: &Match, limit: usize) -> Result<String> {
        fn push(out: &mut String, piece: &str, limit: usize) -> Result<()> {
            if out.len() + piece.len() > limit {
                return Err(RegexError::TooComplex(format!(
                    "transform output over {MAX_OUTPUT_BYTES} bytes"
                )));
            }
            out.push_str(piece);
            Ok(())
        }
        let mut out = String::new();
        for part in &self.parts {
            match part {
                FormatPart::Text(t) => push(&mut out, t, limit)?,
                FormatPart::Ref {
                    group,
                    modifier,
                    conditional,
                } => {
                    let index = match group {
                        GroupRef::Index(n) => Some(*n),
                        GroupRef::Name(name) => regex.group_index(name),
                    };
                    let range = index.and_then(|n| m.groups.get(n).copied().flatten());
                    let non_empty = range.is_some_and(|(s, e)| e > s);
                    let value = |range: Option<(usize, usize)>| -> String {
                        range
                            .map(|(s, e)| text[s..e].iter().collect())
                            .unwrap_or_default()
                    };
                    match conditional {
                        Some(Conditional::If(if_text)) => {
                            if non_empty {
                                push(&mut out, if_text, limit)?;
                            }
                        }
                        Some(Conditional::IfElse(if_text, else_text)) => {
                            push(&mut out, if non_empty { if_text } else { else_text }, limit)?;
                        }
                        Some(Conditional::Else(else_text)) => {
                            if non_empty {
                                // Byte length is at least the char
                                // count; reject before collecting.
                                let (s, e) = range.unwrap();
                                if out.len() + (e - s) > limit {
                                    return Err(RegexError::TooComplex(format!(
                                        "transform output over {MAX_OUTPUT_BYTES} bytes"
                                    )));
                                }
                                push(&mut out, &value(range), limit)?;
                            } else {
                                push(&mut out, else_text, limit)?;
                            }
                        }
                        None => {
                            if let Some((s, e)) = range {
                                if out.len() + (e - s) > limit {
                                    return Err(RegexError::TooComplex(format!(
                                        "transform output over {MAX_OUTPUT_BYTES} bytes"
                                    )));
                                }
                            }
                            let v = value(range);
                            match modifier {
                                Some(m) => push(&mut out, &m.apply(&v), limit)?,
                                None => push(&mut out, &v, limit)?,
                            }
                        }
                    }
                }
            }
        }
        Ok(out)
    }
}

/// Parse the inside of a `${…}` format reference; `chars` starts
/// just after `${`. Returns the part and chars consumed including
/// the closing `}`.
fn parse_braced_ref(
    chars: &[char],
    known_name: &dyn Fn(&str) -> bool,
) -> Result<(FormatPart, usize)> {
    let mut i = 0;
    let group = if chars.first().is_some_and(|c| c.is_ascii_digit()) {
        let mut n: usize = 0;
        while let Some(d) = chars.get(i).filter(|c| c.is_ascii_digit()) {
            n = n
                .saturating_mul(10)
                .saturating_add(*d as usize - '0' as usize);
            i += 1;
        }
        if n > MAX_GROUPS {
            return invalid(format!("format group index {n} over {MAX_GROUPS}"));
        }
        GroupRef::Index(n)
    } else if chars
        .first()
        .is_some_and(|c| c.is_alphabetic() || *c == '_' || *c == '$')
    {
        while chars
            .get(i)
            .is_some_and(|c| c.is_alphanumeric() || *c == '_' || *c == '$')
        {
            i += 1;
        }
        let name: String = chars[..i].iter().collect();
        if !known_name(&name) {
            return invalid(format!("format references unknown group '{name}'"));
        }
        GroupRef::Name(name)
    } else {
        return invalid("malformed ${…} in format string");
    };

    let plain = |group: GroupRef| FormatPart::Ref {
        group,
        modifier: None,
        conditional: None,
    };
    match chars.get(i) {
        Some('}') => Ok((plain(group), i + 1)),
        Some(':') => {
            i += 1;
            match chars.get(i) {
                Some('/') => {
                    // Case modifier: /upcase etc.
                    i += 1;
                    let start = i;
                    while chars.get(i).is_some_and(|c| c.is_ascii_alphabetic()) {
                        i += 1;
                    }
                    let name: String = chars[start..i].iter().collect();
                    let modifier = CaseModifier::parse(&name).ok_or_else(|| {
                        RegexError::Unsupported(format!("case modifier '/{name}'"))
                    })?;
                    if chars.get(i) != Some(&'}') {
                        return invalid("malformed case modifier in format string");
                    }
                    Ok((
                        FormatPart::Ref {
                            group,
                            modifier: Some(modifier),
                            conditional: None,
                        },
                        i + 1,
                    ))
                }
                Some('+') => {
                    let (branch, consumed) = scan_branch(&chars[i + 1..], false)?;
                    Ok((
                        FormatPart::Ref {
                            group,
                            modifier: None,
                            conditional: Some(Conditional::If(branch)),
                        },
                        i + 1 + consumed,
                    ))
                }
                Some('?') => {
                    let (if_branch, consumed) = scan_branch(&chars[i + 1..], true)?;
                    let (else_branch, consumed2) = scan_branch(&chars[i + 1 + consumed..], false)?;
                    Ok((
                        FormatPart::Ref {
                            group,
                            modifier: None,
                            conditional: Some(Conditional::IfElse(if_branch, else_branch)),
                        },
                        i + 1 + consumed + consumed2,
                    ))
                }
                Some('-') => {
                    let (branch, consumed) = scan_branch(&chars[i + 1..], false)?;
                    Ok((
                        FormatPart::Ref {
                            group,
                            modifier: None,
                            conditional: Some(Conditional::Else(branch)),
                        },
                        i + 1 + consumed,
                    ))
                }
                _ => {
                    // ${1:else} — else branch without '-'.
                    let (branch, consumed) = scan_branch(&chars[i..], false)?;
                    Ok((
                        FormatPart::Ref {
                            group,
                            modifier: None,
                            conditional: Some(Conditional::Else(branch)),
                        },
                        i + consumed,
                    ))
                }
            }
        }
        _ => invalid("malformed ${…} in format string"),
    }
}

/// Scan a conditional branch: literal text up to an unescaped
/// `:` (when `stop_at_colon`) or the closing `}`. Nested `${…}`
/// is kept literal (branches are text, per the VS Code grammar)
/// but balanced so the right `}` ends the branch. Returns the
/// unescaped text and chars consumed including the terminator.
fn scan_branch(chars: &[char], stop_at_colon: bool) -> Result<(String, usize)> {
    let mut out = String::new();
    let mut depth = 0usize;
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' => match chars.get(i + 1) {
                Some(&e @ ('/' | '\\' | '$' | '}' | ':')) => {
                    out.push(e);
                    i += 2;
                }
                _ => {
                    out.push('\\');
                    i += 1;
                }
            },
            '$' if chars.get(i + 1) == Some(&'{') => {
                depth += 1;
                out.push('$');
                out.push('{');
                i += 2;
            }
            '}' => {
                if depth == 0 {
                    return Ok((out, i + 1));
                }
                depth -= 1;
                out.push('}');
                i += 1;
            }
            ':' if stop_at_colon && depth == 0 => {
                return Ok((out, i + 1));
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    invalid("unclosed conditional in format string")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(pattern: &str, format: &str, flags: &str, input: &str) -> String {
        apply_transform(pattern, format, flags, input)
            .unwrap_or_else(|e| panic!("{pattern} / {format} / {flags} on {input:?}: {e}"))
    }

    #[test]
    fn vscode_doc_examples() {
        // From the VS Code snippet docs, filename example-123.456-TEST.js.
        let f = "example-123.456-TEST.js";
        assert_eq!(t(r"[\.]", "_", "", f), "example-123_456-TEST.js");
        assert_eq!(t(r"[\.-]", "_", "g", f), "example_123_456_TEST_js");
        assert_eq!(t("(.*)", "${1:/upcase}", "", f), "EXAMPLE-123.456-TEST.JS");
        assert_eq!(t("[^0-9a-z]", "", "gi", f), "example123456TESTjs");
        assert_eq!(t(r"(.*)\..+$", "$1", "", "foo.txt"), "foo");
        // No match: input unchanged (replace semantics).
        assert_eq!(t(r"(.*)\..+$", "$1", "", "Makefile"), "Makefile");
    }

    #[test]
    fn classes_anchors_quantifiers() {
        assert_eq!(t(r"^\d+$", "num", "", "12345"), "num");
        assert_eq!(t(r"^\d+$", "num", "", "12a"), "12a");
        assert_eq!(
            t(r"\b\w", "${0:/upcase}", "g", "hello world"),
            "Hello World"
        );
        assert_eq!(t("a{2,3}", "X", "", "aaaa"), "Xa");
        assert_eq!(t("a{2,3}?", "X", "", "aaaa"), "Xaa");
        assert_eq!(t("a{2,}", "X", "", "aaaa"), "X");
        assert_eq!(t("a{3}", "X", "", "aaaa"), "Xa");
        assert_eq!(t("colou?r", "C", "g", "color colour"), "C C");
        assert_eq!(t("[a-cx-z]+", "X", "g", "abcxyz09"), "X09");
        assert_eq!(t("[^a-c]+", "X", "", "abcXYZabc"), "abcXabc");
        assert_eq!(t(r"[\d\s]+", "_", "g", "a1 b2"), "a_b_");
        assert_eq!(t("[]", "X", "", "a]b"), "a]b"); // empty class never matches
        assert_eq!(t("[^]", "X", "g", "ab\n"), "XXX");
        assert_eq!(t(".", "X", "g", "a\nb"), "X\nX");
        assert_eq!(t(".", "X", "gs", "a\nb"), "XXX");
        assert_eq!(t("^b", "X", "m", "a\nb"), "a\nX");
        assert_eq!(t("^b", "X", "", "a\nb"), "a\nb");
        assert_eq!(t("a$", "X", "m", "a\nb"), "X\nb");
        assert_eq!(t(r"\B", "-", "g", "ab cd"), "a-b c-d");
        assert_eq!(t("a|ab", "X", "", "ab"), "Xb"); // leftmost-first
        assert_eq!(t("ab|a", "X", "", "ab"), "X");
        assert_eq!(t("(a+)(b*)", "$2$1", "", "aab"), "baa");
        assert_eq!(t("(?:ab)+", "X", "", "ababab"), "X");
        assert_eq!(t("a+?", "X", "", "aaa"), "Xaa");
        assert_eq!(t("(a|b|c)*", "[$0]", "", "abcba"), "[abcba]");
        assert_eq!(t(r"\x41B", "X", "", "AB"), "X");
        assert_eq!(t(r"\u0041\x42", "X", "", "AB"), "X");
        assert_eq!(t(r"a\/b", "X", "", "a/b"), "X");
        assert_eq!(t("HELLO", "x", "i", "say hello"), "say x");
        assert_eq!(t("[k]", "x", "i", "K"), "x");
        assert_eq!(t("[^k]", "x", "i", "K"), "K");
    }

    #[test]
    fn empty_matches_and_global() {
        assert_eq!(t("x*", "-", "g", "ab"), "-a-b-");
        assert_eq!(t("x*", "-", "", "ab"), "-ab");
        assert_eq!(t("", "-", "g", "ab"), "-a-b-");
        assert_eq!(t("(a*)*", "[$1]", "", "aaa"), "[aaa]");
        assert_eq!(t("(a*)+$", "[$1]", "", "b"), "b[]");
        assert_eq!(t("a?", "X", "g", "ba"), "XbXX");
    }

    #[test]
    fn case_modifiers() {
        assert_eq!(t("(.*)", "${1:/capitalize}", "", "fooBar"), "FooBar");
        assert_eq!(t("(.*)", "${1:/downcase}", "", "FooBAR"), "foobar");
        assert_eq!(
            t("(.*)", "${1:/pascalcase}", "", "book-card_item name"),
            "BookCardItemName"
        );
        assert_eq!(
            t("(.*)", "${1:/camelcase}", "", "book-card_item"),
            "bookCardItem"
        );
        assert_eq!(t("(.*)", "${1:/camelcase}", "", "FooBar"), "fooBar");
        assert_eq!(
            t("(.*)", "${1:/snakecase}", "", "fooBar baz"),
            "foo_bar_baz"
        );
        assert_eq!(
            t("(.*)", "${1:/kebabcase}", "", "fooBar_baz"),
            "foo-bar-baz"
        );
        assert_eq!(
            t("(.*)", "${1:/snakecase}", "", "XMLHttpRequest"),
            "xml_http_request"
        );
        assert_eq!(
            t("(.*)", "${1:/pascalcase}", "", "XMLHttpRequest"),
            "XmlHttpRequest"
        );
        // The React useState pattern.
        assert_eq!(t("(.*)", "set${1:/capitalize}", "", "count"), "setCount");
    }

    #[test]
    fn conditionals_and_named_groups() {
        // Namespace-from-path style conditional.
        assert_eq!(t(r"^(\w+)|(\W)", "${2:+.}", "g", "src/foo/bar"), ".foo.bar");
        assert_eq!(t("(a)?b", "${1:?has-a:no-a}", "", "ab"), "has-a");
        assert_eq!(t("(a)?b", "${1:?has-a:no-a}", "", "b"), "no-a");
        assert_eq!(t("(a)?b", "${1:-fallback}", "", "b"), "fallback");
        assert_eq!(t("(a)?b", "${1:fallback}", "", "ab"), "a");
        assert_eq!(t("(a)?b", "${1:+yes}", "", "b"), "");
        assert_eq!(
            t(
                r"(?<word>\w+)-(?<num>\d+)",
                "$num/$word/${word:/upcase}",
                "",
                "abc-42"
            ),
            "42/abc/ABC"
        );
        // Unknown $name stays literal; $$ is a literal-ish $ + ref rules.
        assert_eq!(t("(a)", "$foo $1 $$", "", "a"), "$foo a $$");
        // Group that did not participate / does not exist: empty.
        assert_eq!(t("(a)|(b)", "[$2][$9]", "", "a"), "[][]");
    }

    #[test]
    fn unsupported_and_invalid_are_errors() {
        for (pat, why) in [
            ("(?=a)b", "lookahead"),
            ("(?<=a)b", "lookbehind"),
            (r"(a)\1", "backreference"),
            (r"\p{L}+", "property"),
            ("a*+", "possessive"),
            ("(?x)a b", "inline x flag"),
        ] {
            let e = apply_transform(pat, "$0", "", "ab").unwrap_err();
            assert!(matches!(e, RegexError::Unsupported(_)), "{why}: {e}");
        }
        for pat in ["(a", "[a", "a{2,1}", "*a", "a**", ")", "[z-a]", "\\"] {
            assert!(
                apply_transform(pat, "$0", "", "ab").is_err(),
                "pattern {pat:?} should error"
            );
        }
        assert!(apply_transform("a", "${1:/shout}", "", "a").is_err());
        assert!(apply_transform("a", "${x}", "", "a").is_err());
        assert!(apply_transform("a", "$0", "y", "a").is_err()); // sticky flag
        assert!(apply_transform("a{10001}", "$0", "", "a").is_err());
    }

    #[test]
    fn no_redos_linear_time() {
        // Classic catastrophic patterns for backtrackers.
        let input = "a".repeat(5000) + "b";
        assert_eq!(t("(a+)+$", "X", "", &input), input);
        assert_eq!(t("(a|aa)+$", "X", "", &input), input);
        assert_eq!(t("(.*)*b", "X", "", &input), "X");
        let long = "x".repeat(60_000);
        assert_eq!(t("y", "X", "g", &long), long);
    }

    #[test]
    fn capture_priority_matches_js() {
        // Leftmost-first priority through repeats/alternation,
        // checked against JS String.replace semantics.
        assert_eq!(t("(a|b){1,2}", "[$1]", "", "ab"), "[b]");
        assert_eq!(t("(a?){2}", "[$1]", "", "a"), "[]");
        assert_eq!(t("(ab|a)(b?)", "$1|$2", "", "ab"), "ab|");
        assert_eq!(t("(a|ab)(c|bcd)(d*)", "$1|$2|$3", "", "abcd"), "a|bcd|");
        assert_eq!(t("(a*)(a*)", "[$1][$2]", "", "aa"), "[aa][]");
        assert_eq!(t("(a*?)(a*)", "[$1][$2]", "", "aa"), "[][aa]");
        assert_eq!(t("(a+?)(a+)", "[$1][$2]", "", "aaa"), "[a][aa]");
        assert_eq!(t("(a|aa)+", "[$1]", "", "aaa"), "[a]");
        assert_eq!(t("^", "X", "gm", "a\nb"), "Xa\nXb");
        assert_eq!(t("$", "X", "gm", "a\nb"), "aX\nbX");
        assert_eq!(t(r"\b", "|", "g", "hi there"), "|hi| |there|");
        assert_eq!(t(r"[a-\d]", "X", "g", "a-5b"), "XXXb");
        assert_eq!(t(r"[\d-z]", "X", "g", "5-z a"), "XXX a");
        assert_eq!(t("a{0}", "X", "g", "ab"), "XaXbX");
        assert_eq!(t("(|a)", "[$1]", "", "a"), "[]a");
    }

    #[test]
    fn case_canonicalization_matches_js() {
        assert_eq!(t("é", "X", "i", "É"), "X");
        assert_eq!(t("σ", "X", "i", "ς"), "X");
        assert_eq!(t("[σ]", "X", "i", "ς"), "X");
        // No multi-char folds and no ASCII-crossing folds.
        assert_eq!(t("ß", "X", "i", "ẞ"), "ẞ");
        assert_eq!(t("k", "X", "i", "\u{212a}"), "\u{212a}");
        assert_eq!(t("[k]", "X", "i", "\u{212a}"), "\u{212a}");
        assert!(apply_transform("a", "X", "gg", "a").is_err());
        assert!(apply_transform("(?<1a>a)", "X", "", "a").is_err());
    }

    #[test]
    fn inline_flags_scoped_and_bare() {
        assert_eq!(t("(?i)hello", "x", "", "HELLO"), "x");
        assert_eq!(t("a(?i)b", "x", "", "aB"), "x");
        assert_eq!(t("a(?i)b", "x", "", "AB"), "AB");
        // Scoped: flag ends at the group close.
        assert_eq!(t("(?i:a)b", "x", "", "Ab"), "x");
        assert_eq!(t("(?i:a)b", "x", "", "AB"), "AB");
        // Negation overrides the transform-level flag.
        assert_eq!(t("(?-i:a)b", "x", "i", "aB"), "x");
        assert_eq!(t("(?-i:a)b", "x", "i", "AB"), "AB");
        // Bare directive inside a group does not leak past it.
        assert_eq!(t("(a(?i)b)c", "x", "", "aBc"), "x");
        assert_eq!(t("(a(?i)b)c", "x", "", "aBC"), "aBC");
        // m and s inline, including scoped dot-all.
        assert_eq!(t("(?m)^b", "x", "", "a\nb"), "a\nx");
        assert_eq!(t("(?s:.)b", "x", "", "\nb"), "x");
        assert_eq!(t("(?s:.)b", "x", "", "ab"), "x");
        // Class snapshot honours the directive.
        assert_eq!(t("(?i)[a-z]+", "x", "", "ABC"), "x");
        for pat in ["(?i)*a", "(?ii)a", "(?i-i)a", "(?g)a", "(?-)a", "(?-:a)"] {
            assert!(apply_transform(pat, "$0", "", "a").is_err(), "{pat}");
        }
    }

    #[test]
    fn repeat_iterations_clear_captures() {
        // JS: captures inside a repeated atom reset each
        // iteration, so a branch not taken last leaves $1 unset.
        assert_eq!(t("(?:(a)|b)+", "[$1]", "", "ab"), "[]");
        assert_eq!(t("(?:(a)|b)+", "[$1]", "", "ba"), "[a]");
        assert_eq!(t("(?:(a)|b){2}", "[$1]", "", "ab"), "[]");
        assert_eq!(t("((a)|b)+", "$1|$2", "", "ab"), "b|");
        assert_eq!(t("(?:(a)(b)?)+", "$1|$2", "", "aba"), "a|");
        // A group outside the repeat is not cleared.
        assert_eq!(t("(x)(?:(a)|b)+", "$1|$2", "", "xab"), "x|");
    }

    #[test]
    fn multiline_anchors_all_line_terminators() {
        assert_eq!(t("^b", "x", "m", "a\rb"), "a\rx");
        assert_eq!(t("a$", "x", "m", "a\rb"), "x\rb");
        assert_eq!(t("^b", "x", "m", "a\u{2028}b"), "a\u{2028}x");
        assert_eq!(t("a$", "x", "m", "a\u{2029}b"), "x\u{2029}b");
        // Without m, only text start/end anchor.
        assert_eq!(t("^b", "x", "", "a\rb"), "a\rb");
    }

    #[test]
    fn unicode_named_groups() {
        assert_eq!(
            t(
                "(?<caf\u{e9}>\\w+)",
                "$caf\u{e9}/${caf\u{e9}:/upcase}",
                "",
                "abc"
            ),
            "abc/ABC"
        );
    }

    #[test]
    fn deep_epsilon_chains_do_not_overflow() {
        // Long alternation / optional chains recurse in the Pike
        // VM epsilon closure; they must stay within stack limits
        // at the pattern-size cap.
        let alt = vec!["a"; 1000].join("|");
        assert_eq!(t(&alt, "X", "", "a"), "X");
        let opt = "a?".repeat(1000);
        assert_eq!(t(&opt, "X", "", ""), "X");
        // Repeat expansion makes a program-length epsilon chain
        // from a tiny pattern; the closure is iterative.
        assert_eq!(t("(?:a|){0,4000}", "X", "", ""), "X");
        assert_eq!(t("(?:a?b?){0,3000}", "X", "", "ab"), "X");
    }

    #[test]
    fn budget_and_size_caps() {
        let big_pattern = "a".repeat(MAX_PATTERN_CHARS + 1);
        assert!(matches!(
            apply_transform(&big_pattern, "$0", "", "a"),
            Err(RegexError::TooComplex(_))
        ));
        let big_input = "a".repeat(MAX_INPUT_CHARS + 1);
        assert!(matches!(
            apply_transform("a", "$0", "", &big_input),
            Err(RegexError::TooComplex(_))
        ));
        // Format repeating a large capture hits the output cap.
        let format = "$1".repeat(2000);
        assert!(matches!(
            apply_transform("(.*)", &format, "", &"a".repeat(10_000)),
            Err(RegexError::TooComplex(_))
        ));
        // Huge repeat expansion hits the program cap, not memory.
        assert!(matches!(
            apply_transform("(abcdef){9000}", "$0", "", "a"),
            Err(RegexError::TooComplex(_))
        ));
    }
    #[test]
    fn proof3_empty_repeat_and_class_clone_bombs_refused() {
        // Exact repeats of an empty atom emit no instructions, so
        // the program cap never charged the compile loop.
        assert!(matches!(
            apply_transform("(((?:){1000}){1000}){1000}", "X", "", ""),
            Err(RegexError::TooComplex(_))
        ));
        assert!(matches!(
            apply_transform("((?:a{0}){1000}){1000}", "X", "", ""),
            Err(RegexError::TooComplex(_))
        ));
        // Each repeat clones the whole class; the program cap
        // counted instructions, not cloned class payload.
        let class_bomb = format!("(?:[{}]){{10000}}", "a-a".repeat(1300));
        assert!(matches!(
            apply_transform(&class_bomb, "X", "", "a"),
            Err(RegexError::TooComplex(_))
        ));
        // Ordinary repeats and classes still compile and match.
        assert_eq!(apply_transform("[a-c]{3}", "$0", "", "abc").unwrap(), "abc");
        assert_eq!(apply_transform("(?:){5}a", "$0", "", "a").unwrap(), "a");
    }
    #[test]
    fn proof7b_apply_over_cap_input_refused() {
        let re = Regex::compile("a", "").unwrap();
        let format = Format::parse("$0", &[]).unwrap();
        let huge = "a".repeat(MAX_INPUT_CHARS * 4);
        assert!(re.apply(&huge, &format).is_err());
        assert!(re.apply("a", &format).is_ok());
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_format_group_index_overflow_refused_not_panic() {
        let huge = format!("${}", "9".repeat(100));
        assert!(
            Format::parse(&huge, &[]).is_err(),
            "huge group index accepted/panicked"
        );
        let huge = format!("${{{}}}", "9".repeat(100));
        assert!(Format::parse(&huge, &[]).is_err());
        assert!(Format::parse("$1", &[None, None]).is_ok());
        assert!(Format::parse("${1:/upcase}", &[None, None]).is_ok());
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_huge_repeat_count_not_literal() {
        assert!(apply_transform("a{999999999999}", "$0", "", "a{999999999999}").is_err());
        assert!(apply_transform("a{10001}", "$0", "", "a").is_err());
    }
}
