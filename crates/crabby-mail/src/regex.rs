//! Mail Leap-5: a small, bounded POSIX-ERE-style regex engine
//! for Sieve `:regex` (RFC 5228 regex extension).
//!
//! Sieve `:regex` was parsed only so validation could reject
//! it. This module implements the real thing, offline and
//! dependency-free:
//!
//! - unanchored search (the pattern matches anywhere in the
//!   value, per the regex extension), `^` / `$` anchors;
//! - `.` (any char except newline), bracket expressions with
//!   negation, ranges, a literal `]` first, and POSIX classes
//!   (`[:alpha:]`, `[:digit:]`, `[:alnum:]`, `[:space:]`,
//!   `[:upper:]`, `[:lower:]`, `[:punct:]`, `[:xdigit:]`,
//!   `[:cntrl:]`, `[:print:]`, `[:graph:]`, `[:blank:]`);
//! - alternation `|`, groups `(...)`, and the quantifiers
//!   `*`, `+`, `?`, `{n}`, `{n,}`, `{n,m}`;
//! - backslash escapes of metacharacters, `\n`/`\t`/`\r`, and
//!   the common class shorthands `\d \w \s \D \W \S` (a
//!   documented extension; POSIX ERE does not define them, and
//!   servers that reject them will refuse the script at upload
//!   — local preview matching them is still honest because the
//!   validator notes the extension);
//! - ASCII case folding when the Sieve comparator is
//!   `i;ascii-casemap` (the default); exact matching under
//!   `i;octet`.
//!
//! Honest limits: no backreferences (`\1` is a compile error,
//! never approximated), no collating symbols (`[.ch.]`) or
//! equivalence classes (`[=a=]`) — also compile errors. The
//! matcher is a backtracker with a hard step budget, so a
//! hostile pattern/value pair (nested quantifiers) terminates
//! with an error the caller surfaces, instead of hanging the
//! preview. Pattern size, node count, nesting, and repeat
//! counts are all capped at compile time.

/// Compile-time caps (Leap-2 bound discipline).
pub const MAX_REGEX_PATTERN_CHARS: usize = 8_192;
pub const MAX_REGEX_NODES: usize = 4_096;
pub const MAX_REGEX_NESTING: usize = 32;
pub const MAX_REGEX_REPEAT: u32 = 1_000;
/// Backtracking step budget per `is_match` call. Exhaustion is
/// an error, not a silent `false`.
pub const MAX_REGEX_STEPS: u64 = 200_000;
/// Longest value the local preview will regex over. Header
/// values are far below this; a body test over a huge body
/// reports the bound instead of recursing over megabytes.
pub const MAX_REGEX_VALUE_CHARS: usize = 16_384;
/// Matcher recursion-depth cap. Group repeats recurse once per
/// consumed occurrence, so without this a pattern like `(a+)+$`
/// over a long value overflows the stack (abort) long before
/// the step budget runs out. Exceeding it is an honest `Err`,
/// like budget exhaustion; single-char repeats are iterative
/// and unaffected. Depth counts continuation frames, so a
/// group nested N deep costs ~2N per occurrence; 256 keeps
/// ordinary nested patterns matching while staying far below
/// a 2 MiB thread stack even with debug-sized frames.
pub const MAX_REGEX_MATCH_DEPTH: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
enum ClassKind {
    Alpha,
    Digit,
    Alnum,
    Space,
    Upper,
    Lower,
    Punct,
    XDigit,
    Cntrl,
    Print,
    Graph,
    Blank,
    Word,
}

impl ClassKind {
    fn from_name(name: &str) -> Option<ClassKind> {
        Some(match name {
            "alpha" => ClassKind::Alpha,
            "digit" => ClassKind::Digit,
            "alnum" => ClassKind::Alnum,
            "space" => ClassKind::Space,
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
    fn contains(&self, c: char) -> bool {
        match self {
            ClassKind::Alpha => c.is_ascii_alphabetic(),
            ClassKind::Digit => c.is_ascii_digit(),
            ClassKind::Alnum => c.is_ascii_alphanumeric(),
            ClassKind::Space => matches!(c, ' ' | '\t' | '\n' | '\r' | '\u{0b}' | '\u{0c}'),
            ClassKind::Upper => c.is_ascii_uppercase(),
            ClassKind::Lower => c.is_ascii_lowercase(),
            ClassKind::Punct => c.is_ascii_punctuation(),
            ClassKind::XDigit => c.is_ascii_hexdigit(),
            ClassKind::Cntrl => c.is_ascii_control(),
            ClassKind::Print => (' '..='~').contains(&c),
            ClassKind::Graph => ('!'..='~').contains(&c),
            ClassKind::Blank => matches!(c, ' ' | '\t'),
            ClassKind::Word => c.is_ascii_alphanumeric() || c == '_',
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Atom {
    Char(char),
    AnyChar,
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
        classes: Vec<ClassKind>,
    },
    Group(Box<Node>),
    StartAnchor,
    EndAnchor,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Repeat {
    atom: Atom,
    min: u32,
    /// `None` = unbounded.
    max: Option<u32>,
}

/// Alternation of sequences.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Node {
    branches: Vec<Vec<Repeat>>,
}

/// Per-character Unicode case folding for the local filter
/// engine's case-insensitive matching (Sieve paths keep
/// ASCII casemap and never call this). Unlike whole-string folding this cannot expand
/// (`ß` stays `ß`, so `straße` matches `STRAßE` but not
/// `STRASSE`); characters whose lowercase is multi-char
/// (e.g. `İ`) are left as-is rather than truncated.
fn fold_char(c: char) -> char {
    match c {
        'ς' => 'σ',
        'ſ' => 's',
        'µ' => 'μ',
        _ => {
            let mut lower = c.to_lowercase();
            match (lower.next(), lower.next()) {
                (Some(one), None) => one,
                _ => c,
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct Regex {
    root: Node,
    case_insensitive: bool,
    unicode_fold: bool,
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
    nodes: usize,
    case_insensitive: bool,
    unicode_fold: bool,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }
    fn fold(&self, c: char) -> char {
        if !self.case_insensitive {
            c
        } else if self.unicode_fold {
            fold_char(c)
        } else {
            c.to_ascii_lowercase()
        }
    }
    fn count_node(&mut self) -> Result<(), String> {
        self.nodes += 1;
        if self.nodes > MAX_REGEX_NODES {
            return Err(format!("regex has more than {MAX_REGEX_NODES} nodes"));
        }
        Ok(())
    }

    fn parse_alt(&mut self, depth: usize) -> Result<Node, String> {
        if depth > MAX_REGEX_NESTING {
            return Err(format!("regex nesting deeper than {MAX_REGEX_NESTING}"));
        }
        let mut branches = vec![self.parse_seq(depth)?];
        while self.peek() == Some('|') {
            self.bump();
            branches.push(self.parse_seq(depth)?);
        }
        Ok(Node { branches })
    }

    fn parse_seq(&mut self, depth: usize) -> Result<Vec<Repeat>, String> {
        let mut out = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            let atom = self.parse_atom(depth)?;
            self.count_node()?;
            let (min, max) = self.parse_quantifier()?;
            // Anchors cannot be quantified in POSIX ERE; treat
            // a quantifier after ^/$ as a literal-atom error so
            // the script author hears about it.
            if matches!(atom, Atom::StartAnchor | Atom::EndAnchor) && (min, max) != (1, Some(1)) {
                return Err("regex anchor ^/$ must not carry a quantifier".into());
            }
            out.push(Repeat { atom, min, max });
        }
        Ok(out)
    }

    fn parse_quantifier(&mut self) -> Result<(u32, Option<u32>), String> {
        match self.peek() {
            Some('*') => {
                self.bump();
                Ok((0, None))
            }
            Some('+') => {
                self.bump();
                Ok((1, None))
            }
            Some('?') => {
                self.bump();
                Ok((0, Some(1)))
            }
            Some('{') => {
                // `{` not starting a valid interval is a
                // literal in POSIX ERE; only consume when the
                // full {n[,m]} shape parses.
                let save = self.pos;
                self.bump();
                let min = self.parse_count();
                let parsed = match (min, self.peek()) {
                    (Some(n), Some('}')) => {
                        self.bump();
                        Some((n, Some(n)))
                    }
                    (Some(n), Some(',')) => {
                        self.bump();
                        if self.peek() == Some('}') {
                            self.bump();
                            Some((n, None))
                        } else if let Some(m) = self.parse_count() {
                            if self.peek() == Some('}') {
                                self.bump();
                                Some((n, Some(m)))
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                match parsed {
                    Some((min, max)) => {
                        if min > MAX_REGEX_REPEAT
                            || max.is_some_and(|m| m > MAX_REGEX_REPEAT || m < min)
                        {
                            return Err(format!(
                                "regex repeat {{{min},{}}} out of range (max {MAX_REGEX_REPEAT}, min <= max)",
                                max.map(|m| m.to_string()).unwrap_or_default()
                            ));
                        }
                        Ok((min, max))
                    }
                    None => {
                        self.pos = save;
                        Ok((1, Some(1)))
                    }
                }
            }
            _ => Ok((1, Some(1))),
        }
    }

    fn parse_count(&mut self) -> Option<u32> {
        let start = self.pos;
        let mut value: u64 = 0;
        while let Some(c) = self.peek() {
            if !c.is_ascii_digit() {
                break;
            }
            value = value
                .saturating_mul(10)
                .saturating_add(u64::from(c as u32 - '0' as u32));
            if value > u64::from(MAX_REGEX_REPEAT) * 10 {
                return None;
            }
            self.bump();
        }
        if self.pos == start {
            None
        } else {
            u32::try_from(value).ok()
        }
    }

    fn parse_atom(&mut self, depth: usize) -> Result<Atom, String> {
        let c = self.bump().ok_or("regex ends unexpectedly")?;
        match c {
            '(' => {
                let inner = self.parse_alt(depth + 1)?;
                if self.bump() != Some(')') {
                    return Err("regex group is missing its closing )".into());
                }
                Ok(Atom::Group(Box::new(inner)))
            }
            '[' => self.parse_class(),
            '.' => Ok(Atom::AnyChar),
            '^' => Ok(Atom::StartAnchor),
            '$' => Ok(Atom::EndAnchor),
            '*' | '+' | '?' => Err(format!("regex quantifier {c:?} has nothing to repeat")),
            '\\' => self.parse_escape(),
            other => Ok(Atom::Char(self.fold(other))),
        }
    }

    fn parse_escape(&mut self) -> Result<Atom, String> {
        let c = self.bump().ok_or("regex ends with a lone backslash")?;
        let class = |kind: ClassKind, negated: bool| Atom::Class {
            negated,
            ranges: Vec::new(),
            classes: vec![kind],
        };
        Ok(match c {
            'd' => class(ClassKind::Digit, false),
            'D' => class(ClassKind::Digit, true),
            'w' => class(ClassKind::Word, false),
            'W' => class(ClassKind::Word, true),
            's' => class(ClassKind::Space, false),
            'S' => class(ClassKind::Space, true),
            'n' => Atom::Char('\n'),
            't' => Atom::Char('\t'),
            'r' => Atom::Char('\r'),
            '1'..='9' => {
                return Err(format!(
                    "regex backreference \\{c} is not supported by this client"
                ))
            }
            other if other.is_ascii_alphanumeric() => {
                return Err(format!("regex escape \\{other} is not supported"))
            }
            other => Atom::Char(self.fold(other)),
        })
    }

    fn parse_class(&mut self) -> Result<Atom, String> {
        let negated = if self.peek() == Some('^') {
            self.bump();
            true
        } else {
            false
        };
        let mut ranges: Vec<(char, char)> = Vec::new();
        let mut classes: Vec<ClassKind> = Vec::new();
        // A `]` immediately after `[` or `[^` is a literal.
        let mut first = true;
        loop {
            let c = self
                .peek()
                .ok_or("regex bracket expression is missing its closing ]")?;
            if c == ']' && !first {
                self.bump();
                break;
            }
            let was_first = first;
            first = false;
            // POSIX class [[:alpha:]], collating [.ch.],
            // equivalence [=a=]. The latter two open directly
            // after the bracket; only treat them as such when
            // their closer exists, so a literal [.a] class
            // still parses as dot-or-a.
            let special =
                if c == '[' && matches!(self.chars.get(self.pos + 1), Some(':' | '.' | '=')) {
                    Some((self.chars[self.pos + 1], self.pos + 2))
                } else if was_first && matches!(c, '.' | '=') {
                    Some((c, self.pos + 1))
                } else {
                    None
                };
            if let Some((kind, start)) = special {
                let closer = [kind, ']'];
                let mut end = start;
                while end + 1 < self.chars.len()
                    && !(self.chars[end] == closer[0] && self.chars[end + 1] == closer[1])
                {
                    end += 1;
                }
                if end + 1 >= self.chars.len() {
                    if kind == ':' {
                        return Err("regex bracket expression is missing its closing ]".into());
                    }
                    // No closer: literal characters, fall through.
                } else {
                    let name: String = self.chars[start..end].iter().collect();
                    if kind != ':' {
                        return Err(format!(
                        "regex collating/equivalence class [{kind}{name}{kind}] is not supported by this client"
                    ));
                    }
                    let class = ClassKind::from_name(&name)
                        .ok_or_else(|| format!("unknown POSIX class [:{name}:] in regex"))?;
                    classes.push(class);
                    self.pos = end + 2;
                    continue;
                }
            }
            self.bump();
            let lo = if c == '\\' {
                // Inside brackets a backslash is literal in
                // POSIX ERE, but Sieve authors routinely write
                // \] and \\; accept the escaped char literally.
                let escaped = self.bump().ok_or("regex ends with a lone backslash")?;
                self.fold(escaped)
            } else {
                self.fold(c)
            };
            // Range, unless the `-` is last before `]`.
            if self.peek() == Some('-') && self.chars.get(self.pos + 1).is_some_and(|&n| n != ']') {
                self.bump(); // '-'
                let hi_raw = self.bump().ok_or("regex range is missing its end")?;
                let hi = if hi_raw == '\\' {
                    let escaped = self.bump().ok_or("regex ends with a lone backslash")?;
                    self.fold(escaped)
                } else {
                    self.fold(hi_raw)
                };
                if hi < lo {
                    return Err(format!("regex range {lo:?}-{hi:?} is reversed"));
                }
                ranges.push((lo, hi));
            } else {
                ranges.push((lo, lo));
            }
            if ranges.len() + classes.len() > MAX_REGEX_NODES {
                return Err(format!("regex has more than {MAX_REGEX_NODES} nodes"));
            }
        }
        Ok(Atom::Class {
            negated,
            ranges,
            classes,
        })
    }
}

impl Regex {
    /// Compile a Sieve `:regex` pattern. `case_insensitive`
    /// mirrors the `i;ascii-casemap` comparator (ASCII fold
    /// only, exactly like the other match types).
    pub fn compile(pattern: &str, case_insensitive: bool) -> Result<Regex, String> {
        Self::compile_fold(pattern, case_insensitive, false)
    }

    /// Compile for the local filter engine, whose
    /// case-insensitive matching is Unicode folding rather
    /// than Sieve's `i;ascii-casemap`. Folding is per
    /// character (`ß` does not expand to `ss` here).
    pub fn compile_unicode_fold(pattern: &str, case_insensitive: bool) -> Result<Regex, String> {
        Self::compile_fold(pattern, case_insensitive, true)
    }

    fn compile_fold(
        pattern: &str,
        case_insensitive: bool,
        unicode_fold: bool,
    ) -> Result<Regex, String> {
        if pattern.chars().count() > MAX_REGEX_PATTERN_CHARS {
            return Err(format!(
                "regex pattern longer than {MAX_REGEX_PATTERN_CHARS} chars"
            ));
        }
        let mut parser = Parser {
            chars: pattern.chars().collect(),
            pos: 0,
            nodes: 0,
            case_insensitive,
            unicode_fold,
        };
        let root = parser.parse_alt(0)?;
        if parser.pos != parser.chars.len() {
            return Err(format!(
                "regex has an unmatched {:?} at position {}",
                parser.chars[parser.pos], parser.pos
            ));
        }
        Ok(Regex {
            root,
            case_insensitive,
            unicode_fold,
        })
    }

    /// Unanchored search: true when the pattern matches
    /// anywhere in `text`. `Err` when the step budget is
    /// exhausted (pathological backtracking) — the caller
    /// surfaces that instead of treating it as no-match.
    pub fn is_match(&self, text: &str) -> Result<bool, String> {
        if text.chars().count() > MAX_REGEX_VALUE_CHARS {
            return Err(format!(
                "value longer than {MAX_REGEX_VALUE_CHARS} chars; too long for local regex preview"
            ));
        }
        let input: Vec<char> = text
            .chars()
            .map(|c| {
                if !self.case_insensitive {
                    c
                } else if self.unicode_fold {
                    fold_char(c)
                } else {
                    c.to_ascii_lowercase()
                }
            })
            .collect();
        let budget = std::cell::Cell::new(MAX_REGEX_STEPS);
        for start in 0..=input.len() {
            match match_node(&self.root, &input, start, &budget, 0) {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }
}

fn spend(budget: &std::cell::Cell<u64>) -> Result<(), String> {
    if budget.get() == 0 {
        return Err(format!(
            "regex matching exceeded {MAX_REGEX_STEPS} steps (pattern too complex for local preview)"
        ));
    }
    budget.set(budget.get() - 1);
    Ok(())
}

fn match_node(
    node: &Node,
    input: &[char],
    pos: usize,
    budget: &std::cell::Cell<u64>,
    depth: usize,
) -> Result<bool, String> {
    for branch in &node.branches {
        if match_seq(branch, input, pos, budget, depth, &mut |_, _| Ok(true))? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Match `seq` at `pos`; on success call `rest` with the end
/// position and the actual recursion depth reached
/// (continuation-passing so groups and repeats backtrack into
/// what follows them). Carrying depth through the continuation
/// is load-bearing: a quantified group nested ten deep adds
/// ten stack levels per occurrence, so recursing at
/// `depth + 1` from the repeat alone would undercount the
/// real stack by the nesting factor and overflow before the
/// cap fires.
fn match_seq(
    seq: &[Repeat],
    input: &[char],
    pos: usize,
    budget: &std::cell::Cell<u64>,
    depth: usize,
    rest: &mut dyn FnMut(usize, usize) -> Result<bool, String>,
) -> Result<bool, String> {
    // Deterministic single-occurrence atoms (literal chars,
    // classes, anchors) need no backtracking choice, so consume
    // them iteratively: a long literal pattern must not recurse
    // once per character. Recursion (and the depth cap) then
    // only governs genuine choice points: quantified atoms,
    // groups, and alternation.
    let mut seq = seq;
    let mut pos = pos;
    loop {
        spend(budget)?;
        if depth > MAX_REGEX_MATCH_DEPTH {
            return Err(format!(
                "regex matching exceeded {MAX_REGEX_MATCH_DEPTH} recursion depth (pattern too complex for local preview)"
            ));
        }
        let Some((first, tail)) = seq.split_first() else {
            return rest(pos, depth);
        };
        if first.min == 1 && first.max == Some(1) {
            match &first.atom {
                Atom::StartAnchor => {
                    if pos != 0 {
                        return Ok(false);
                    }
                    seq = tail;
                    continue;
                }
                Atom::EndAnchor => {
                    if pos != input.len() {
                        return Ok(false);
                    }
                    seq = tail;
                    continue;
                }
                atom => {
                    if let Some(matches) =
                        input.get(pos).and_then(|&c| single_char_matches(atom, c))
                    {
                        if !matches {
                            return Ok(false);
                        }
                        pos += 1;
                        seq = tail;
                        continue;
                    }
                    if matches!(atom, Atom::Char(_) | Atom::AnyChar | Atom::Class { .. }) {
                        // End of input on a required char.
                        return Ok(false);
                    }
                }
            }
        }
        return match_repeat(first, 0, input, pos, budget, depth, &mut |next, d| {
            match_seq(tail, input, next, budget, d + 1, rest)
        });
    }
}

/// Single-char atoms match at most one char, so their repeats
/// run iteratively (greedy consume, then backtrack the count)
/// instead of recursing once per character of a long value.
fn single_char_matches(atom: &Atom, c: char) -> Option<bool> {
    match atom {
        Atom::Char(want) => Some(c == *want),
        Atom::AnyChar => Some(c != '\n'),
        Atom::Class {
            negated,
            ranges,
            classes,
        } => {
            let inside = ranges.iter().any(|(lo, hi)| *lo <= c && c <= *hi)
                || classes.iter().any(|class| class.contains(c));
            Some(inside != *negated)
        }
        _ => None,
    }
}

fn match_repeat(
    repeat: &Repeat,
    count: u32,
    input: &[char],
    pos: usize,
    budget: &std::cell::Cell<u64>,
    depth: usize,
    rest: &mut dyn FnMut(usize, usize) -> Result<bool, String>,
) -> Result<bool, String> {
    spend(budget)?;
    if depth > MAX_REGEX_MATCH_DEPTH {
        return Err(format!(
            "regex matching exceeded {MAX_REGEX_MATCH_DEPTH} recursion depth (pattern too complex for local preview)"
        ));
    }
    if count == 0 {
        if let Some(_) = input
            .get(pos)
            .and_then(|&c| single_char_matches(&repeat.atom, c))
        {
            // Iterative path for Char/AnyChar/Class repeats.
            let cap = repeat.max.unwrap_or(u32::MAX);
            let mut taken: u32 = 0;
            while taken < cap {
                match input.get(pos + taken as usize) {
                    Some(&c) if single_char_matches(&repeat.atom, c).unwrap_or(false) => {
                        taken += 1;
                        spend(budget)?;
                    }
                    _ => break,
                }
            }
            let mut try_count = taken;
            loop {
                if try_count >= repeat.min && rest(pos + try_count as usize, depth)? {
                    return Ok(true);
                }
                if try_count == 0 {
                    break;
                }
                try_count -= 1;
                spend(budget)?;
            }
            return Ok(false);
        }
        if matches!(
            repeat.atom,
            Atom::Char(_) | Atom::AnyChar | Atom::Class { .. }
        ) {
            // End of input: only a zero-minimum repeat matches.
            return if repeat.min == 0 {
                rest(pos, depth)
            } else {
                Ok(false)
            };
        }
    }
    // Greedy: try one more occurrence first (when allowed),
    // then fall back to stopping here. An occurrence that
    // matches empty must not loop: it can satisfy `min` once,
    // after which only `rest` is tried.
    if repeat.max.is_none_or(|max| count < max) {
        let matched_more = match_atom(&repeat.atom, input, pos, budget, depth, &mut |next, d| {
            if next == pos {
                // Empty match: it can satisfy `min` once, after
                // which only `rest` is tried (further empty
                // matches change nothing and must not loop).
                return rest(next, d);
            }
            match_repeat(repeat, count + 1, input, next, budget, d + 1, rest)
        })?;
        if matched_more {
            return Ok(true);
        }
    }
    if count >= repeat.min {
        return rest(pos, depth);
    }
    Ok(false)
}

fn match_atom(
    atom: &Atom,
    input: &[char],
    pos: usize,
    budget: &std::cell::Cell<u64>,
    depth: usize,
    rest: &mut dyn FnMut(usize, usize) -> Result<bool, String>,
) -> Result<bool, String> {
    spend(budget)?;
    match atom {
        Atom::Char(c) => {
            if input.get(pos) == Some(c) {
                rest(pos + 1, depth)
            } else {
                Ok(false)
            }
        }
        Atom::AnyChar => match input.get(pos) {
            Some(&c) if c != '\n' => rest(pos + 1, depth),
            _ => Ok(false),
        },
        Atom::Class {
            negated,
            ranges,
            classes,
        } => match input.get(pos) {
            Some(&c) => {
                let inside = ranges.iter().any(|(lo, hi)| *lo <= c && c <= *hi)
                    || classes.iter().any(|class| class.contains(c));
                if inside != *negated {
                    rest(pos + 1, depth)
                } else {
                    Ok(false)
                }
            }
            None => Ok(false),
        },
        Atom::StartAnchor => {
            if pos == 0 {
                rest(pos, depth)
            } else {
                Ok(false)
            }
        }
        Atom::EndAnchor => {
            if pos == input.len() {
                rest(pos, depth)
            } else {
                Ok(false)
            }
        }
        Atom::Group(inner) => {
            for branch in &inner.branches {
                if match_seq(branch, input, pos, budget, depth + 1, rest)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
    }
}

/// Convenience: compile and search in one call.
pub fn regex_matches(pattern: &str, value: &str, case_insensitive: bool) -> Result<bool, String> {
    Regex::compile(pattern, case_insensitive)?.is_match(value)
}

/// [`regex_matches`] with Unicode case folding (local
/// filter engine; Sieve keeps ASCII casemap).
pub fn regex_matches_unicode_fold(
    pattern: &str,
    value: &str,
    case_insensitive: bool,
) -> Result<bool, String> {
    Regex::compile_unicode_fold(pattern, case_insensitive)?.is_match(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(pattern: &str, value: &str) -> bool {
        regex_matches(pattern, value, false).unwrap()
    }

    #[test]
    fn anchors_classes_quantifiers_alternation() {
        assert!(m("^invoice #[0-9]+$", "invoice #12345"));
        assert!(!m("^invoice #[0-9]+$", "re: invoice #12345"));
        assert!(m("invoice #[0-9]+", "re: invoice #12345 please"));
        assert!(m("^(urgent|important):", "important: read"));
        assert!(!m("^(urgent|important):", "normal: read"));
        assert!(m("colou?r", "color"));
        assert!(m("colou?r", "colour"));
        assert!(m("a{2,3}b", "xaab"));
        assert!(!m("a{2,3}b", "xab"));
        assert!(m("a{2,}b", "xaaaab"));
        assert!(m("[^0-9]+$", "abc"));
        assert!(!m("^[^0-9]+$", "abc1"));
        assert!(m("[]]x", "]x"));
        assert!(m("[a-c-]+", "abc-"));
        assert!(m("[[:alpha:]][[:digit:]]", "a1"));
        assert!(!m("[[:alpha:]][[:digit:]]", "11"));
        assert!(m(r"\d{4}-\d{2}", "due 2026-12"));
        assert!(m(r"file\.pdf$", "file.pdf"));
        assert!(!m(r"file\.pdf$", "fileXpdf"));
        assert!(m("^(ab)+$", "ababab"));
        assert!(!m("^(ab)+$", "aba"));
        assert!(m("^$", ""));
        assert!(!m("^$", "x"));
        // Backtracking: greedy .* must give back enough.
        assert!(m("^.*\\.pdf$", "a.b.pdf"));
        assert!(m("^a*aab$", "aaab"));
        // Empty-matching group under a quantifier terminates.
        assert!(m("^(a?)*b$", "aab"));
        assert!(m("^(a*)*$", "aaa"));
    }

    #[test]
    fn case_folding_is_ascii_only() {
        assert!(regex_matches("^INVOICE", "invoice #1", true).unwrap());
        assert!(!regex_matches("^INVOICE", "invoice #1", false).unwrap());
        assert!(regex_matches("^[A-Z]+$", "abc", true).unwrap());
        // Non-ASCII is not folded (i;ascii-casemap semantics).
        assert!(!regex_matches("^Ä", "ä", true).unwrap());
    }

    #[test]
    fn compile_errors_are_honest() {
        for bad in [
            "(unclosed",
            "[unclosed",
            "a**",
            "*a",
            r"(a)\1",
            "[.ch.]",
            "[=a=]",
            "[[:bogus:]]",
            "a{3,2}",
            "a{1001}",
            "^*a",
            "a\\",
            "[z-a]",
            ")",
        ] {
            assert!(
                Regex::compile(bad, false).is_err(),
                "{bad:?} must not compile"
            );
        }
        // `{` that is not an interval is a literal.
        assert!(m("a{b}", "a{b}"));
    }

    #[test]
    fn long_literal_and_group_repeat_stay_off_the_stack() {
        // Deterministic atoms are consumed iteratively, so a
        // literal far longer than the recursion-depth cap still
        // matches exactly (no depth error, no stack growth).
        let literal = "invoice-".repeat(200);
        assert!(m(&format!("^{literal}$"), &literal));
        assert!(!m(&format!("^{literal}$"), &format!("{literal}x")));
        // A quantified group recurses per occurrence; past the
        // depth cap that is an honest Err, never an abort.
        let many = "ab".repeat(500);
        let result = regex_matches("^(ab)+$", &many, false);
        assert!(result.is_err(), "depth cap reported: {result:?}");
        // Within the cap it still matches.
        assert!(m("^(ab)+$", &"ab".repeat(40)));
        // Deeply nested quantified group: depth must count the
        // nesting per occurrence, or this overflows the stack
        // long before the cap (regression: hostile-parser fuzz).
        let nested = "((((((((((a))))))))))*$";
        let result = regex_matches(nested, &"a".repeat(200), false);
        assert!(result.is_err(), "nested depth cap reported: {result:?}");
        assert!(m(nested, &"a".repeat(5)));
    }

    #[test]
    fn pathological_pattern_hits_step_budget_not_hang() {
        let pattern = "^(a+)+$";
        let value = format!("{}b", "a".repeat(40));
        let result = regex_matches(pattern, &value, false);
        assert!(result.is_err(), "budget exhaustion is reported: {result:?}");
    }
}
