//! Context-free grammar toolkit: BNF parsing, nullable/FIRST/FOLLOW, LL(1), LR(0)/SLR(1),
//! Earley/CYK parsing, transforms (left-recursion elimination, left factoring, CNF) — CFG
//! machinery the crate otherwise lacks. Std-only, deterministic (`BTreeMap`/`BTreeSet`;
//! tie-breaks: lowest production, shift before reduce, longest terminal), hostile-input
//! safe (`MAX_*` caps, iterative fixed points, depth/cycle guards). Tuple structs document
//! field order at each definition. BNF (`#`/`//` comments): `Name ::= alts ;` or
//! `Name -> alts ;` (`;` omittable before a later-line production), `|` separates
//! alternatives; nonterminals start uppercase or use `<angle>`; terminals are
//! `'quoted'`/`"quoted"` (escapes `\n \t \\ \' \"`), bare lowercase, or punctuation;
//! epsilon is `ε`/`epsilon`/`EPSILON`/`empty`/`eps`/`''`; first LHS starts, duplicates
//! dedupe, undefined nonterminals error.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
pub const MAX_INPUT_BYTES: usize = 65_536;
pub const MAX_PRODUCTIONS: usize = 512;
pub const MAX_SYMBOLS: usize = 512;
pub const MAX_RHS_LEN: usize = 64;
pub const MAX_TOKENS: usize = 4_096;
pub const MAX_PARSE_DEPTH: usize = 256;
pub const MAX_PARSE_STEPS: usize = 100_000;
pub const MAX_LR_STATES: usize = 1_024;
pub const MAX_EARLEY_ITEMS: usize = 200_000;
pub const MAX_CYK_INPUT: usize = 64; // CYK is O(n^3 * |P|)
pub const MAX_AMBIGUITY_COUNT: usize = 1_000;
pub const END_MARKER: &str = "$";
pub const EPSILON: &str = "ε";
type Set = BTreeSet<String>;
type Map = BTreeMap<String, Set>;
type LlMap = BTreeMap<(String, String), Vec<usize>>;
type ActMap = BTreeMap<(usize, String), Vec<SlrAction>>;
type GotoMap = BTreeMap<(usize, String), usize>;
type TransMap = BTreeMap<(usize, Symbol), usize>;
type Cell = BTreeMap<String, (usize, Option<usize>)>;
type CykTbl = BTreeMap<(usize, usize), Cell>;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leap23GrammarError {
    pub message: String,
}
impl Leap23GrammarError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}
impl fmt::Display for Leap23GrammarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "grammar error: {}", self.message)
    }
}
impl std::error::Error for Leap23GrammarError {}
pub type Result<T> = std::result::Result<T, Leap23GrammarError>;
fn err<T>(message: impl Into<String>) -> Result<T> {
    Err(Leap23GrammarError::new(message))
}
fn ensure(c: bool, m: &str) -> Result<()> {
    c.then_some(()).ok_or_else(|| Leap23GrammarError::new(m))
}
fn fixpoint(mut step: impl FnMut() -> bool) {
    while step() {}
}
/// Derived ordering (terminals first) fixes iteration order.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Symbol {
    Terminal(String),
    Nonterminal(String),
}
impl Symbol {
    pub fn name(&self) -> &str {
        let (Symbol::Terminal(s) | Symbol::Nonterminal(s)) = self;
        s
    }
}
impl fmt::Display for Symbol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Symbol::Terminal(s) => write!(f, "'{s}'"),
            Symbol::Nonterminal(s) => write!(f, "{s}"),
        }
    }
}
macro_rules! sym_fn {
    ($($n:ident($s:ident: $a:ty) -> $r:ty = $b:expr;)*) => { $(fn $n($s: $a) -> $r { $b })* };
}
sym_fn! {
    nt(s: &str) -> Symbol = Symbol::Nonterminal(s.to_string());
    tm(s: &str) -> Symbol = Symbol::Terminal(s.to_string());
    is_t(s: &Symbol) -> bool = matches!(s, Symbol::Terminal(_));
    is_n(s: &Symbol) -> bool = matches!(s, Symbol::Nonterminal(_));
}
/// Empty `rhs` is an epsilon production.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Production(pub String, pub Vec<Symbol>);
impl Production {
    pub fn compact(&self) -> String {
        format!("{} -> {}", self.0, form_str(&self.1))
    }
}
fn pr(lhs: &str, rhs: Vec<Symbol>) -> Production {
    Production(lhs.to_string(), rhs)
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grammar(pub String, pub Vec<Production>);
/// (undefined, unreachable, non_generating)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrammarAnalysis(pub Set, pub Set, pub Set);
// Token = (kind, text, line); kind: i=ident q=quoted a=<angle> p=punct
// d='::=' r='->' |=pipe ;=semi e=epsilon.
fn lex_bnf(input: &str) -> Result<Vec<(char, String, usize)>> {
    let bytes = input.as_bytes();
    let (mut toks, mut i, mut line) = (Vec::new(), 0usize, 1usize);
    while i < bytes.len() {
        let c = input[i..].chars().next().unwrap_or('\0');
        match c {
            '\n' => {
                line += 1;
                i += 1;
            }
            c if c.is_whitespace() => i += c.len_utf8(),
            c if c == '#' || (c == '/' && input[i..].starts_with("//")) => {
                i = input[i..].find('\n').map_or(bytes.len(), |o| i + o)
            }
            '\'' | '"' => {
                let (quote, sl) = (c, line);
                i += 1;
                let mut s = String::new();
                loop {
                    let ch = input[i..].chars().next().unwrap_or('\0');
                    if i >= bytes.len() || ch == '\n' {
                        return err(format!("unterminated quote on line {sl}"));
                    }
                    i += ch.len_utf8();
                    match ch {
                        c if c == quote => break,
                        '\\' => {
                            let e = input[i..].chars().next().unwrap_or('\0');
                            let pairs = [('n', '\n'), ('t', '\t'), ('r', '\r')];
                            let found = pairs.into_iter().find(|(a, _)| *a == e);
                            let esc = found.map(|(_, b)| b).unwrap_or(e);
                            s.push(esc);
                            i += e.len_utf8();
                        }
                        _ => s.push(ch),
                    }
                }
                toks.push(('q', s, sl));
            }
            '<' => match input[i..].find('>') {
                Some(off) if !input[i..i + off].contains('\n') => {
                    let name = input[i + 1..i + off].trim().to_string();
                    ensure(!name.is_empty(), "empty <> nonterminal")?;
                    toks.push(('a', name, line));
                    i += off + 1;
                }
                _ => return err(format!("unterminated <...> on line {line}")),
            },
            ':' | '-' if input[i..].starts_with("::=") || input[i..].starts_with("->") => {
                let (kind, len) = if c == ':' { ('d', 3) } else { ('r', 2) };
                toks.push((kind, String::new(), line));
                i += len;
            }
            '|' | ';' | 'ε' => {
                let kind = if c == 'ε' { 'e' } else { c };
                toks.push((kind, String::new(), line));
                i += c.len_utf8();
            }
            c if c.is_alphabetic() || c == '_' => {
                let start = i;
                while i < bytes.len() {
                    let ch = input[i..].chars().next().unwrap_or('\0');
                    let ok = ch.is_alphanumeric() || ch == '_' || ch == '-';
                    if !ok || (ch == '-' && input[i..].starts_with("->")) {
                        break;
                    }
                    i += ch.len_utf8();
                }
                toks.push(('i', input[start..i].to_string(), line));
            }
            other => {
                toks.push(('p', other.to_string(), line));
                i += other.len_utf8();
            }
        }
    }
    Ok(toks)
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseNode(pub String, pub bool, pub Vec<usize>);
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseTree(pub Vec<ParseNode>, pub usize);
impl ParseTree {
    pub fn new(root_symbol: impl Into<String>, is_terminal: bool) -> ParseTree {
        let mut tree = ParseTree(Vec::new(), 0);
        tree.add_node(root_symbol, is_terminal);
        tree
    }
    fn add_node(&mut self, sym: impl Into<String>, term: bool) -> usize {
        self.0.push(ParseNode(sym.into(), term, Vec::new()));
        self.0.len() - 1
    }
    /// Terminal leaves left to right. The node vector and
    /// child indices are public, so a forged tree may point
    /// out of bounds or cycle: out-of-bounds children are
    /// skipped and traversal stops after a bounded number of
    /// node visits (a real parse tree visits each node once)
    /// instead of panicking or looping forever.
    pub fn leaves(&self) -> Vec<String> {
        let budget = self.0.len().saturating_mul(4).max(64);
        let (mut out, mut stack) = (Vec::new(), vec![self.1]);
        let mut visits = 0usize;
        while let Some(id) = stack.pop() {
            visits += 1;
            if visits > budget {
                break;
            }
            let Some(node) = self.0.get(id) else {
                continue;
            };
            let leaf = node.2.is_empty() && node.1 && node.0 != EPSILON;
            out.extend(leaf.then(|| node.0.clone()));
            stack.extend(node.2.iter().rev());
        }
        out
    }
    /// S-expression, e.g. `(E (T 'n') (E2 ε))`. Forged
    /// trees (out-of-bounds or cyclic child indices, huge
    /// symbols) are truncated at a bounded visit/output
    /// budget rather than panicking or growing without limit.
    pub fn to_sexp(&self) -> String {
        let budget = self.0.len().saturating_mul(4).max(64);
        let mut out = String::new();
        let mut stack: Vec<(Option<usize>, &'static str)> = vec![(Some(self.1), "")];
        let mut visits = 0usize;
        while let Some((id, text)) = stack.pop() {
            if out.len() > 1024 * 1024 {
                break;
            }
            let Some(id) = id else {
                out.push_str(text);
                continue;
            };
            visits += 1;
            if visits > budget {
                continue;
            }
            let Some(nd) = self.0.get(id) else {
                continue;
            };
            if nd.2.is_empty() {
                let quoted = format!("'{}'", nd.0);
                let text = [nd.0.clone(), quoted][usize::from(nd.1 && nd.0 != EPSILON)].clone();
                out.push_str(&text);
            } else {
                out.push('(');
                out.push_str(&nd.0);
                stack.push((None, ")"));
                for &c in nd.2.iter().rev() {
                    stack.push((Some(c), ""));
                    stack.push((None, " "));
                }
            }
        }
        out
    }
}
/// (tree, derivation): LL(1) leftmost forms; SLR(1) rightmost productions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseResult(pub ParseTree, pub Vec<String>);
/// Longest-match tokenization, whitespace skipped; byte-position errors.
pub fn tokenize_input(g: &Grammar, input: &str) -> Result<Vec<String>> {
    ensure(input.len() <= MAX_INPUT_BYTES, "input too large")?;
    let mut terms: Vec<String> = g.terminals().into_iter().collect();
    terms.retain(|t| !t.is_empty() && t != END_MARKER);
    terms.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    let (mut tokens, mut pos) = (Vec::new(), 0usize);
    while pos < input.len() {
        let rest = &input[pos..];
        let c = rest.chars().next().unwrap_or('\0');
        if c.is_whitespace() {
            pos += c.len_utf8();
            continue;
        }
        let found = terms.iter().find(|t| rest.starts_with(t.as_str())).cloned();
        let Some(t) = found else {
            return err(format!("tokenize error at byte {pos}: {c:?}"));
        };
        pos += t.len();
        tokens.push(t);
        ensure(tokens.len() <= MAX_TOKENS, "too many tokens")?;
    }
    Ok(tokens)
}
fn form_str(form: &[Symbol]) -> String {
    let parts: Vec<String> = form.iter().map(|s| s.to_string()).collect();
    let out = parts.join(" ");
    [EPSILON, &out][usize::from(!out.is_empty())].to_string()
}
/// FIRST: terminals only. FOLLOW may contain [`END_MARKER`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirstFollow(pub Set, pub Map, pub Map);
pub fn first_of(seq: &[Symbol], first: &Map, nullable: &Set) -> (Set, bool) {
    let mut set = Set::new();
    for s in seq {
        if is_t(s) {
            set.insert(s.name().to_string());
            return (set, false);
        }
        set.extend(first.get(s.name()).into_iter().flatten().cloned());
        if !nullable.contains(s.name()) {
            return (set, false);
        }
    }
    (set, true)
}
fn grow(map: &mut Map, key: &str, items: Set) -> bool {
    let entry = map.entry(key.to_string()).or_default();
    let it = items.into_iter();
    it.fold(false, |ch, x| entry.insert(x) || ch)
}
fn expected<K: PartialEq>(keys: impl Iterator<Item = (K, String)>, k: &K) -> Set {
    keys.filter(|(a, _)| a == k).map(|(_, t)| t).collect()
}
/// LL(1) conflict: (nonterminal, terminal, competing production indices).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlConflict(pub String, pub String, pub Vec<usize>);
/// Conflicted cells keep all productions; parser uses the first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ll1Table(pub LlMap, pub Vec<LlConflict>);
/// LR(0) item: (augmented production index, dot); index 0 is `S' -> S`.
pub type LrItem = (usize, usize);
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lr0Automaton(pub Vec<BTreeSet<LrItem>>, pub TransMap, pub Vec<Production>);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SlrAction {
    Shift(usize),
    Reduce(usize), // index into the grammar's own productions
    Accept,
}
/// SLR conflict: (state, terminal, kind, actions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlrConflict(pub usize, pub String, pub String, pub Vec<SlrAction>);
/// Conflicted cells keep every action; parser prefers shift, then lowest reduce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlrTable(pub ActMap, pub GotoMap, pub Vec<SlrConflict>, pub usize);
// Arbitrary CFGs (left recursion, ambiguity, epsilon/unit cycles): ONE parse tree (first
// in production order; SPPF-lite, not a packed forest) plus a saturating parse count.
// Cyclic derivations are neither chosen nor counted (counts then are lower bounds);
// tree/count search is budget-capped, recognition exact and chart-capped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EarleyResult(pub bool, pub Option<ParseTree>, pub usize);
type Span = (String, usize, usize); // (nonterminal, start, end)
#[derive(Clone)]
enum Plan {
    T(String),
    N(Span),
}
type Plans = Vec<Vec<Plan>>;
type Memo = BTreeMap<Span, usize>;
/// (grammar, tokens, completed spans, search budget)
struct EarleySearch<'a>(&'a Grammar, &'a [String], BTreeSet<Span>, usize);
impl EarleySearch<'_> {
    /// Ways `r` covers tokens[pos..end] (<= lim); path blocks cycles.
    fn ways(&mut self, r: &[Symbol], pos: usize, end: usize, path: &[Span], lim: usize) -> Plans {
        if self.3 == 0 || lim == 0 {
            return Vec::new();
        }
        self.3 -= 1;
        match r.first() {
            None if pos == end => vec![Vec::new()],
            None => Vec::new(),
            Some(Symbol::Terminal(t)) if pos < end && &self.1[pos] == t => {
                let mut out = Vec::new();
                for mut rest in self.ways(&r[1..], pos + 1, end, path, lim) {
                    rest.insert(0, Plan::T(t.clone()));
                    out.push(rest);
                }
                out
            }
            Some(Symbol::Terminal(_)) => Vec::new(),
            Some(Symbol::Nonterminal(n)) => {
                let mut out: Plans = Vec::new();
                for k in pos..=end {
                    let span = (n.clone(), pos, k);
                    if !self.2.contains(&span) || path.contains(&span) {
                        continue;
                    }
                    let mut sub = path.to_vec();
                    sub.push(span.clone());
                    for mut rest in self.ways(&r[1..], k, end, &sub, lim - out.len()) {
                        rest.insert(0, Plan::N(span.clone()));
                        out.push(rest);
                        if out.len() >= lim {
                            return out;
                        }
                    }
                }
                out
            }
        }
    }
    fn build(&mut self, t: &mut ParseTree, span: &Span, d: usize, path: &[Span]) -> Option<usize> {
        if d > MAX_PARSE_DEPTH || self.3 == 0 {
            return None;
        }
        let (n, i, j) = span;
        for pi in self.0.prods_for(n) {
            let rhs = self.0 .1[pi].1.clone();
            let mut sub = path.to_vec();
            sub.push(span.clone());
            let plan = self.ways(&rhs, *i, *j, &sub, 1).into_iter().next();
            let Some(plan) = plan else { continue };
            let par = t.add_node(n.clone(), false);
            let eps = plan.is_empty().then(|| t.add_node(EPSILON, true));
            t.0[par].2.extend(eps);
            let mut ok = true;
            for step in plan {
                let ch = match step {
                    Plan::T(s) => Some(t.add_node(s, true)),
                    Plan::N(ch) => self.build(t, &ch, d + 1, &sub),
                };
                let Some(c) = ch else {
                    ok = false;
                    break;
                };
                t.0[par].2.push(c);
            }
            if ok {
                return Some(par);
            }
        }
        None
    }
    /// Count for `span` saturated at `cap`; bool = cut (lower bound).
    fn count(&mut self, span: &Span, cap: usize, path: &[Span], memo: &mut Memo) -> (usize, bool) {
        if let Some(&c) = memo.get(span) {
            return (c.min(cap), false);
        }
        if path.contains(span) || self.3 == 0 {
            return (0, true);
        }
        self.3 -= 1;
        let (n, i, j) = span.clone();
        let mut sub = path.to_vec();
        sub.push(span.clone());
        let (mut tot, mut cut) = (0usize, false);
        'outer: for pi in self.0.prods_for(&n) {
            let rhs = self.0 .1[pi].1.clone();
            for plan in self.ways(&rhs, i, j, &sub, cap + 1) {
                let mut ways = 1usize;
                for step in &plan {
                    if let Plan::N(ch) = step {
                        let (c, hit) = self.count(ch, cap, &sub, memo);
                        ways = ways.saturating_mul(c).min(cap);
                        cut |= hit;
                    }
                }
                tot = tot.saturating_add(ways).min(cap);
                if tot >= cap {
                    break 'outer;
                }
            }
        }
        if !cut {
            memo.insert(span.clone(), tot);
        }
        (tot, cut)
    }
}
fn grammar_from(start: String, prods: Vec<Production>) -> Result<Grammar> {
    let mut g = Grammar(start, Vec::new());
    prods.into_iter().try_for_each(|p| g.add(p.0, p.1))?;
    Ok(g)
}
impl Grammar {
    /// Append, deduplicating exact repeats; enforces caps.
    pub fn add(&mut self, lhs: impl Into<String>, rhs: Vec<Symbol>) -> Result<()> {
        let prod = Production(lhs.into(), rhs);
        ensure(prod.1.len() <= MAX_RHS_LEN, "rhs too long")?;
        let dup = self.1.contains(&prod);
        let room = dup || self.1.len() < MAX_PRODUCTIONS;
        ensure(room, "too many productions")?;
        let mut syms = self.all_symbols();
        syms.insert(nt(&prod.0));
        syms.extend(prod.1.iter().cloned());
        let ok = dup || syms.len() <= MAX_SYMBOLS;
        ensure(ok, "too many distinct symbols")?;
        self.1.extend((!dup).then_some(prod));
        Ok(())
    }
    pub fn defined(&self) -> Set {
        self.1.iter().map(|p| p.0.clone()).collect()
    }
    fn rhs_symbols(&self, want: bool) -> Set {
        let syms = self.1.iter().flat_map(|p| &p.1).filter(|s| is_t(s) == want);
        syms.map(|s| s.name().to_string()).collect()
    }
    pub fn nonterminals(&self) -> Set {
        let mut set = self.defined();
        set.extend(self.rhs_symbols(false));
        set
    }
    pub fn terminals(&self) -> Set {
        self.rhs_symbols(true)
    }
    fn all_symbols(&self) -> BTreeSet<Symbol> {
        let lhs = self.1.iter().map(|p| nt(&p.0));
        lhs.chain(self.1.iter().flat_map(|p| p.1.iter().cloned()))
            .collect()
    }
    pub fn prods_for(&self, lhs: &str) -> Vec<usize> {
        (0..self.1.len()).filter(|&i| self.1[i].0 == lhs).collect()
    }
    /// Fresh nonterminal name (`base`, else `base__1`, ...).
    pub fn fresh(&self, base: &str) -> String {
        let taken = self.nonterminals();
        let mut cand = base.to_string();
        let mut i = 1;
        while taken.contains(&cand) {
            cand = format!("{base}__{i}");
            i += 1;
        }
        cand
    }
    pub fn validate(&self) -> Result<()> {
        ensure(self.defined().contains(&self.0), "start has no productions")?;
        ensure(self.1.len() <= MAX_PRODUCTIONS, "too many productions")?;
        ensure(self.all_symbols().len() <= MAX_SYMBOLS, "too many symbols")?;
        let ok = self.1.iter().all(|p| p.1.len() <= MAX_RHS_LEN);
        ensure(ok, "rhs too long")?;
        match self.analysis().0.iter().next() {
            Some(u) => err(format!("undefined nonterminal {u}")),
            None => Ok(()),
        }
    }
    fn fix_set(&self, ok: impl Fn(&Production, &Set) -> bool) -> Set {
        let mut set = Set::new();
        fixpoint(|| {
            let mut changed = false;
            for p in &self.1 {
                changed |= ok(p, &set) && set.insert(p.0.clone());
            }
            changed
        });
        set
    }
    /// (undefined, unreachable, non-generating) symbol sets.
    pub fn analysis(&self) -> GrammarAnalysis {
        let defined = self.defined();
        let gen = self.fix_set(|p, s| p.1.iter().all(|x| is_t(x) || s.contains(x.name())));
        let mut reach = Set::new();
        let mut stack = vec![self.0.clone()];
        while let Some(n) = stack.pop() {
            if reach.insert(n.clone()) {
                let next = self.1.iter().filter(|p| p.0 == n).flat_map(|p| &p.1);
                stack.extend(next.filter(|s| is_n(s)).map(|s| s.name().to_string()));
            }
        }
        let undefined = self.nonterminals().difference(&defined).cloned().collect();
        let unreach = defined.difference(&reach).cloned().collect();
        let non_gen = defined.difference(&gen).cloned().collect();
        GrammarAnalysis(undefined, unreach, non_gen)
    }
    fn order(&self) -> Vec<String> {
        let mut seen = Set::new();
        self.1
            .iter()
            .map(|p| p.0.clone())
            .filter(|n| seen.insert(n.clone()))
            .collect()
    }
    pub fn parse_bnf(input: &str) -> Result<Grammar> {
        ensure(input.len() <= MAX_INPUT_BYTES, "BNF input too large")?;
        let toks = lex_bnf(input)?;
        ensure(!toks.is_empty(), "empty grammar")?;
        let kind = |i: usize| toks.get(i).map(|t| t.0);
        let st =
            |i: usize| matches!(kind(i), Some('i' | 'a')) && matches!(kind(i + 1), Some('d' | 'r'));
        let (mut out, mut pos): (Option<Grammar>, usize) = (None, 0);
        while pos < toks.len() {
            let (kind, lhs, line) = toks[pos].clone();
            ensure(kind == 'i' || kind == 'a', &format!("line {line}: bad LHS"))?;
            pos += 1;
            let def = matches!(toks.get(pos), Some(('d' | 'r', _, _)));
            ensure(def, &format!("line {line}: expected ::= or -> after {lhs}"))?;
            pos += 1;
            let g = out.get_or_insert_with(|| Grammar(lhs.clone(), Vec::new()));
            let mut alt: Vec<Symbol> = Vec::new();
            loop {
                match toks.get(pos) {
                    Some(('|', _, _)) => {
                        pos += 1;
                        g.add(lhs.clone(), std::mem::take(&mut alt))?;
                    }
                    None | Some((';', _, _)) => {
                        pos += usize::from(pos < toks.len());
                        g.add(lhs.clone(), std::mem::take(&mut alt))?;
                        break;
                    }
                    Some((_, _, tl)) if st(pos) && *tl > line => {
                        g.add(lhs.clone(), std::mem::take(&mut alt))?;
                        break;
                    }
                    Some((kind, text, tl)) => {
                        let (kind, text, tl) = (*kind, text.clone(), *tl);
                        match kind {
                            'e' => {}
                            'q' if text.is_empty() => {}
                            'q' | 'p' => alt.push(tm(&text)),
                            'a' => alt.push(nt(&text)),
                            'i' => {
                                let e = matches!(
                                    text.as_str(),
                                    "epsilon" | "EPSILON" | "empty" | "eps"
                                );
                                let up = text.chars().next().is_some_and(|c| c.is_uppercase());
                                alt.extend((!e).then(|| if up { nt(&text) } else { tm(&text) }));
                            }
                            _ => return err(format!("line {tl}: unexpected token")),
                        }
                        ensure(alt.len() <= MAX_RHS_LEN, "rhs too long")?;
                        pos += 1;
                    }
                }
            }
        }
        let out = out.ok_or_else(|| Leap23GrammarError::new("empty grammar"))?;
        out.validate()?;
        Ok(out)
    }
    pub fn nullable(&self) -> Set {
        self.fix_set(|p, s| p.1.iter().all(|x| is_n(x) && s.contains(x.name())))
    }
    pub fn first_follow(&self) -> FirstFollow {
        let nullable = self.nullable();
        let mut blank = Map::new();
        for n in self.nonterminals() {
            blank.insert(n, Set::new());
        }
        let mut first = blank.clone();
        fixpoint(|| {
            let mut changed = false;
            for p in &self.1 {
                let (set, _) = first_of(&p.1, &first, &nullable);
                changed |= grow(&mut first, &p.0, set);
            }
            changed
        });
        let mut follow = blank;
        follow
            .entry(self.0.clone())
            .or_default()
            .insert(END_MARKER.into());
        fixpoint(|| {
            let mut changed = false;
            for p in &self.1 {
                for (i, sym) in p.1.iter().enumerate() {
                    if let Symbol::Nonterminal(n) = sym {
                        let (mut add, rest_null) = first_of(&p.1[i + 1..], &first, &nullable);
                        if rest_null {
                            add.extend(follow.get(&p.0).into_iter().flatten().cloned());
                        }
                        changed |= grow(&mut follow, n, add);
                    }
                }
            }
            changed
        });
        FirstFollow(nullable, first, follow)
    }
    /// Predict per production: FIRST(rhs) + FOLLOW(lhs) if rhs nullable.
    pub fn predict_sets(&self) -> Vec<Set> {
        let ff = self.first_follow();
        let mut out = Vec::new();
        for p in &self.1 {
            let (mut set, nul) = first_of(&p.1, &ff.1, &ff.0);
            if nul {
                set.extend(ff.2.get(&p.0).into_iter().flatten().cloned());
            }
            out.push(set);
        }
        out
    }
    /// Summary: analysis, nullable, FIRST/FOLLOW, LL(1)/SLR(1) conflicts.
    pub fn grammar_report(&self) -> String {
        let (a, ff, ll) = (self.analysis(), self.first_follow(), self.ll1_table());
        let slr = self
            .slr_table()
            .map(|t| format!("slr_states={} slr_conflicts={}", t.3, t.2.len()))
            .unwrap_or_else(|e| format!("slr_error={}", e.message));
        let (st, n, ok, c) = (&self.0, self.1.len(), ll.1.is_empty(), ll.1.len());
        format!("start={st} prods={n} analysis={a:?} ff={ff:?} ll1={ok} ({c} conflicts) {slr}")
    }
    pub fn ll1_table(&self) -> Ll1Table {
        let mut tbl = LlMap::new();
        for (idx, (prod, pred)) in self.1.iter().zip(self.predict_sets()).enumerate() {
            for t in pred {
                tbl.entry((prod.0.clone(), t)).or_default().push(idx);
            }
        }
        let mut confs = Vec::new();
        for ((n, t), v) in &tbl {
            confs.extend((v.len() > 1).then(|| LlConflict(n.clone(), t.clone(), v.clone())));
        }
        Ll1Table(tbl, confs)
    }
    pub fn parse_ll1(&self, toks: &[String]) -> Result<ParseResult> {
        self.validate()?;
        ensure(toks.len() <= MAX_TOKENS, "too many tokens")?;
        let tbl = self.ll1_table();
        let mut tree = ParseTree::new(self.0.clone(), false);
        let mut stack: Vec<(Symbol, Option<usize>, usize)> =
            vec![(tm(END_MARKER), None, 0), (nt(&self.0), Some(tree.1), 1)];
        let mut form = vec![nt(&self.0)];
        let mut deriv = vec![form_str(&form)];
        let (mut pos, mut steps) = (0usize, 0usize);
        while let Some((sym, node, d)) = stack.pop() {
            steps += 1;
            ensure(steps <= MAX_PARSE_STEPS, "LL(1) step cap")?;
            let la = toks.get(pos).map(|s| s.as_str()).unwrap_or(END_MARKER);
            match sym {
                Symbol::Terminal(t) => {
                    if t != la {
                        return err(format!("LL(1) token {pos}: want '{t}', got '{la}'"));
                    }
                    pos += usize::from(t != END_MARKER);
                }
                Symbol::Nonterminal(n) => {
                    ensure(d <= MAX_PARSE_DEPTH, "LL(1) depth cap")?;
                    let Some(ch) = tbl.0.get(&(n.clone(), la.to_string())) else {
                        let exp = expected(tbl.0.keys().cloned(), &n);
                        return err(format!(
                            "LL(1) token {pos}: {n} on '{la}', expected {exp:?}"
                        ));
                    };
                    let p = self.1[ch[0]].clone();
                    let par = node.expect("nonterminal stack entry has a node");
                    if p.1.is_empty() {
                        let eps = tree.add_node(EPSILON, true);
                        tree.0[par].2.push(eps);
                    } else {
                        let mut ids = Vec::new();
                        ids.extend(p.1.iter().map(|s| tree.add_node(s.name(), is_t(s))));
                        tree.0[par].2 = ids.clone();
                        for (s, id) in p.1.iter().zip(ids).rev() {
                            stack.push((s.clone(), Some(id), d + 1));
                        }
                    }
                    if let Some(i) = form.iter().position(|s| *s == nt(&n)) {
                        form.splice(i..i + 1, p.1.iter().cloned());
                        deriv.extend((deriv.len() < 10_000).then(|| form_str(&form)));
                    }
                }
            }
        }
        ensure(pos == toks.len(), "LL(1) error: trailing input")?;
        Ok(ParseResult(tree, deriv))
    }
    pub fn parse_ll1_str(&self, input: &str) -> Result<ParseResult> {
        self.parse_ll1(&tokenize_input(self, input)?)
    }
    fn augmented(&self) -> Vec<Production> {
        let aug = self.fresh(&format!("{}__aug", self.0));
        let mut ps = vec![pr(&aug, vec![nt(&self.0)])];
        ps.extend(self.1.iter().cloned());
        ps
    }
    /// LR(0) canonical collection (BFS, sorted symbols), state-capped.
    pub fn lr0(&self) -> Result<Lr0Automaton> {
        self.validate()?;
        let aug = self.augmented();
        let closure = |seed: BTreeSet<LrItem>| -> BTreeSet<LrItem> {
            let mut items = seed;
            let mut work: Vec<LrItem> = items.iter().copied().collect();
            while let Some((prod, dot)) = work.pop() {
                if let Some(Symbol::Nonterminal(n)) = aug[prod].1.get(dot) {
                    for (i, p) in aug.iter().enumerate() {
                        if &p.0 == n && items.insert((i, 0)) {
                            work.push((i, 0));
                        }
                    }
                }
            }
            items
        };
        let mut sts = vec![closure(BTreeSet::from([(0, 0)]))];
        let mut trans = TransMap::new();
        let mut idx = 0usize;
        while idx < sts.len() {
            let mut syms = BTreeSet::new();
            syms.extend(
                sts[idx]
                    .iter()
                    .filter_map(|&(p, d)| aug[p].1.get(d).cloned()),
            );
            for sym in syms {
                let it = sts[idx]
                    .iter()
                    .filter_map(|&(p, d)| (aug[p].1.get(d) == Some(&sym)).then_some((p, d + 1)));
                let moved: BTreeSet<_> = it.collect();
                let tgt = closure(moved);
                let id = match sts.iter().position(|s| *s == tgt) {
                    Some(id) => id,
                    None => {
                        ensure(sts.len() < MAX_LR_STATES, "LR(0) state cap exceeded")?;
                        sts.push(tgt);
                        sts.len() - 1
                    }
                };
                trans.insert((idx, sym), id);
            }
            idx += 1;
        }
        Ok(Lr0Automaton(sts, trans, aug))
    }
    pub fn slr_table(&self) -> Result<SlrTable> {
        use SlrAction::*;
        let lr0 = self.lr0()?;
        let fol = self.first_follow().2;
        let mut action = ActMap::new();
        let mut goto = GotoMap::new();
        for ((st, sym), &tgt) in &lr0.1 {
            if let Symbol::Terminal(t) = sym {
                action.entry((*st, t.clone())).or_default().push(Shift(tgt));
            } else if let Symbol::Nonterminal(n) = sym {
                goto.insert((*st, n.clone()), tgt);
            }
        }
        for (st, items) in lr0.0.iter().enumerate() {
            for &(pi, dot) in items {
                let prod = &lr0.2[pi];
                if dot != prod.1.len() {
                    continue;
                }
                if pi == 0 {
                    let e = action.entry((st, END_MARKER.into())).or_default();
                    e.push(Accept);
                } else if let Some(terms) = fol.get(&prod.0) {
                    for t in terms {
                        let act = Reduce(pi - 1);
                        action.entry((st, t.clone())).or_default().push(act);
                    }
                }
            }
        }
        for acts in action.values_mut() {
            acts.sort();
            acts.dedup();
        }
        let mut confs = Vec::new();
        for ((st, term), acts) in &action {
            let hs = acts.iter().any(|a| matches!(a, Shift(_)));
            let kind = if hs { "shift/reduce" } else { "reduce/reduce" };
            let conf = SlrConflict(*st, term.clone(), kind.into(), acts.clone());
            confs.extend((acts.len() > 1).then_some(conf));
        }
        Ok(SlrTable(action, goto, confs, lr0.0.len()))
    }
    pub fn parse_slr(&self, toks: &[String]) -> Result<ParseResult> {
        use SlrAction::*;
        ensure(toks.len() <= MAX_TOKENS, "too many tokens")?;
        let tbl = self.slr_table()?;
        let mut tree = ParseTree(Vec::new(), 0);
        let mut stack: Vec<(usize, Option<usize>)> = vec![(0, None)]; // (state, node)
        let (mut pos, mut steps, mut reds) = (0usize, 0usize, Vec::new());
        loop {
            steps += 1;
            ensure(steps <= MAX_PARSE_STEPS, "SLR step cap")?;
            let st = stack.last().expect("stack non-empty").0;
            let la = toks.get(pos).map(|s| s.as_str()).unwrap_or(END_MARKER);
            let Some(acts) = tbl.0.get(&(st, la.to_string())) else {
                let exp = expected(tbl.0.keys().cloned(), &st);
                return err(format!("SLR token {pos} state {st}: '{la}', want {exp:?}"));
            };
            // Acts are sorted Shift < Reduce < Accept: first is the tie-break.
            let act = acts[0];
            match act {
                Shift(tgt) => {
                    let leaf = tree.add_node(la, true);
                    stack.push((tgt, Some(leaf)));
                    pos += 1;
                }
                Reduce(pi) => {
                    let p = self.1[pi].clone();
                    let it = (0..p.1.len()).map(|_| stack.pop().expect("stack").1.expect("node"));
                    let mut kids: Vec<_> = it.collect();
                    kids.reverse();
                    kids.extend(p.1.is_empty().then(|| tree.add_node(EPSILON, true)));
                    let par = tree.add_node(p.0.clone(), false);
                    tree.0[par].2 = kids;
                    reds.push(pi);
                    let top = stack.last().expect("stack non-empty").0;
                    let Some(&next) = tbl.1.get(&(top, p.0.clone())) else {
                        return err(format!("SLR error: no GOTO from {top} on {}", p.0));
                    };
                    stack.push((next, Some(par)));
                }
                Accept => {
                    ensure(pos == toks.len(), "SLR error: trailing input")?;
                    tree.1 = stack.last().and_then(|(_, n)| *n).unwrap_or(0);
                    if tree.0.is_empty() {
                        tree = ParseTree::new(self.0.clone(), false);
                    }
                    let it = reds.iter().rev().take(10_000);
                    let deriv: Vec<_> = it.map(|&i| self.1[i].compact()).collect();
                    return Ok(ParseResult(tree, deriv));
                }
            }
        }
    }
    pub fn parse_slr_str(&self, input: &str) -> Result<ParseResult> {
        self.parse_slr(&tokenize_input(self, input)?)
    }
    pub fn parse_earley(&self, toks: &[String]) -> Result<EarleyResult> {
        self.parse_earley_capped(toks, MAX_AMBIGUITY_COUNT)
    }
    pub fn parse_earley_capped(&self, toks: &[String], cap: usize) -> Result<EarleyResult> {
        // Counts saturate at MAX_AMBIGUITY_COUNT however large
        // a cap the caller asks for (cap + 1 overflowed at
        // usize::MAX).
        let cap = cap.min(MAX_AMBIGUITY_COUNT);
        self.validate()?;
        ensure(toks.len() <= MAX_TOKENS, "too many tokens")?;
        let a = self.augmented();
        let n = toks.len();
        type Item = (usize, usize, usize); // (production, dot, origin)
        let mut ch: Vec<Vec<Item>> = vec![Vec::new(); n + 1];
        let mut seen: Vec<BTreeSet<Item>> = vec![BTreeSet::new(); n + 1];
        let mut tot = 0usize;
        macro_rules! add {
            ($pos:expr, $item:expr) => {
                if seen[$pos].insert($item) {
                    tot += 1;
                    ensure(tot <= MAX_EARLEY_ITEMS, "Earley chart cap")?;
                    ch[$pos].push($item);
                }
            };
        }
        add!(0, (0, 0, 0));
        for i in 0..=n {
            let mut idx = 0usize;
            while idx < ch[i].len() {
                let (pi, dot, org) = ch[i][idx];
                idx += 1;
                let prod = a[pi].clone();
                match prod.1.get(dot) {
                    Some(Symbol::Nonterminal(nx)) => {
                        for (p, _) in a.iter().enumerate().filter(|(_, c)| &c.0 == nx) {
                            add!(i, (p, 0, i));
                        }
                        // Already completed over [i,i): advance directly.
                        let done = ch[i]
                            .iter()
                            .any(|&(p, d, o)| o == i && d == a[p].1.len() && &a[p].0 == nx);
                        if done {
                            add!(i, (pi, dot + 1, org));
                        }
                    }
                    Some(Symbol::Terminal(t)) => {
                        if toks.get(i) == Some(t) {
                            add!(i + 1, (pi, dot + 1, org));
                        }
                    }
                    None => {
                        // Completer (snapshot: origin may be i).
                        let it = ch[org].iter().copied().filter(|&(p, d, _)| {
                            matches!(a[p].1.get(d), Some(Symbol::Nonterminal(m)) if m == &prod.0)
                        });
                        let wait: Vec<_> = it.collect();
                        for (p, d, o) in wait {
                            add!(i, (p, d + 1, o));
                        }
                    }
                }
            }
        }
        let acc = seen[n].contains(&(0, 1, 0));
        if !acc {
            return Ok(EarleyResult(acc, None, 0));
        }
        let mut done: BTreeSet<Span> = BTreeSet::new();
        for (end, items) in ch.iter().enumerate() {
            let it = items
                .iter()
                .filter(|&&(p, d, _)| p > 0 && d == a[p].1.len());
            done.extend(it.map(|&(p, _, o)| (a[p].0.clone(), o, end)));
        }
        let mut s = EarleySearch(self, toks, done, MAX_EARLEY_ITEMS);
        let root = (self.0.clone(), 0, n);
        let mut tree = ParseTree(Vec::new(), 0);
        let built = s.build(&mut tree, &root, 1, &[]);
        tree.1 = built.unwrap_or(0);
        let tree = built.map(|_| tree);
        let (count, _) = s.count(&root, cap.max(1), &[], &mut BTreeMap::new());
        Ok(EarleyResult(acc, tree, count))
    }
    pub fn parse_earley_str(&self, input: &str) -> Result<EarleyResult> {
        self.parse_earley(&tokenize_input(self, input)?)
    }
    /// CNF, in order: fresh start `S0 -> S`; epsilon elimination (only `S0 -> ε` may
    /// remain, iff start nullable); unit elimination; unreachable/non-generating removal;
    /// terminal separation (`Term__k -> 'x'`); binarization (`Bin__k`). Productions are
    /// `A -> B C`, `A -> 'a'`, or `S0 -> ε`; fresh names never collide.
    pub fn to_cnf(&self) -> Result<Grammar> {
        self.validate()?;
        let s0 = self.fresh(&format!("{}__cnf", self.0));
        let mut prods = vec![pr(&s0, vec![nt(&self.0)])];
        prods.extend(self.1.iter().cloned());
        let g = grammar_from(s0.clone(), prods)?;
        let nulls = g.nullable();
        let mut out: Vec<Production> = Vec::new();
        for p in &g.1 {
            let mut npos = Vec::new();
            for (i, s) in p.1.iter().enumerate() {
                npos.extend((is_n(s) && nulls.contains(s.name())).then_some(i));
            }
            ensure(npos.len() <= 12, "CNF epsilon expansion too large")?;
            for mask in 0..(1usize << npos.len()) {
                let mut rhs = Vec::new();
                for (i, s) in p.1.iter().enumerate() {
                    let mut it = npos.iter().enumerate();
                    let drop = it.any(|(b, &p)| p == i && (mask >> b) & 1 == 1);
                    rhs.extend((!drop).then(|| s.clone()));
                }
                let keep = !rhs.is_empty() || p.0 == s0;
                out.extend(keep.then(|| pr(&p.0, rhs)));
                ensure(out.len() <= MAX_PRODUCTIONS * 2, "CNF production cap")?;
            }
        }
        let g = grammar_from(s0.clone(), out)?;
        let mut out2: Vec<Production> = Vec::new();
        for a in g.defined() {
            let mut closure: Set = BTreeSet::from([a.clone()]);
            let mut stack = vec![a.clone()];
            while let Some(b) = stack.pop() {
                for p in g.1.iter().filter(|p| p.0 == b) {
                    if let [Symbol::Nonterminal(m)] = p.1.as_slice() {
                        if closure.insert(m.clone()) {
                            stack.push(m.clone());
                        }
                    }
                }
            }
            for b in &closure {
                for p in g.1.iter().filter(|p| &p.0 == b) {
                    let is_unit = matches!(p.1.as_slice(), [Symbol::Nonterminal(_)]);
                    let keep = !is_unit && (!p.1.is_empty() || a == s0);
                    out2.extend(keep.then(|| pr(&a, p.1.clone())));
                }
            }
        }
        let g = grammar_from(s0.clone(), out2)?;
        let a = g.analysis();
        let useful = |n: &str| !a.1.contains(n) && !a.2.contains(n);
        let mut pruned = Vec::new();
        for p in &g.1 {
            let rhs_ok = p.1.iter().all(|s| is_t(s) || useful(s.name()));
            let keep = (p.0 == s0 && p.1.is_empty()) || (useful(&p.0) && rhs_ok);
            pruned.extend(keep.then(|| p.clone()));
        }
        let g = grammar_from(s0.clone(), pruned)?;
        let mut taken = g.nonterminals();
        let fresh = |b: &str, tk: &mut Set| -> String {
            (1..)
                .map(|i| format!("{b}{i}"))
                .find(|c| tk.insert(c.clone()))
                .unwrap()
        };
        let mut tnames: BTreeMap<String, String> = BTreeMap::new();
        let mut sep: Vec<Production> = Vec::new();
        for p in &g.1 {
            if p.1.len() < 2 {
                sep.push(p.clone());
                continue;
            }
            let mut rhs = Vec::new();
            for s in &p.1 {
                rhs.push(match s {
                    Symbol::Nonterminal(_) => s.clone(),
                    Symbol::Terminal(t) => {
                        let e = tnames.entry(t.clone());
                        let name = e.or_insert_with(|| fresh("Term__", &mut taken));
                        nt(&name.clone())
                    }
                });
            }
            sep.push(pr(&p.0, rhs));
        }
        sep.extend(tnames.iter().map(|(t, name)| pr(name, vec![tm(t)])));
        let mut cnf: Vec<Production> = Vec::new();
        for p in sep {
            let (mut lhs, mut i) = (p.0.clone(), 0usize);
            while p.1.len() - i > 2 {
                let next = fresh("Bin__", &mut taken);
                cnf.push(pr(&lhs, vec![p.1[i].clone(), nt(&next)]));
                lhs = next;
                i += 1;
            }
            cnf.push(pr(&lhs, p.1[i..].to_vec()));
        }
        let cnf = grammar_from(s0, cnf)?;
        // Pruning a non-generating start emptied the grammar;
        // returning Ok with zero productions (which itself
        // fails validate()) was false-ready (proof14). The
        // epsilon-start case keeps S0 -> epsilon and passes.
        cnf.validate()?;
        Ok(cnf)
    }
    /// CYK membership + one tree (CNF names); `Ok(None)` = rejection.
    pub fn parse_cyk(&self, toks: &[String]) -> Result<Option<ParseTree>> {
        ensure(toks.len() <= MAX_CYK_INPUT, "CYK input too long")?;
        let cnf = self.to_cnf()?;
        if toks.is_empty() {
            let has_eps = cnf.1.iter().any(|p| p.0 == cnf.0 && p.1.is_empty());
            if !has_eps {
                return Ok(None);
            }
            let mut tree = ParseTree::new(cnf.0.clone(), false);
            let eps = tree.add_node(EPSILON, true);
            tree.0[tree.1].2.push(eps);
            return Ok(Some(tree));
        }
        // tbl[(i,j)]: nonterminal -> (production, split)
        let mut tbl = CykTbl::new();
        for i in 0..toks.len() {
            let mut cell = Cell::new();
            for (idx, p) in cnf.1.iter().enumerate() {
                if p.1 == [tm(&toks[i])] {
                    cell.entry(p.0.clone()).or_insert((idx, None));
                }
            }
            tbl.insert((i, i + 1), cell);
        }
        for len in 2..=toks.len() {
            for i in 0..=toks.len() - len {
                let j = i + len;
                let mut cell = Cell::new();
                for k in i + 1..j {
                    let (left, right) = (&tbl[&(i, k)], &tbl[&(k, j)]);
                    for (idx, p) in cnf.1.iter().enumerate() {
                        if let [Symbol::Nonterminal(b), Symbol::Nonterminal(c)] = p.1.as_slice() {
                            if left.contains_key(b) && right.contains_key(c) {
                                cell.entry(p.0.clone()).or_insert((idx, Some(k)));
                            }
                        }
                    }
                }
                tbl.insert((i, j), cell);
            }
        }
        if !tbl[&(0, toks.len())].contains_key(&cnf.0) {
            return Ok(None);
        }
        // Recursion depth is bounded by MAX_CYK_INPUT.
        fn build(
            g: &Grammar,
            tbl: &CykTbl,
            t: &mut ParseTree,
            n: &str,
            i: usize,
            j: usize,
        ) -> usize {
            let par = t.add_node(n, false);
            let (pi, sp) = tbl[&(i, j)][n];
            match (&g.1[pi].1[..], sp) {
                ([Symbol::Terminal(s)], _) => {
                    let leaf = t.add_node(s.clone(), true);
                    t.0[par].2.push(leaf);
                }
                ([Symbol::Nonterminal(b), Symbol::Nonterminal(c)], Some(k)) => {
                    let (b, c) = (b.clone(), c.clone());
                    let l = build(g, tbl, t, &b, i, k);
                    let r = build(g, tbl, t, &c, k, j);
                    t.0[par].2 = vec![l, r];
                }
                _ => {}
            }
            par
        }
        let mut tree = ParseTree(Vec::new(), 0);
        tree.1 = build(&cnf, &tbl, &mut tree, &cnf.0.clone(), 0, toks.len());
        Ok(Some(tree))
    }
    pub fn has_left_recursion(&self) -> bool {
        // Left-corner graph, not just direct `A ::= A …`
        // (proof15: indirect `S ::= A …; A ::= S …` and
        // nullable-prefix `S ::= A S …; A ::= epsilon` both
        // reported no left recursion). Edge lhs -> B when B
        // can appear first in a derivation: scan the rhs
        // prefix of nullable nonterminals, include the
        // first non-nullable nonterminal, stop at a
        // terminal. Left recursion is a cycle in that graph.
        let nullable = self.nullable();
        let mut edges: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for p in &self.1 {
            for sym in &p.1 {
                match sym {
                    Symbol::Terminal(_) => break,
                    Symbol::Nonterminal(n) => {
                        edges.entry(p.0.as_str()).or_default().push(n.as_str());
                        if !nullable.contains(n) {
                            break;
                        }
                    }
                }
            }
        }
        // Cycle check per start node, visited-bounded.
        for start in edges.keys() {
            let mut seen: Set = Set::new();
            let mut stack: Vec<&str> = edges.get(start).cloned().unwrap_or_default();
            while let Some(node) = stack.pop() {
                if node == *start {
                    return true;
                }
                if seen.insert(node.to_string()) {
                    if let Some(next) = edges.get(node) {
                        stack.extend(next.iter().copied());
                    }
                }
            }
        }
        false
    }
    /// Standard ordered algorithm: rewrite `Ai -> Aj γ` (j < i) through Aj,
    /// then `Ai -> Ai α | β` becomes `Ai -> β Ai'`, `Ai' -> α Ai' | ε`
    /// (fresh `Ai__lr`). Nullable prefixes are expanded first
    /// (proof16: recursion hidden behind a nullable symbol
    /// survived elimination while the detector saw it).
    /// Errors rather than returning a grammar that still has
    /// left recursion. Language-preserving for generating
    /// grammars.
    pub fn eliminate_left_recursion(&self) -> Result<Grammar> {
        self.validate()?;
        let mut ord = self.order();
        let orig = ord.len();
        let mut map: BTreeMap<String, Vec<Vec<Symbol>>> = BTreeMap::new();
        for p in &self.1 {
            map.entry(p.0.clone()).or_default().push(p.1.clone());
        }
        if self.has_left_recursion() {
            // Expand nullable first symbols: `A -> B γ` with
            // B nullable becomes `A -> γ | δ γ` for each
            // B-production δ, so hidden left corners become
            // literal first symbols the ordered algorithm
            // can rewrite. Bounded rounds; the final check
            // below refuses if recursion survives anyway.
            let nullable = self.nullable();
            for _ in 0..32 {
                let mut changed = false;
                for lhs in ord.clone() {
                    let mut rewritten: Vec<Vec<Symbol>> = Vec::new();
                    for rhs in map.get(&lhs).cloned().unwrap_or_default() {
                        let expand = match rhs.first() {
                            Some(Symbol::Nonterminal(n)) if n != &lhs && nullable.contains(n) => {
                                Some(n.clone())
                            }
                            _ => None,
                        };
                        match expand {
                            Some(n) => {
                                changed = true;
                                let tail = &rhs[1..];
                                let mut variants = vec![tail.to_vec()];
                                for delta in map.get(&n).cloned().unwrap_or_default() {
                                    if !delta.is_empty() {
                                        let mut variant = delta;
                                        variant.extend(tail.iter().cloned());
                                        variants.push(variant);
                                    }
                                }
                                for variant in variants {
                                    if !rewritten.contains(&variant) {
                                        rewritten.push(variant);
                                    }
                                }
                            }
                            None => {
                                if !rewritten.contains(&rhs) {
                                    rewritten.push(rhs);
                                }
                            }
                        }
                        ensure(rewritten.len() <= MAX_PRODUCTIONS, "elimination expands")?;
                    }
                    map.insert(lhs, rewritten);
                }
                if !changed {
                    break;
                }
            }
        }
        for i in 0..orig {
            let ai = ord[i].clone();
            for aj in ord[..i].to_vec() {
                let ajp = map.get(&aj).cloned().unwrap_or_default();
                let mut rw = Vec::new();
                for rhs in map.get(&ai).cloned().unwrap_or_default() {
                    if matches!(rhs.first(), Some(Symbol::Nonterminal(n)) if n == &aj) {
                        for delta in &ajp {
                            let mut new = delta.clone();
                            new.extend(rhs[1..].iter().cloned());
                            rw.push(new);
                        }
                    } else {
                        rw.push(rhs);
                    }
                    ensure(rw.len() <= MAX_PRODUCTIONS, "elimination expands")?;
                }
                map.insert(ai.clone(), rw);
            }
            let cur = map.get(&ai).cloned().unwrap_or_default();
            let (rec, base): (Vec<_>, Vec<_>) = cur
                .into_iter()
                .partition(|r| matches!(r.first(), Some(Symbol::Nonterminal(n)) if n == &ai));
            if rec.is_empty() || base.is_empty() {
                continue;
            }
            let taken: Set = ord.iter().cloned().collect();
            let mut fresh = format!("{ai}__lr");
            let mut k = 1;
            while taken.contains(&fresh) {
                fresh = format!("{ai}__lr{k}");
                k += 1;
            }
            let fs = nt(&fresh);
            let it = base
                .into_iter()
                .map(|beta| [beta, vec![fs.clone()]].concat());
            let new_base: Vec<_> = it.collect();
            map.insert(ai.clone(), new_base);
            let it = rec
                .into_iter()
                .map(|a| [a[1..].to_vec(), vec![fs.clone()]].concat());
            let mut tail: Vec<_> = it.collect();
            tail.push(Vec::new());
            map.insert(fresh.clone(), tail);
            ord.push(fresh);
        }
        let mut flat = Vec::new();
        for n in &ord {
            for rhs in map.get(n).cloned().unwrap_or_default() {
                flat.push(pr(n, rhs));
            }
        }
        let out = grammar_from(self.0.clone(), flat)?;
        ensure(
            !out.has_left_recursion(),
            "left recursion could not be eliminated",
        )?;
        Ok(out)
    }
    /// `A -> α β | α γ` becomes `A -> α A__lf`, `A__lf -> β | γ` (longest
    /// common prefix of the group sharing a first symbol; repeated for
    /// nested prefixes). Deterministic, language-preserving.
    pub fn left_factor(&self) -> Result<Grammar> {
        self.validate()?;
        let mut g = self.clone();
        for _ in 0..MAX_PRODUCTIONS {
            let mut cand: Option<(String, Vec<usize>)> = None;
            for n in g.order() {
                let mut groups: BTreeMap<Symbol, Vec<usize>> = BTreeMap::new();
                let idxs = g.prods_for(&n);
                for idx in idxs.into_iter().filter(|&i| !g.1[i].1.is_empty()) {
                    groups.entry(g.1[idx].1[0].clone()).or_default().push(idx);
                }
                if let Some((_, group)) = groups.into_iter().find(|(_, v)| v.len() > 1) {
                    cand = Some((n, group));
                    break;
                }
            }
            let Some((lhs, group)) = cand else {
                return Ok(g);
            };
            let fr = g.1[group[0]].1.clone();
            let mut plen = fr.len();
            for &idx in &group[1..] {
                let it = fr.iter().zip(&g.1[idx].1);
                let common = it.take_while(|(a, b)| a == b).count();
                plen = plen.min(common);
            }
            let fresh = g.fresh(&format!("{lhs}__lf"));
            let mut out = Vec::new();
            for (idx, p) in g.1.iter().enumerate() {
                if !group.contains(&idx) {
                    out.push(p.clone());
                } else if idx == group[0] {
                    let mut rhs = fr[..plen].to_vec();
                    rhs.push(nt(&fresh));
                    out.push(pr(&lhs, rhs));
                }
            }
            out.extend(
                group
                    .iter()
                    .map(|&idx| pr(&fresh, g.1[idx].1[plen..].to_vec())),
            );
            g = grammar_from(g.0.clone(), out)?;
        }
        err("left factoring did not converge")
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    macro_rules! test {
        ($name:ident, $body:block) => {
            #[test]
            fn $name() $body
        };
    }
    fn g(src: &str) -> Grammar {
        Grammar::parse_bnf(src).unwrap()
    }
    fn set(items: &[&str]) -> Set {
        items.iter().map(|s| s.to_string()).collect()
    }
    fn toks(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }
    fn same(a: &Grammar, b: &Grammar, samples: &[&str]) {
        for s in samples {
            let x = a.parse_earley_str(s).unwrap().0;
            let y = b.parse_earley_str(s).unwrap().0;
            assert_eq!(x, y, "sample {s}");
        }
    }
    const LL: &str = "E ::= T E2 ; E2 ::= '+' T E2 | epsilon ; T ::= F T2 ; \
        T2 ::= '*' F T2 | epsilon ; F ::= '(' E ')' | 'n' ;";
    const LR: &str = "E ::= E '+' T | T ; T ::= T '*' F | F ; F ::= '(' E ')' | 'n' ;";
    test!(bnf_syntax_variants, {
        let gr = g("# c\n<S> -> 'a' B // x\nB ::= b | ε ;\n");
        assert!(gr.0 == "S" && gr.1.len() == 3 && gr.terminals() == set(&["a", "b"]));
    });
    test!(bnf_dedupes_and_errors, {
        assert_eq!(g("S ::= 'a' | 'a' ; S ::= 'a' ;").1.len(), 1);
        for bad in ["S 'a' ;", "S ::= 'a ;", "S ::= Missing ;", ""] {
            assert!(Grammar::parse_bnf(bad).is_err(), "{bad}");
        }
        assert!(Grammar::parse_bnf(&"S ::= 'a' ;".repeat(10_000)).is_err());
    });
    test!(analysis_unreachable_nongenerating, {
        let mut gr = g("S ::= 'a' ;");
        gr.add("U", vec![nt("U")]).unwrap();
        let a = gr.analysis();
        assert!(a.0.is_empty() && a.1 == set(&["U"]) && a.2 == set(&["U"]));
    });
    test!(first_follow_expr, {
        let ff = g(LL).first_follow();
        assert!(ff.1["E"] == set(&["(", "n"]) && ff.1["E2"] == set(&["+"]));
        assert!(ff.2["E"] == set(&["$", ")"]) && ff.2["T"] == set(&["$", ")", "+"]));
        assert!(ff.2["F"] == set(&["$", ")", "*", "+"]) && ff.0 == set(&["E2", "T2"]));
    });
    test!(predict_sets_and_report, {
        let gr = g(LL);
        let predict = gr.predict_sets();
        assert!(predict[1] == set(&["+"]) && predict[2] == set(&["$", ")"]));
        let r = gr.grammar_report();
        assert!(r.contains("start=E") && r.contains("ll1=true"), "{r}");
    });
    test!(ll1_parse_expr, {
        let r = g(LL).parse_ll1_str("n+n*n").unwrap();
        assert_eq!(r.0.leaves(), toks(&["n", "+", "n", "*", "n"]));
        assert!(r.1.first().unwrap() == "E" && r.1.last().unwrap() == "'n' '+' 'n' '*' 'n'");
        assert!(r.0.to_sexp().starts_with("(E (T (F 'n')"));
    });
    test!(ll1_parse_error_expected_set, {
        let e = g(LL).parse_ll1_str("n+").unwrap_err();
        assert!(e.message.contains("token 2") && e.message.contains("expected"));
    });
    test!(ll1_conflict_dangling_else, {
        let t = g("S ::= 'if' 'c' S | 'if' 'c' S 'else' S | 'a' ;").ll1_table();
        assert!(!t.1.is_empty() && t.1.iter().all(|c| c.0 == "S" && c.1 == "if"));
        assert_eq!(t.1[0].2.len(), 2);
        assert!(!g("E ::= E '+' E | 'n' ;").ll1_table().1.is_empty());
    });
    test!(tokenizer_longest_match, {
        let gr = g("S ::= '==' S | '=' S | 'n' ;");
        assert_eq!(
            tokenize_input(&gr, "== = n").unwrap(),
            toks(&["==", "=", "n"])
        );
        let e = tokenize_input(&gr, "= ?").unwrap_err();
        assert!(e.message.contains("byte 2"));
    });
    test!(slr_parse_expr, {
        let gr = g(LR);
        assert!(gr.slr_table().unwrap().2.is_empty());
        let r = gr.parse_slr_str("n+n*n").unwrap();
        assert_eq!(r.0.leaves(), toks(&["n", "+", "n", "*", "n"]));
        assert_eq!(r.1.first().unwrap(), "E -> E '+' T");
    });
    test!(slr_lr0_states, {
        let lr0 = g(LR).lr0().unwrap();
        assert!(lr0.0.len() > 5 && !lr0.1.is_empty() && lr0.2[0].1 == vec![nt("E")]);
    });
    test!(slr_conflict_ambiguous, {
        let t = g("E ::= E '+' E | 'n' ;").slr_table().unwrap();
        assert!(t.2.iter().any(|c| c.2 == "shift/reduce" && c.1 == "+"));
    });
    test!(slr_parse_error, {
        let e = g(LR).parse_slr_str("n+*n").unwrap_err();
        assert!(e.message.contains("token 2"));
    });
    test!(earley_left_recursive, {
        let gr = g(LR);
        let r = gr.parse_earley_str("(n+n)*n").unwrap();
        assert!(r.0 && r.2 == 1 && !gr.parse_earley_str("n+").unwrap().0);
        assert_eq!(
            r.1.unwrap().leaves(),
            toks(&["(", "n", "+", "n", ")", "*", "n"])
        );
    });
    test!(earley_ambiguous_count, {
        let gr = g("E ::= E '+' E | 'n' ;");
        let r = gr.parse_earley_str("n+n+n").unwrap();
        assert!(r.0 && r.2 >= 2, "count={}", r.2);
        let capped = gr
            .parse_earley_capped(&toks(&["n", "+", "n", "+", "n"]), 1)
            .unwrap();
        assert_eq!(capped.2, 1);
    });
    test!(earley_epsilon_and_empty, {
        let gr = g("S ::= A 'x' ; A ::= 'a' | epsilon ;");
        assert!(gr.parse_earley_str("x").unwrap().0 && gr.parse_earley_str("ax").unwrap().0);
        let empty = g("S ::= epsilon ;").parse_earley(&[]).unwrap();
        assert!(empty.0 && empty.1.unwrap().to_sexp() == "(S ε)");
    });
    test!(earley_unit_epsilon_cycles_terminate, {
        let gr = g("S ::= A ; A ::= B | 'x' ; B ::= A | epsilon ;");
        assert!(gr.parse_earley(&[]).unwrap().0 && gr.parse_earley_str("x").unwrap().0);
        assert!(!gr.parse_earley(&toks(&["y"])).unwrap().0);
    });
    test!(cyk_membership_and_tree, {
        let gr = g(LR);
        let tree = gr
            .parse_cyk(&toks(&["n", "+", "n", "*", "n"]))
            .unwrap()
            .unwrap();
        assert_eq!(tree.leaves(), toks(&["n", "+", "n", "*", "n"]));
        assert!(gr.parse_cyk(&toks(&["n", "+"])).unwrap().is_none());
        assert!(gr.parse_cyk(&[]).unwrap().is_none());
    });
    test!(cyk_epsilon_start, {
        let gr = g("S ::= A 'x' | epsilon ; A ::= 'a' ;");
        assert!(
            gr.parse_cyk(&[]).unwrap().is_some() && gr.parse_cyk(&toks(&["x"])).unwrap().is_none()
        );
        assert!(gr.parse_cyk(&toks(&["a", "x"])).unwrap().is_some());
    });
    test!(cnf_shape, {
        let src = "S ::= A B 'c' | 'a' ; A ::= 'a' A | epsilon ; B ::= S | 'b' ;";
        let cnf = g(src).to_cnf().unwrap();
        for p in &cnf.1 {
            let ok = match p.1.as_slice() {
                [] => p.0 == cnf.0,
                [Symbol::Terminal(_)] => true,
                [Symbol::Nonterminal(_), Symbol::Nonterminal(_)] => true,
                _ => false,
            };
            assert!(ok, "not CNF: {}", p.compact());
        }
    });
    test!(cyk_input_cap, {
        let long = vec!["n".to_string(); MAX_CYK_INPUT + 1];
        assert!(g(LR).parse_cyk(&long).is_err());
    });
    test!(eliminate_direct_left_recursion, {
        let out = g(LR).eliminate_left_recursion().unwrap();
        assert!(!out.has_left_recursion() && out.ll1_table().1.is_empty());
        let leaves = out.parse_ll1_str("n+n*n").unwrap().0.leaves();
        assert_eq!(leaves, toks(&["n", "+", "n", "*", "n"]));
    });
    test!(eliminate_indirect_left_recursion, {
        let gr = g("S ::= A 'a' | 'b' ; A ::= S 'c' | 'd' ;");
        let out = gr.eliminate_left_recursion().unwrap();
        assert!(!out.has_left_recursion());
        same(&gr, &out, &["b", "da", "bca", "daca", "bccca"]);
    });
    test!(left_recursion_language_preserved, {
        let gr = g(LR);
        let out = gr.eliminate_left_recursion().unwrap();
        same(
            &gr,
            &out,
            &["n", "n+n", "(n+n)*n", "n+", "+n", "((n))", "n*n+n"],
        );
    });
    test!(left_factoring_removes_conflict, {
        let gr = g("S ::= 'a' 'b' | 'a' 'c' | 'd' ;");
        assert!(!gr.ll1_table().1.is_empty());
        let out = gr.left_factor().unwrap();
        assert!(out.ll1_table().1.is_empty());
        assert_eq!(
            out.parse_ll1_str("ac").unwrap().0.leaves(),
            toks(&["a", "c"])
        );
        same(&gr, &out, &["ab", "ac", "d", "ad"]);
    });
    test!(left_factoring_nested_prefixes, {
        let out = g("S ::= 'a' 'b' 'x' | 'a' 'b' 'y' | 'a' 'c' ;")
            .left_factor()
            .unwrap();
        assert!(out.ll1_table().1.is_empty());
        assert!(out.parse_ll1_str("aby").is_ok() && out.parse_ll1_str("ac").is_ok());
    });
    test!(hostile_caps, {
        let src: String = (0..MAX_PRODUCTIONS + 5)
            .map(|i| format!("A{i} ::= 'x{i}' ;\n"))
            .collect();
        assert!(Grammar::parse_bnf(&src).is_err());
        let many = vec!["n".to_string(); MAX_TOKENS + 1];
        assert!(g(LL).parse_ll1(&many).is_err() && g(LL).parse_earley(&many).is_err());
    });
    test!(hostile_deep_input_and_cycles, {
        let deep = format!("{}n{}", "(".repeat(500), ")".repeat(500));
        assert!(g(LL).parse_ll1_str(&deep).is_err()); // depth cap, no crash
        let _ = g(LR).parse_slr_str(&deep); // terminates either way
        let gr = g("S ::= A 'x' ; A ::= A | epsilon ;");
        let _ = gr.parse_ll1_str("x");
        assert!(gr.parse_earley_str("x").unwrap().0);
    });
    #[test]
    fn proof7b_forged_tree_and_grammar() {
        let oob = ParseTree(vec![ParseNode("S".into(), false, vec![9])], 0);
        assert_eq!(oob.leaves(), Vec::<String>::new());
        assert!(oob.to_sexp().contains('S'));
        let root_oob = ParseTree(vec![], 3);
        assert!(root_oob.leaves().is_empty() && root_oob.to_sexp().is_empty());
        let self_loop = ParseTree(vec![ParseNode("S".into(), false, vec![0])], 0);
        assert!(self_loop.leaves().is_empty());
        assert!(self_loop.to_sexp().len() < 10_000);
        let empty = Grammar("X".into(), vec![]);
        let ff = empty.first_follow();
        assert!(ff.2.contains_key("X"));
        let gr = g("S ::= 'a' ;");
        let r = gr.parse_earley_capped(&toks(&["a"]), usize::MAX).unwrap();
        assert!(r.0 && r.2 >= 1);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_to_cnf_non_generating_start_refused() {
        let g = Grammar::parse_bnf("S ::= S 'a' ;").unwrap();
        assert!(g.to_cnf().is_err());
    }
}
