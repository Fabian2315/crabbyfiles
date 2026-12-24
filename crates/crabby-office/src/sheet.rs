//! Crabby Sheets model: sparse cells plus a real formula
//! lexer/parser/evaluator (refs, ranges, operators, common
//! functions, cycle detection), number formats, CSV and
//! own-format (`CRABSHEET 1`) IO, plus .xlsx/.ods import via
//! `crate::import` and .xlsx writing via `crate::export`
//! (see GAPS.md).

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::spill::{self, ArrayGrid};
use crate::{
    esc, own_color, own_count, own_decimal, own_flag, own_line_ok, own_seal, own_unseal,
    split_fields,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CellAddr {
    pub col: u32,
    pub row: u32,
}

impl CellAddr {
    pub fn new(col: u32, row: u32) -> Self {
        Self { col, row }
    }
    /// Parse `B12` / `$B$12` (case-insensitive).
    pub fn parse(s: &str) -> Option<Self> {
        // `$` only as the column/row absolute markers
        // (`$B$12`, `B$12`, `$B12`): `$$B12`/`B$1$2`/`B12$`
        // are not addresses, and rows have no leading zero.
        let s = s.trim();
        let s = s.strip_prefix('$').unwrap_or(s);
        let split = s.find(|c: char| c.is_ascii_digit() || c == '$')?;
        let (letters, rest) = s.split_at(split);
        let digits = rest.strip_prefix('$').unwrap_or(rest);
        if digits.len() > 1 && digits.starts_with('0') {
            return None;
        }
        let s = format!("{letters}{digits}");
        let split = letters.len();
        let (letters, digits) = s.split_at(split);
        if letters.is_empty()
            || digits.is_empty()
            || !letters.chars().all(|c| c.is_ascii_alphabetic())
        {
            return None;
        }
        let mut col: u32 = 0;
        for c in letters.chars() {
            col = col
                .checked_mul(26)?
                .checked_add(c.to_ascii_uppercase() as u32 - 'A' as u32 + 1)?;
        }
        let row: u32 = digits.parse().ok()?;
        if row == 0 {
            return None;
        }
        Some(Self {
            col: col - 1,
            row: row - 1,
        })
    }
    pub fn col_letters(col: u32) -> String {
        let mut n = col + 1;
        let mut out = Vec::new();
        while n > 0 {
            let rem = (n - 1) % 26;
            out.push((b'A' + rem as u8) as char);
            n = (n - 1) / 26;
        }
        out.iter().rev().collect()
    }
    pub fn name(self) -> String {
        format!("{}{}", Self::col_letters(self.col), self.row + 1)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum CellValue {
    Empty,
    Number(f64),
    Text(String),
    Bool(bool),
    /// Spreadsheet error code such as `#DIV/0!`.
    Error(String),
}

impl CellValue {
    pub fn display(&self) -> String {
        match self {
            Self::Empty => String::new(),
            Self::Number(n) => format_number(*n),
            Self::Text(s) => s.clone(),
            Self::Bool(b) => if *b { "TRUE" } else { "FALSE" }.into(),
            Self::Error(e) => e.clone(),
        }
    }
    pub fn as_number(&self) -> Result<f64, String> {
        match self {
            Self::Empty => Ok(0.0),
            Self::Number(n) => Ok(*n),
            Self::Bool(b) => Ok(if *b { 1.0 } else { 0.0 }),
            Self::Text(s) => s
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|n| n.is_finite())
                .ok_or_else(|| "#VALUE!".to_string()),
            Self::Error(e) => Err(e.clone()),
        }
    }
    pub fn truthy(&self) -> Result<bool, String> {
        match self {
            Self::Bool(b) => Ok(*b),
            Self::Number(n) => Ok(*n != 0.0),
            Self::Empty => Ok(false),
            Self::Text(s) if s.eq_ignore_ascii_case("true") => Ok(true),
            Self::Text(s) if s.eq_ignore_ascii_case("false") => Ok(false),
            Self::Text(_) => Err("#VALUE!".into()),
            Self::Error(e) => Err(e.clone()),
        }
    }
}

/// Trim float noise: integers bare, else up to 10 significant
/// decimals without trailing zeros.
pub fn format_number(n: f64) -> String {
    if !n.is_finite() {
        return "#NUM!".into();
    }
    if n == n.trunc() && n.abs() < 1e15 {
        return format!("{}", n as i64);
    }
    let mut s = format!("{n:.10}");
    while s.contains('.') && s.ends_with('0') {
        s.pop();
    }
    if s.ends_with('.') {
        s.pop();
    }
    s
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NumFmt {
    General,
    Fixed2,
    Percent,
    Currency,
    Thousands,
}

impl NumFmt {
    pub fn name(self) -> &'static str {
        match self {
            Self::General => "General",
            Self::Fixed2 => "0.00",
            Self::Percent => "Percent",
            Self::Currency => "Currency",
            Self::Thousands => "#,##0",
        }
    }
    pub fn format(self, v: &CellValue) -> String {
        let CellValue::Number(n) = v else {
            return v.display();
        };
        match self {
            Self::General => format_number(*n),
            Self::Fixed2 => format!("{n:.2}"),
            Self::Percent => format!("{:.1}%", n * 100.0),
            Self::Currency => {
                if *n < 0.0 {
                    format!("-${:.2}", -n)
                } else {
                    format!("${n:.2}")
                }
            }
            Self::Thousands => {
                let neg = *n < 0.0;
                let whole = n.abs().trunc() as u64;
                let digits = whole.to_string();
                let mut out = String::new();
                for (i, c) in digits.chars().enumerate() {
                    if i > 0 && (digits.len() - i) % 3 == 0 {
                        out.push(',');
                    }
                    out.push(c);
                }
                format!("{}{out}", if neg { "-" } else { "" })
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CellFormat {
    pub bold: bool,
    pub italic: bool,
    /// 0xRRGGBB fill, `None` = theme surface.
    pub fill: Option<u32>,
    pub ink: Option<u32>,
    pub align_right: bool,
    pub num_fmt: NumFmt,
}

impl Default for CellFormat {
    fn default() -> Self {
        Self {
            bold: false,
            italic: false,
            fill: None,
            ink: None,
            align_right: false,
            num_fmt: NumFmt::General,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Cell {
    /// What the user typed: literal or `=formula`.
    pub input: String,
    pub format: CellFormat,
}

impl Cell {
    pub fn is_formula(&self) -> bool {
        self.input.starts_with('=')
    }
}

// ---------------- formula AST + parser ----------------

#[derive(Clone, Debug, PartialEq)]
enum Expr {
    Num(f64),
    Str(String),
    Bool(bool),
    /// Cell ref, optionally sheet-qualified (`Sheet2!A1`,
    /// `'My Sheet'!A1`; Leap-23 cross-sheet formulas).
    Ref(Option<String>, CellAddr),
    Range(Option<String>, CellAddr, CellAddr),
    /// 3-D range `Sheet1:Sheet3!A1:B2`: same rectangle on
    /// every sheet from first to last in workbook order.
    Range3d(String, String, CellAddr, CellAddr),
    /// Defined name (named range), optionally sheet-qualified
    /// (`Sheet2!Amounts`), resolved against that sheet.
    Name(Option<String>, String),
    /// Spill-range reference `A1#` (Leap-25): the whole
    /// dynamic-array result anchored at the ref.
    SpillRef(Option<String>, CellAddr),
    /// Array constant `{1,2;3,4}`: comma separates columns,
    /// semicolon separates rows. Elements are constants only
    /// (numbers, text, TRUE/FALSE, error literals), as in
    /// Excel; refs, names and calls inside the braces refuse.
    Array(Vec<Vec<CellValue>>),
    Neg(Box<Expr>),
    Percent(Box<Expr>),
    /// Implicit-intersection operator `@expr` (Leap-26):
    /// reduce an array/range to the single value at the
    /// formula cell's row/column intersection.
    Implicit(Box<Expr>),
    /// Omitted argument in a call (`XLOOKUP(a,b,c,,2)`,
    /// Leap-26): optional parameters take their default, a
    /// required position reads as 0/empty as in Excel.
    Missing,
    Bin(Box<Expr>, BinOp, Box<Expr>),
    Call(String, Vec<Expr>),
    /// Immediately-invoked callable `LAMBDA(x,x+1)(5)` /
    /// `LET(f,LAMBDA(x,x+1),f)(5)` (Leap-50): the callee
    /// expression followed by an argument list. A LET/LAMBDA
    /// variable call `f(5)` parses as `Call("F", ..)` and is
    /// rewritten to this form by substitution when `f` is a
    /// bound variable.
    Invoke(Box<Expr>, Vec<Expr>),
    /// A materialised LAMBDA value (Leap-50): parameters
    /// (name, optional), body with captured LET/LAMBDA
    /// bindings already substituted in (closure by
    /// substitution), and self-reference markers for
    /// recursive LET-bound lambdas (see `eval_let_bound`).
    /// Never produced by the parser (that yields
    /// `Call("LAMBDA", ..)`); only by evaluation.
    Lambda {
        params: Vec<(String, bool)>,
        body: Box<Expr>,
        self_markers: Vec<String>,
    },
    /// Optional LAMBDA parameter `[x]` (Leap-50); only
    /// valid in LAMBDA parameter position, `#VALUE!`
    /// anywhere else.
    OptParam(String),
    /// Error literal written into a formula (`#REF!` after a
    /// row/column delete, or imported as-is).
    Err(String),
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Pow,
    Concat,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Err(String),
    Num(f64),
    Str(String),
    Ident(String),
    /// Quoted sheet name `'My Sheet'` (only valid before `!`).
    SheetName(String),
    Bang,
    Op(&'static str),
    LParen,
    RParen,
    Comma,
    /// `;` — row separator inside an array constant, and
    /// (outside one) an argument separator alias, as before.
    Semi,
    Colon,
    Percent,
    At,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
}

fn lex(src: &str) -> Result<Vec<Tok>, String> {
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0usize;
    let mut toks = Vec::new();
    while i < chars.len() {
        let c = chars[i];
        match c {
            c if c.is_whitespace() => i += 1,
            '(' => {
                toks.push(Tok::LParen);
                i += 1;
            }
            ')' => {
                toks.push(Tok::RParen);
                i += 1;
            }
            ',' => {
                toks.push(Tok::Comma);
                i += 1;
            }
            ';' => {
                toks.push(Tok::Semi);
                i += 1;
            }
            '{' => {
                toks.push(Tok::LBrace);
                i += 1;
            }
            '}' => {
                toks.push(Tok::RBrace);
                i += 1;
            }
            '[' => {
                toks.push(Tok::LBracket);
                i += 1;
            }
            ']' => {
                toks.push(Tok::RBracket);
                i += 1;
            }
            ':' => {
                toks.push(Tok::Colon);
                i += 1;
            }
            '%' => {
                toks.push(Tok::Percent);
                i += 1;
            }
            '@' => {
                toks.push(Tok::At);
                i += 1;
            }
            '!' => {
                toks.push(Tok::Bang);
                i += 1;
            }
            '\'' => {
                // Quoted sheet name: 'My Sheet' with '' escape.
                let mut s = String::new();
                i += 1;
                loop {
                    match chars.get(i) {
                        None => return Err("#REF!".into()),
                        Some('\'') if chars.get(i + 1) == Some(&'\'') => {
                            s.push('\'');
                            i += 2;
                        }
                        Some('\'') => {
                            i += 1;
                            break;
                        }
                        Some(ch) => {
                            s.push(*ch);
                            i += 1;
                        }
                    }
                }
                if s.is_empty() {
                    return Err("#REF!".into());
                }
                toks.push(Tok::SheetName(s));
            }
            '"' => {
                let mut s = String::new();
                i += 1;
                loop {
                    match chars.get(i) {
                        None => return Err("#VALUE!".into()),
                        Some('"') if chars.get(i + 1) == Some(&'"') => {
                            s.push('"');
                            i += 2;
                        }
                        Some('"') => {
                            i += 1;
                            break;
                        }
                        Some(ch) => {
                            s.push(*ch);
                            i += 1;
                        }
                    }
                }
                toks.push(Tok::Str(s));
            }
            '<' | '>' | '=' => {
                let two: String = chars[i..(i + 2).min(chars.len())].iter().collect();
                let op: &'static str = match two.as_str() {
                    "<=" => "<=",
                    ">=" => ">=",
                    "<>" => "<>",
                    _ => match c {
                        '<' => "<",
                        '>' => ">",
                        _ => "=",
                    },
                };
                i += op.len();
                toks.push(Tok::Op(op));
            }
            '+' | '-' | '*' | '/' | '^' | '&' => {
                let op: &'static str = match c {
                    '+' => "+",
                    '-' => "-",
                    '*' => "*",
                    '/' => "/",
                    '^' => "^",
                    _ => "&",
                };
                toks.push(Tok::Op(op));
                i += 1;
            }
            c if c.is_ascii_digit()
                || (c == '.' && chars.get(i + 1).is_some_and(|d| d.is_ascii_digit())) =>
            {
                let start = i;
                while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                    i += 1;
                }
                if i < chars.len() && (chars[i] == 'e' || chars[i] == 'E') {
                    let mut j = i + 1;
                    if j < chars.len() && (chars[j] == '+' || chars[j] == '-') {
                        j += 1;
                    }
                    if j < chars.len() && chars[j].is_ascii_digit() {
                        i = j;
                        while i < chars.len() && chars[i].is_ascii_digit() {
                            i += 1;
                        }
                    }
                }
                let text: String = chars[start..i].iter().collect();
                toks.push(Tok::Num(text.parse().map_err(|_| "#VALUE!".to_string())?));
            }
            c if c.is_ascii_alphabetic() || c == '$' || c == '_' => {
                let start = i;
                while i < chars.len()
                    && (chars[i].is_ascii_alphanumeric()
                        || chars[i] == '$'
                        || chars[i] == '_'
                        || chars[i] == '.')
                {
                    i += 1;
                }
                toks.push(Tok::Ident(chars[start..i].iter().collect()));
            }
            '#' => {
                // Error literal: #REF!, #VALUE!, #DIV/0!, #N/A, ...
                let start = i;
                while i < chars.len()
                    && (chars[i].is_ascii_alphanumeric()
                        || matches!(chars[i], '#' | '/' | '!' | '?' | '.'))
                {
                    i += 1;
                }
                let text: String = chars[start..i].iter().collect();
                toks.push(Tok::Err(text.to_ascii_uppercase()));
            }
            _ => return Err("#NAME?".into()),
        }
    }
    Ok(toks)
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }
    fn expect(&mut self, t: &Tok) -> Result<(), String> {
        if self.next().as_ref() == Some(t) {
            Ok(())
        } else {
            Err("#VALUE!".into())
        }
    }
    fn parse_expr(&mut self) -> Result<Expr, String> {
        self.parse_cmp()
    }
    fn parse_cmp(&mut self) -> Result<Expr, String> {
        let mut lhs = self.parse_concat()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Op("=")) => BinOp::Eq,
                Some(Tok::Op("<>")) => BinOp::Ne,
                Some(Tok::Op("<")) => BinOp::Lt,
                Some(Tok::Op("<=")) => BinOp::Le,
                Some(Tok::Op(">")) => BinOp::Gt,
                Some(Tok::Op(">=")) => BinOp::Ge,
                _ => break,
            };
            self.next();
            let rhs = self.parse_concat()?;
            lhs = Expr::Bin(Box::new(lhs), op, Box::new(rhs));
        }
        Ok(lhs)
    }
    fn parse_concat(&mut self) -> Result<Expr, String> {
        let mut lhs = self.parse_add()?;
        while self.peek() == Some(&Tok::Op("&")) {
            self.next();
            let rhs = self.parse_add()?;
            lhs = Expr::Bin(Box::new(lhs), BinOp::Concat, Box::new(rhs));
        }
        Ok(lhs)
    }
    fn parse_add(&mut self) -> Result<Expr, String> {
        let mut lhs = self.parse_mul()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Op("+")) => BinOp::Add,
                Some(Tok::Op("-")) => BinOp::Sub,
                _ => break,
            };
            self.next();
            let rhs = self.parse_mul()?;
            lhs = Expr::Bin(Box::new(lhs), op, Box::new(rhs));
        }
        Ok(lhs)
    }
    fn parse_mul(&mut self) -> Result<Expr, String> {
        let mut lhs = self.parse_pow()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Op("*")) => BinOp::Mul,
                Some(Tok::Op("/")) => BinOp::Div,
                _ => break,
            };
            self.next();
            let rhs = self.parse_pow()?;
            lhs = Expr::Bin(Box::new(lhs), op, Box::new(rhs));
        }
        Ok(lhs)
    }
    fn parse_pow(&mut self) -> Result<Expr, String> {
        let lhs = self.parse_unary()?;
        if self.peek() == Some(&Tok::Op("^")) {
            self.next();
            let rhs = self.parse_pow()?;
            return Ok(Expr::Bin(Box::new(lhs), BinOp::Pow, Box::new(rhs)));
        }
        Ok(lhs)
    }
    fn parse_unary(&mut self) -> Result<Expr, String> {
        match self.peek() {
            Some(Tok::Op("-")) => {
                self.next();
                Ok(Expr::Neg(Box::new(self.parse_unary()?)))
            }
            Some(Tok::Op("+")) => {
                self.next();
                self.parse_unary()
            }
            // `@` binds to the following ref/range/call:
            // `@A1:A9`, `@SORT(A1:A9)`, `@Sheet2!A1#`.
            Some(Tok::At) => {
                self.next();
                Ok(Expr::Implicit(Box::new(self.parse_unary()?)))
            }
            _ => self.parse_postfix(),
        }
    }
    fn parse_postfix(&mut self) -> Result<Expr, String> {
        let mut e = self.parse_atom()?;
        loop {
            match self.peek() {
                Some(Tok::Percent) => {
                    self.next();
                    e = Expr::Percent(Box::new(e));
                }
                // Immediately-invoked callable (Leap-50):
                // `LAMBDA(x,x+1)(5)`, `(LET(..))(5)`. The
                // argument list follows the same omitted-
                // argument rules as a function call.
                Some(Tok::LParen) => {
                    self.next();
                    let args = self.parse_call_args()?;
                    e = Expr::Invoke(Box::new(e), args);
                }
                _ => break,
            }
        }
        Ok(e)
    }

    /// Argument list after an opening `(` already consumed,
    /// through the closing `)`: omitted arguments (`,,`,
    /// `(,`, trailing `,)`) are `Expr::Missing`.
    fn parse_call_args(&mut self) -> Result<Vec<Expr>, String> {
        let mut args = Vec::new();
        if self.peek() != Some(&Tok::RParen) {
            loop {
                if matches!(self.peek(), Some(Tok::Comma) | Some(Tok::RParen)) {
                    args.push(Expr::Missing);
                } else {
                    args.push(self.parse_expr()?);
                }
                if matches!(self.peek(), Some(Tok::Comma | Tok::Semi)) {
                    self.next();
                    if self.peek() == Some(&Tok::RParen) {
                        args.push(Expr::Missing);
                        break;
                    }
                } else {
                    break;
                }
            }
        }
        self.expect(&Tok::RParen)?;
        Ok(args)
    }
    fn parse_atom(&mut self) -> Result<Expr, String> {
        match self.next() {
            Some(Tok::Err(e)) => Ok(Expr::Err(e)),
            // Optional LAMBDA parameter `[x]` (Leap-50).
            Some(Tok::LBracket) => match self.next() {
                Some(Tok::Ident(name)) if self.next() == Some(Tok::RBracket) => {
                    Ok(Expr::OptParam(name))
                }
                _ => Err("#VALUE!".into()),
            },
            Some(Tok::LBrace) => self.parse_array_constant(),
            Some(Tok::Num(n)) => Ok(Expr::Num(n)),
            Some(Tok::Str(s)) => Ok(Expr::Str(s)),
            Some(Tok::LParen) => {
                let e = self.parse_expr()?;
                self.expect(&Tok::RParen)?;
                Ok(e)
            }
            Some(Tok::SheetName(sheet)) => {
                // 'My Sheet'!A1 / 'My Sheet'!A1:B2 / 'My Sheet'!Name
                if self.next() != Some(Tok::Bang) {
                    return Err("#REF!".into());
                }
                self.parse_qualified(sheet)
            }
            Some(Tok::Ident(name)) => {
                if self.peek() == Some(&Tok::LParen) {
                    self.next();
                    let args = self.parse_call_args()?;
                    return Ok(Expr::Call(name.to_ascii_uppercase(), args));
                }
                // Sheet-qualified: Sheet2!A1 (sheet name may
                // itself look like a cell ref, e.g. Sheet1).
                if self.peek() == Some(&Tok::Bang) {
                    self.next();
                    return self.parse_qualified(name);
                }
                if name.eq_ignore_ascii_case("true") {
                    return Ok(Expr::Bool(true));
                }
                if name.eq_ignore_ascii_case("false") {
                    return Ok(Expr::Bool(false));
                }
                let Some(addr) = CellAddr::parse(&name) else {
                    // 3-D range start? Sheet1:Sheet3!A1 — the
                    // first name is not a cell ref here.
                    if self.peek() == Some(&Tok::Colon) {
                        let save = self.pos;
                        self.next();
                        if let Some(Tok::Ident(second)) = self.next() {
                            if self.peek() == Some(&Tok::Bang) {
                                self.next();
                                return self.parse_3d(name, second);
                            }
                        }
                        self.pos = save;
                        return Err("#REF!".into());
                    }
                    // Not a cell ref: a defined name. Resolution
                    // (and #NAME? for an unknown one) happens at
                    // evaluation, against the sheet's names.
                    return Ok(Expr::Name(None, name));
                };
                // A ref-shaped first name can still start a 3-D
                // range: Sheet1:Sheet3!A1 where Sheet1 parses
                // as a cell. Look ahead: Colon Ident Bang.
                if self.peek() == Some(&Tok::Colon) {
                    let save = self.pos;
                    self.next();
                    match self.next() {
                        Some(Tok::Ident(second)) if self.peek() == Some(&Tok::Bang) => {
                            self.next();
                            return self.parse_3d(name, second);
                        }
                        Some(Tok::Ident(end)) => {
                            let end = CellAddr::parse(&end).ok_or_else(|| "#REF!".to_string())?;
                            return Ok(Expr::Range(None, addr, end));
                        }
                        Some(Tok::Err(e)) => return Ok(Expr::Err(e)),
                        _ => {
                            self.pos = save;
                            return Err("#REF!".into());
                        }
                    }
                }
                if self.peek() == Some(&Tok::Err("#".into())) {
                    self.next();
                    return Ok(Expr::SpillRef(None, addr));
                }
                Ok(Expr::Ref(None, addr))
            }
            _ => Err("#VALUE!".into()),
        }
    }
    /// After `{`: an array constant. Rows are separated by
    /// `;`, columns by `,`, every row the same width (ragged
    /// is `#VALUE!`, as Excel refuses it). Elements are
    /// constants only — a signed/percent number, a string,
    /// TRUE/FALSE, or an error literal; a ref, name, call,
    /// nested array or empty element is `#VALUE!`, never
    /// guessed. Total elements are capped like a spill.
    fn parse_array_constant(&mut self) -> Result<Expr, String> {
        let mut rows: Vec<Vec<CellValue>> = Vec::new();
        let mut row: Vec<CellValue> = Vec::new();
        let mut total = 0usize;
        loop {
            // One constant element.
            let value = match self.next() {
                Some(Tok::Num(n)) => CellValue::Number(n),
                Some(Tok::Op(sign @ ("-" | "+"))) => match self.next() {
                    Some(Tok::Num(n)) => CellValue::Number(if sign == "-" { -n } else { n }),
                    _ => return Err("#VALUE!".into()),
                },
                Some(Tok::Str(t)) => CellValue::Text(t),
                Some(Tok::Err(e)) => CellValue::Error(e),
                Some(Tok::Ident(name)) if name.eq_ignore_ascii_case("true") => {
                    CellValue::Bool(true)
                }
                Some(Tok::Ident(name)) if name.eq_ignore_ascii_case("false") => {
                    CellValue::Bool(false)
                }
                _ => return Err("#VALUE!".into()),
            };
            let value = if self.peek() == Some(&Tok::Percent) {
                self.next();
                match value {
                    CellValue::Number(n) => CellValue::Number(n / 100.0),
                    _ => return Err("#VALUE!".into()),
                }
            } else {
                value
            };
            if matches!(&value, CellValue::Number(n) if !n.is_finite()) {
                return Err("#NUM!".into());
            }
            row.push(value);
            total += 1;
            if total > spill::MAX_SPILL_CELLS {
                return Err("#VALUE!".into());
            }
            match self.next() {
                Some(Tok::Comma) => {}
                Some(Tok::Semi) => rows.push(std::mem::take(&mut row)),
                Some(Tok::RBrace) => {
                    rows.push(row);
                    break;
                }
                _ => return Err("#VALUE!".into()),
            }
        }
        let width = rows[0].len();
        if width == 0 || rows.iter().any(|r| r.len() != width) {
            return Err("#VALUE!".into());
        }
        Ok(Expr::Array(rows))
    }

    /// After `Sheet!`: a ref, a range (`A1:B2` or
    /// `A1:Sheet!B2`), or a defined name on that sheet.
    fn parse_qualified(&mut self, sheet: String) -> Result<Expr, String> {
        match self.next() {
            Some(Tok::Ident(word)) => {
                let Some(addr) = CellAddr::parse(&word) else {
                    if self.peek() == Some(&Tok::Colon) {
                        return Err("#REF!".into());
                    }
                    return Ok(Expr::Name(Some(sheet), word));
                };
                if self.peek() == Some(&Tok::Colon) {
                    self.next();
                    // Optional repeated qualifier on the end.
                    let end_word = match self.next() {
                        Some(Tok::Ident(w)) => {
                            if self.peek() == Some(&Tok::Bang) {
                                if !w.eq_ignore_ascii_case(&sheet) {
                                    return Err("#REF!".into());
                                }
                                self.next();
                                match self.next() {
                                    Some(Tok::Ident(w2)) => w2,
                                    _ => return Err("#REF!".into()),
                                }
                            } else {
                                w
                            }
                        }
                        Some(Tok::SheetName(w)) => {
                            if !w.eq_ignore_ascii_case(&sheet) || self.next() != Some(Tok::Bang) {
                                return Err("#REF!".into());
                            }
                            match self.next() {
                                Some(Tok::Ident(w2)) => w2,
                                _ => return Err("#REF!".into()),
                            }
                        }
                        Some(Tok::Err(e)) => return Ok(Expr::Err(e)),
                        _ => return Err("#REF!".into()),
                    };
                    let end = CellAddr::parse(&end_word).ok_or_else(|| "#REF!".to_string())?;
                    Ok(Expr::Range(Some(sheet), addr, end))
                } else if self.peek() == Some(&Tok::Err("#".into())) {
                    self.next();
                    Ok(Expr::SpillRef(Some(sheet), addr))
                } else {
                    Ok(Expr::Ref(Some(sheet), addr))
                }
            }
            Some(Tok::Err(e)) => Ok(Expr::Err(e)),
            _ => Err("#REF!".into()),
        }
    }

    /// After `First:Last!`: a ref or range on every sheet in
    /// workbook order from First to Last inclusive.
    fn parse_3d(&mut self, first: String, last: String) -> Result<Expr, String> {
        match self.parse_qualified(first.clone())? {
            Expr::Ref(_, addr) => Ok(Expr::Range3d(first, last, addr, addr)),
            Expr::Range(_, lo, hi) => Ok(Expr::Range3d(first, last, lo, hi)),
            _ => Err("#REF!".into()),
        }
    }
}

fn parse_formula(src: &str) -> Result<Expr, String> {
    let mut p = Parser {
        toks: lex(src)?,
        pos: 0,
    };
    let e = p.parse_expr()?;
    if p.pos != p.toks.len() {
        return Err("#VALUE!".into());
    }
    Ok(e)
}

/// Parameter name of a LAMBDA parameter position (Leap-50):
/// `x` required, `[x]` optional. Anything else is not a
/// parameter (the caller refuses it `#VALUE!`).
fn lambda_param_name(e: &Expr) -> Option<(String, bool)> {
    match e {
        Expr::Name(None, name) => Some((name.clone(), false)),
        Expr::OptParam(name) => Some((name.clone(), true)),
        _ => None,
    }
}

/// Cell refs a formula depends on (ranges expanded, capped).
/// LET/LAMBDA-bound names (Leap-50) are variables, not
/// defined-name references, and create no dependency even
/// when a defined name shares the spelling.
fn dependencies(e: &Expr, names: &BTreeMap<String, NamedRange>, out: &mut Vec<CellAddr>) {
    dependencies_scoped(e, names, &HashSet::new(), out)
}

fn dependencies_scoped(
    e: &Expr,
    names: &BTreeMap<String, NamedRange>,
    bound: &HashSet<String>,
    out: &mut Vec<CellAddr>,
) {
    match e {
        Expr::Ref(None, a) | Expr::SpillRef(None, a) => out.push(*a),
        Expr::Range(None, a, b) => {
            for row in a.row.min(b.row)..=a.row.max(b.row) {
                for col in a.col.min(b.col)..=a.col.max(b.col) {
                    out.push(CellAddr::new(col, row));
                    if out.len() > 100_000 {
                        return;
                    }
                }
            }
        }
        Expr::Name(None, name) => {
            if bound.contains(&name.to_ascii_uppercase()) {
                return;
            }
            if let Some(named) = names.get(&name.to_ascii_uppercase()) {
                dependencies_scoped(&Expr::Range(None, named.lo, named.hi), names, bound, out);
            }
        }
        Expr::Neg(x) | Expr::Percent(x) | Expr::Implicit(x) => {
            dependencies_scoped(x, names, bound, out)
        }
        Expr::Bin(a, _, b) => {
            dependencies_scoped(a, names, bound, out);
            dependencies_scoped(b, names, bound, out);
        }
        Expr::Invoke(callee, args) => {
            dependencies_scoped(callee, names, bound, out);
            for a in args {
                dependencies_scoped(a, names, bound, out);
            }
        }
        Expr::Lambda { params, body, .. } => {
            let mut inner = bound.clone();
            inner.extend(params.iter().map(|(n, _)| n.to_ascii_uppercase()));
            dependencies_scoped(body, names, &inner, out);
        }
        Expr::Call(name, args) if name == "LET" && args.len() >= 3 && args.len() % 2 == 1 => {
            let mut inner = bound.clone();
            for pair in args[..args.len() - 1].chunks(2) {
                dependencies_scoped(&pair[1], names, &inner, out);
                if let Expr::Name(None, var) = &pair[0] {
                    inner.insert(var.to_ascii_uppercase());
                }
            }
            dependencies_scoped(&args[args.len() - 1], names, &inner, out);
        }
        Expr::Call(name, args) if name == "LAMBDA" && !args.is_empty() => {
            let mut inner = bound.clone();
            for param in &args[..args.len() - 1] {
                if let Some((var, _)) = lambda_param_name(param) {
                    inner.insert(var.to_ascii_uppercase());
                }
            }
            dependencies_scoped(&args[args.len() - 1], names, &inner, out);
        }
        // ISOMITTED's argument is a parameter reference, not
        // a value, so it depends on nothing.
        Expr::Call(name, _) if name == "ISOMITTED" => {}
        Expr::Call(_, args) => {
            for a in args {
                dependencies_scoped(a, names, bound, out);
            }
        }
        _ => {}
    }
}

// ---------------- sheet ----------------

const UNDO_CAP: usize = 100;

/// Undo/redo snapshot: cells, merged ranges, defined names
/// and conditional-formatting rules.
type SheetSnapshot = (
    BTreeMap<CellAddr, Cell>,
    Vec<(CellAddr, CellAddr)>,
    BTreeMap<String, NamedRange>,
    Vec<CfRule>,
    Vec<DvRule>,
);

/// Largest rectangle copy/paste/fill will move, matching the
/// formula range-expansion cap.
pub const MAX_CLIPBOARD_CELLS: u64 = 100_000;

/// A copied rectangle (internal clipboard; there is no system
/// clipboard integration yet). Cells keep their input text and
/// format; formula refs are translated at paste time, relative
/// axes shifting by the paste offset and `$`-anchored axes
/// staying put, as in Excel/LibreOffice. Merged ranges fully
/// inside the copied rectangle travel with it; a merge only
/// partly inside is not recreated (its anchor cell copies as a
/// plain cell).
#[derive(Clone, Debug, PartialEq)]
pub struct SheetClipboard {
    /// Top-left of the copied rectangle in the source sheet.
    pub origin: CellAddr,
    pub width: u32,
    pub height: u32,
    /// (col offset, row offset, cell) for non-empty positions.
    cells: Vec<(u32, u32, Cell)>,
    /// Merges fully inside the rectangle, as offset pairs.
    merges: Vec<((u32, u32), (u32, u32))>,
}

impl SheetClipboard {
    /// Bottom-right of the copied rectangle in the source sheet.
    pub fn source_end(&self) -> CellAddr {
        CellAddr::new(
            self.origin.col + self.width - 1,
            self.origin.row + self.height - 1,
        )
    }
}

/// One defined name: a display name bound to a normalized
/// inclusive range on its sheet (Leap-3 named ranges).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedRange {
    pub name: String,
    pub lo: CellAddr,
    pub hi: CellAddr,
}

impl NamedRange {
    /// `A1` for a single cell, `A1:B9` for a range.
    pub fn reference(&self) -> String {
        if self.lo == self.hi {
            self.lo.name()
        } else {
            format!("{}:{}", self.lo.name(), self.hi.name())
        }
    }
}

/// Excel-style defined-name validity: starts with a letter,
/// `_` or `\`, then letters/digits/`_`/`.`; never a cell
/// reference (`AB12`, `Tax2024` parse as refs), never
/// TRUE/FALSE, never R1C1-style (`R1C1`, bare `R`/`C`).
pub fn valid_defined_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '\\' => {}
        _ => return false,
    }
    if name.len() > 255
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '\\'))
        || name.eq_ignore_ascii_case("true")
        || name.eq_ignore_ascii_case("false")
        || name.eq_ignore_ascii_case("r")
        || name.eq_ignore_ascii_case("c")
        || CellAddr::parse(name).is_some()
    {
        return false;
    }
    // R1C1 shape: R<digits>C<digits> (case-insensitive).
    let upper = name.to_ascii_uppercase();
    if let Some(rest) = upper.strip_prefix('R') {
        if let Some((rows, cols)) = rest.split_once('C') {
            if !rows.is_empty()
                && !cols.is_empty()
                && rows.bytes().all(|b| b.is_ascii_digit())
                && cols.bytes().all(|b| b.is_ascii_digit())
            {
                return false;
            }
        }
    }
    true
}

/// One comparison/custom AutoFilter criterion (Leap-17):
/// `>100`, `<>done`, contains/begins/ends text tests. This is
/// the Excel Custom AutoFilter form; a column carries either
/// checkbox values or custom criteria, never both (Excel's
/// own rule, enforced by [`ColumnFilter::matches`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterOp {
    Equal,
    NotEqual,
    GreaterThan,
    GreaterOrEqual,
    LessThan,
    LessOrEqual,
    Contains,
    NotContains,
    BeginsWith,
    EndsWith,
}

impl FilterOp {
    /// Own-format / prompt token.
    pub fn token(self) -> &'static str {
        match self {
            Self::Equal => "=",
            Self::NotEqual => "<>",
            Self::GreaterThan => ">",
            Self::GreaterOrEqual => ">=",
            Self::LessThan => "<",
            Self::LessOrEqual => "<=",
            Self::Contains => "contains",
            Self::NotContains => "notcontains",
            Self::BeginsWith => "begins",
            Self::EndsWith => "ends",
        }
    }
    pub fn from_token(t: &str) -> Option<Self> {
        Some(match t {
            "=" => Self::Equal,
            "<>" | "!=" => Self::NotEqual,
            ">" => Self::GreaterThan,
            ">=" => Self::GreaterOrEqual,
            "<" => Self::LessThan,
            "<=" => Self::LessOrEqual,
            "contains" => Self::Contains,
            "notcontains" => Self::NotContains,
            "begins" => Self::BeginsWith,
            "ends" => Self::EndsWith,
            _ => return None,
        })
    }
    /// XLSX `customFilter operator` spelling. Text tests ride
    /// on equal/notEqual with `*` wildcards, as Excel writes
    /// them; see [`CustomCriterion::xlsx_value`].
    pub fn xlsx_operator(self) -> &'static str {
        match self {
            Self::Equal | Self::Contains | Self::BeginsWith | Self::EndsWith => "equal",
            Self::NotEqual | Self::NotContains => "notEqual",
            Self::GreaterThan => "greaterThan",
            Self::GreaterOrEqual => "greaterThanOrEqual",
            Self::LessThan => "lessThan",
            Self::LessOrEqual => "lessThanOrEqual",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomCriterion {
    pub op: FilterOp,
    pub value: String,
}

impl CustomCriterion {
    pub fn new(op: FilterOp, value: impl Into<String>) -> Self {
        Self {
            op,
            value: value.into(),
        }
    }
    /// COUNTIF-style criteria string evaluated by the same
    /// type-aware matcher the formula engine uses, so `>100`
    /// never matches the text "many" and `=North` is
    /// case-insensitive with `*`/`?` wildcards. Literal
    /// wildcard characters in text tests are `~`-escaped.
    fn criteria_string(&self) -> String {
        let esc = |v: &str| v.replace('~', "~~").replace('*', "~*").replace('?', "~?");
        match self.op {
            FilterOp::Equal => format!("={}", self.value),
            FilterOp::NotEqual => format!("<>{}", self.value),
            FilterOp::GreaterThan => format!(">{}", self.value),
            FilterOp::GreaterOrEqual => format!(">={}", self.value),
            FilterOp::LessThan => format!("<{}", self.value),
            FilterOp::LessOrEqual => format!("<={}", self.value),
            FilterOp::Contains => format!("=*{}*", esc(&self.value)),
            FilterOp::NotContains => format!("<>*{}*", esc(&self.value)),
            FilterOp::BeginsWith => format!("={}*", esc(&self.value)),
            FilterOp::EndsWith => format!("=*{}", esc(&self.value)),
        }
    }
    pub fn matches(&self, value: &CellValue) -> bool {
        criteria_matches(value, &CellValue::Text(self.criteria_string()))
    }
    /// XLSX `customFilter val`: text tests become wildcard
    /// patterns, exactly as Excel stores them.
    pub fn xlsx_value(&self) -> String {
        match self.op {
            FilterOp::Contains | FilterOp::NotContains => format!("*{}*", self.value),
            FilterOp::BeginsWith => format!("{}*", self.value),
            FilterOp::EndsWith => format!("*{}", self.value),
            _ => self.value.clone(),
        }
    }
    /// Decode an XLSX `customFilter` operator+val pair back
    /// into a criterion, recognising Excel's wildcard text
    /// tests. `None` for operators we do not model.
    pub fn from_xlsx(operator: &str, val: &str) -> Option<Self> {
        let unesc = |v: &str| v.replace("~*", "*").replace("~?", "?").replace("~~", "~");
        Some(match operator {
            "equal" => {
                if val.len() >= 2 && val.starts_with('*') && val.ends_with('*') {
                    Self::new(FilterOp::Contains, unesc(&val[1..val.len() - 1]))
                } else if let Some(rest) = val.strip_suffix('*') {
                    Self::new(FilterOp::BeginsWith, unesc(rest))
                } else if let Some(rest) = val.strip_prefix('*') {
                    Self::new(FilterOp::EndsWith, unesc(rest))
                } else {
                    Self::new(FilterOp::Equal, val)
                }
            }
            "notEqual" => {
                if val.len() >= 2 && val.starts_with('*') && val.ends_with('*') {
                    Self::new(FilterOp::NotContains, unesc(&val[1..val.len() - 1]))
                } else {
                    Self::new(FilterOp::NotEqual, val)
                }
            }
            "greaterThan" => Self::new(FilterOp::GreaterThan, val),
            "greaterThanOrEqual" => Self::new(FilterOp::GreaterOrEqual, val),
            "lessThan" => Self::new(FilterOp::LessThan, val),
            "lessThanOrEqual" => Self::new(FilterOp::LessOrEqual, val),
            _ => return None,
        })
    }
    /// Human/prompt spelling, e.g. `>100`, `contains:foo`.
    pub fn label(&self) -> String {
        match self.op {
            FilterOp::Contains
            | FilterOp::NotContains
            | FilterOp::BeginsWith
            | FilterOp::EndsWith => format!("{}:{}", self.op.token(), self.value),
            op => format!("{}{}", op.token(), self.value),
        }
    }
}

/// Excel Top-10 filter (Leap-18): the largest/smallest
/// `count` numeric values in the column, or the top/bottom
/// `count` percent of the numeric values when `percent`.
/// Ties at the threshold are all shown, as Excel does;
/// text/blank/error cells never pass. `count` is 1..=500
/// for items (Excel's bound) and 1..=100 for percent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TopFilter {
    pub count: u32,
    pub percent: bool,
    pub bottom: bool,
}

impl TopFilter {
    pub fn new(count: u32, percent: bool, bottom: bool) -> Option<Self> {
        let cap = if percent { 100 } else { 500 };
        (1..=cap).contains(&count).then_some(Self {
            count,
            percent,
            bottom,
        })
    }
    /// How many of `numeric` values the filter selects
    /// before tie expansion (percent rounds up, so top 10%
    /// of 15 values selects 2).
    pub fn select_count(&self, numeric: usize) -> usize {
        if numeric == 0 {
            return 0;
        }
        if self.percent {
            ((numeric as u64 * self.count as u64).div_ceil(100) as usize).clamp(1, numeric)
        } else {
            (self.count as usize).min(numeric)
        }
    }
    /// Threshold value from the column's numeric values:
    /// a cell passes when it is >= threshold (top) or
    /// <= threshold (bottom), which is what expands ties.
    pub fn threshold(&self, values: &[f64]) -> Option<f64> {
        let mut nums: Vec<f64> = values.iter().copied().filter(|v| v.is_finite()).collect();
        if nums.is_empty() {
            return None;
        }
        nums.sort_by(|a, b| a.total_cmp(b));
        let k = self.select_count(nums.len());
        Some(if self.bottom {
            nums[k - 1]
        } else {
            nums[nums.len() - k]
        })
    }
    pub fn label(&self) -> String {
        format!(
            "{}:{}{}",
            if self.bottom { "bottom" } else { "top" },
            self.count,
            if self.percent { "%" } else { "" }
        )
    }
}

/// Excel colour filter (Leap-18): cells whose fill (or font
/// ink, when `font`) is exactly `colour` (`None` = no fill /
/// automatic ink, Excel's "No Fill" choice).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColourFilter {
    pub colour: Option<u32>,
    pub font: bool,
}

impl ColourFilter {
    pub fn matches(&self, format: CellFormat) -> bool {
        let actual = if self.font { format.ink } else { format.fill };
        actual.map(|c| c & 0xFF_FFFF) == self.colour.map(|c| c & 0xFF_FFFF)
    }
    pub fn label(&self) -> String {
        let what = if self.font { "fontcolour" } else { "colour" };
        match self.colour {
            Some(c) => format!("{what}:{:06X}", c & 0xFF_FFFF),
            None => format!("{what}:none"),
        }
    }
}

/// Excel dynamic filter kinds (Leap-18). Date kinds are
/// evaluated against an explicit reference day (the model
/// has no clock, so nothing here pretends to know "today"
/// by itself: the UI/prompt supplies the reference date, an
/// imported file supplies Excel's computed `val`/`maxVal`
/// bounds). Above/below-average is computed live from the
/// column. Quarter/month kinds match that quarter/month in
/// any year, as Excel does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DynamicFilterKind {
    AboveAverage,
    BelowAverage,
    Today,
    Yesterday,
    Tomorrow,
    ThisWeek,
    LastWeek,
    NextWeek,
    ThisMonth,
    LastMonth,
    NextMonth,
    ThisQuarter,
    LastQuarter,
    NextQuarter,
    ThisYear,
    LastYear,
    NextYear,
    YearToDate,
    Quarter(u8),
    Month(u8),
}

impl DynamicFilterKind {
    /// XLSX `dynamicFilter type` spelling.
    pub fn xlsx_type(self) -> String {
        match self {
            Self::AboveAverage => "aboveAverage".into(),
            Self::BelowAverage => "belowAverage".into(),
            Self::Today => "today".into(),
            Self::Yesterday => "yesterday".into(),
            Self::Tomorrow => "tomorrow".into(),
            Self::ThisWeek => "thisWeek".into(),
            Self::LastWeek => "lastWeek".into(),
            Self::NextWeek => "nextWeek".into(),
            Self::ThisMonth => "thisMonth".into(),
            Self::LastMonth => "lastMonth".into(),
            Self::NextMonth => "nextMonth".into(),
            Self::ThisQuarter => "thisQuarter".into(),
            Self::LastQuarter => "lastQuarter".into(),
            Self::NextQuarter => "nextQuarter".into(),
            Self::ThisYear => "thisYear".into(),
            Self::LastYear => "lastYear".into(),
            Self::NextYear => "nextYear".into(),
            Self::YearToDate => "yearToDate".into(),
            Self::Quarter(q) => format!("Q{q}"),
            Self::Month(m) => format!("M{m}"),
        }
    }
    pub fn from_xlsx_type(t: &str) -> Option<Self> {
        Some(match t {
            "aboveAverage" => Self::AboveAverage,
            "belowAverage" => Self::BelowAverage,
            "today" => Self::Today,
            "yesterday" => Self::Yesterday,
            "tomorrow" => Self::Tomorrow,
            "thisWeek" => Self::ThisWeek,
            "lastWeek" => Self::LastWeek,
            "nextWeek" => Self::NextWeek,
            "thisMonth" => Self::ThisMonth,
            "lastMonth" => Self::LastMonth,
            "nextMonth" => Self::NextMonth,
            "thisQuarter" => Self::ThisQuarter,
            "lastQuarter" => Self::LastQuarter,
            "nextQuarter" => Self::NextQuarter,
            "thisYear" => Self::ThisYear,
            "lastYear" => Self::LastYear,
            "nextYear" => Self::NextYear,
            "yearToDate" => Self::YearToDate,
            _ => {
                if let Some(q) = t.strip_prefix('Q').and_then(|v| v.parse::<u8>().ok()) {
                    if (1..=4).contains(&q) {
                        return Some(Self::Quarter(q));
                    }
                }
                if let Some(m) = t.strip_prefix('M').and_then(|v| v.parse::<u8>().ok()) {
                    if (1..=12).contains(&m) {
                        return Some(Self::Month(m));
                    }
                }
                return None;
            }
        })
    }
    /// Prompt token, e.g. `this-month`, `q1`, `m12`.
    pub fn token(self) -> String {
        match self {
            Self::Quarter(q) => format!("q{q}"),
            Self::Month(m) => format!("m{m}"),
            _ => {
                // camelCase -> kebab-case
                let mut out = String::new();
                for c in self.xlsx_type().chars() {
                    if c.is_ascii_uppercase() {
                        out.push('-');
                        out.push(c.to_ascii_lowercase());
                    } else {
                        out.push(c);
                    }
                }
                out
            }
        }
    }
    pub fn from_token(t: &str) -> Option<Self> {
        let t = t.trim().to_ascii_lowercase();
        for kind in [
            Self::AboveAverage,
            Self::BelowAverage,
            Self::Today,
            Self::Yesterday,
            Self::Tomorrow,
            Self::ThisWeek,
            Self::LastWeek,
            Self::NextWeek,
            Self::ThisMonth,
            Self::LastMonth,
            Self::NextMonth,
            Self::ThisQuarter,
            Self::LastQuarter,
            Self::NextQuarter,
            Self::ThisYear,
            Self::LastYear,
            Self::NextYear,
            Self::YearToDate,
        ] {
            if kind.token() == t {
                return Some(kind);
            }
        }
        if let Some(q) = t.strip_prefix('q').and_then(|v| v.parse::<u8>().ok()) {
            if (1..=4).contains(&q) {
                return Some(Self::Quarter(q));
            }
        }
        if let Some(m) = t.strip_prefix('m').and_then(|v| v.parse::<u8>().ok()) {
            if (1..=12).contains(&m) {
                return Some(Self::Month(m));
            }
        }
        None
    }
    /// True when evaluation needs a reference day / bounds.
    pub fn needs_reference(self) -> bool {
        !matches!(
            self,
            Self::AboveAverage | Self::BelowAverage | Self::Quarter(_) | Self::Month(_)
        )
    }
}

/// One dynamic filter: kind plus the reference day it was
/// anchored to (Excel serial) and/or the `val`/`maxVal`
/// bounds an imported file carried. With a reference day
/// the bounds are recomputed from it; without one the
/// imported bounds are used verbatim and the label says so.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DynamicFilter {
    pub kind: DynamicFilterKind,
    pub reference_serial: Option<i64>,
    pub val: Option<f64>,
    pub max_val: Option<f64>,
}

impl DynamicFilter {
    pub fn new(kind: DynamicFilterKind, reference_serial: Option<i64>) -> Option<Self> {
        if kind.needs_reference() && reference_serial.is_none() {
            return None;
        }
        if let Some(r) = reference_serial {
            if !(1..=2_958_465).contains(&r) {
                return None;
            }
        }
        Some(Self {
            kind,
            reference_serial,
            val: None,
            max_val: None,
        })
    }
    /// Inclusive [lo, hi] Excel-serial day bounds for date
    /// kinds, from the reference day when present, else the
    /// imported bounds. `None` for average/quarter/month
    /// kinds (evaluated directly) or a reference-less date
    /// kind with no imported bounds (matches nothing rather
    /// than guessing today).
    pub fn day_bounds(&self) -> Option<(i64, i64)> {
        use DynamicFilterKind as K;
        let Some(r) = self.reference_serial else {
            return match (self.val, self.max_val) {
                (Some(lo), Some(hi)) if lo.is_finite() && hi.is_finite() && lo <= hi => {
                    Some((lo.floor() as i64, hi.floor() as i64))
                }
                (Some(lo), None) if lo.is_finite() => Some((lo.floor() as i64, lo.floor() as i64)),
                _ => None,
            };
        };
        let (y, m, _d) = excel_serial_ymd(r);
        let month_start = |yy: i64, mm: i64| -> i64 {
            // Normalise month overflow, then serial of the 1st.
            let total = yy * 12 + (mm - 1);
            let (ny, nm) = (total.div_euclid(12), total.rem_euclid(12) + 1);
            excel_date_serial(ny, nm, 1).unwrap_or(1)
        };
        let quarter_start_month = ((m - 1) / 3) * 3 + 1;
        Some(match self.kind {
            K::Today => (r, r),
            K::Yesterday => (r - 1, r - 1),
            K::Tomorrow => (r + 1, r + 1),
            K::ThisWeek | K::LastWeek | K::NextWeek => {
                // Excel weeks run Sunday..Saturday. Serial 1
                // (1900-01-01) was a Monday, so (r-1)%7 is
                // Mon=0..Sun=6; Sunday start is r - ((that+1)%7).
                let sun0 = ((r - 1).rem_euclid(7) + 1) % 7;
                let start = r - sun0
                    + match self.kind {
                        K::LastWeek => -7,
                        K::NextWeek => 7,
                        _ => 0,
                    };
                (start, start + 6)
            }
            K::ThisMonth => (month_start(y, m as i64), month_start(y, m as i64 + 1) - 1),
            K::LastMonth => (month_start(y, m as i64 - 1), month_start(y, m as i64) - 1),
            K::NextMonth => (
                month_start(y, m as i64 + 1),
                month_start(y, m as i64 + 2) - 1,
            ),
            K::ThisQuarter => (
                month_start(y, quarter_start_month as i64),
                month_start(y, quarter_start_month as i64 + 3) - 1,
            ),
            K::LastQuarter => (
                month_start(y, quarter_start_month as i64 - 3),
                month_start(y, quarter_start_month as i64) - 1,
            ),
            K::NextQuarter => (
                month_start(y, quarter_start_month as i64 + 3),
                month_start(y, quarter_start_month as i64 + 6) - 1,
            ),
            K::ThisYear => (month_start(y, 1), month_start(y + 1, 1) - 1),
            K::LastYear => (month_start(y - 1, 1), month_start(y, 1) - 1),
            K::NextYear => (month_start(y + 1, 1), month_start(y + 2, 1) - 1),
            K::YearToDate => (month_start(y, 1), r),
            K::AboveAverage | K::BelowAverage | K::Quarter(_) | K::Month(_) => return None,
        })
    }
    /// Does a cell pass? `column_numbers` is every numeric
    /// value in the filter column (for the live average).
    /// Date kinds accept numeric serials and ISO text dates
    /// (`YYYY-MM-DD...`, how imported dates are stored).
    pub fn matches(&self, value: &CellValue, column_numbers: &[f64]) -> bool {
        use DynamicFilterKind as K;
        match self.kind {
            K::AboveAverage | K::BelowAverage => {
                let CellValue::Number(n) = value else {
                    return false;
                };
                let nums: Vec<f64> = column_numbers
                    .iter()
                    .copied()
                    .filter(|v| v.is_finite())
                    .collect();
                if nums.is_empty() || !n.is_finite() {
                    return false;
                }
                let avg = nums.iter().sum::<f64>() / nums.len() as f64;
                if self.kind == K::AboveAverage {
                    *n > avg
                } else {
                    *n < avg
                }
            }
            K::Quarter(q) | K::Month(q) => {
                let Some(serial) = cell_serial_day(value) else {
                    return false;
                };
                let (_y, m, _d) = excel_serial_ymd(serial);
                if matches!(self.kind, K::Quarter(_)) {
                    (m - 1) / 3 + 1 == q as u32
                } else {
                    m == q as u32
                }
            }
            _ => {
                let (Some((lo, hi)), Some(serial)) = (self.day_bounds(), cell_serial_day(value))
                else {
                    return false;
                };
                (lo..=hi).contains(&serial)
            }
        }
    }
    /// Re-anchor to a new reference day (Leap-19 clock
    /// re-anchor): date kinds get the new reference and any
    /// imported `val`/`maxVal` bounds are dropped so bounds
    /// recompute from the anchor; average/quarter/month kinds
    /// need no anchor and are returned unchanged. `None` for
    /// an out-of-range serial.
    pub fn reanchored(&self, reference_serial: i64) -> Option<Self> {
        if !self.kind.needs_reference() {
            return Some(*self);
        }
        if !(1..=2_958_465).contains(&reference_serial) {
            return None;
        }
        Some(Self {
            kind: self.kind,
            reference_serial: Some(reference_serial),
            val: None,
            max_val: None,
        })
    }
    /// Days between this filter's anchor and `reference_serial`
    /// (positive = anchor is that many days old). `None` when
    /// the kind needs no anchor or has only imported bounds.
    pub fn anchor_age_days(&self, reference_serial: i64) -> Option<i64> {
        self.reference_serial.map(|r| reference_serial - r)
    }
    /// True when a date kind is not anchored to
    /// `reference_serial` (stale anchor, or imported bounds
    /// with no anchor at all): its window no longer means
    /// "today/this month/..." relative to that day.
    pub fn is_stale(&self, reference_serial: i64) -> bool {
        self.kind.needs_reference() && self.reference_serial != Some(reference_serial)
    }
    pub fn label(&self) -> String {
        match self.reference_serial {
            Some(r) => {
                let (y, m, d) = excel_serial_ymd(r);
                format!("dynamic:{}@{y:04}-{m:02}-{d:02}", self.kind.token())
            }
            None if self.kind.needs_reference() => {
                format!("dynamic:{}@imported-bounds", self.kind.token())
            }
            None => format!("dynamic:{}", self.kind.token()),
        }
    }
}

/// Excel serial day of a cell: numeric serials floor to the
/// day; ISO text dates (`YYYY-MM-DD`, optional time suffix)
/// parse to their serial. Anything else is not a date here.
fn cell_serial_day(value: &CellValue) -> Option<i64> {
    match value {
        CellValue::Number(n) if n.is_finite() && *n >= 1.0 => Some(n.floor() as i64),
        CellValue::Text(t) => {
            let t = t.trim();
            let bytes = t.as_bytes();
            if bytes.len() < 10 || bytes[4] != b'-' || bytes[7] != b'-' {
                return None;
            }
            let y: i64 = t.get(0..4)?.parse().ok()?;
            let m: i64 = t.get(5..7)?.parse().ok()?;
            let d: i64 = t.get(8..10)?.parse().ok()?;
            if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
                return None;
            }
            // Reject overflow-normalised dates (2026-02-31):
            // the serial must round-trip to the same y/m/d.
            let serial = excel_date_serial(y, m, d)?;
            (excel_serial_ymd(serial) == (y, m as u32, d as u32)).then_some(serial)
        }
        _ => None,
    }
}

/// Inclusive day bounds for a CF time-period rule anchored
/// at `reference_serial` (Leap-21). Weeks run Sun..Sat like
/// Excel dynamic filters; `last7Days` is anchor-6..=anchor.
/// No anchor (imported rule) or unknown period: `None`, so
/// the rule matches nothing until re-anchored.
pub fn cf_time_period_bounds(period: &str, reference_serial: Option<i64>) -> Option<(i64, i64)> {
    let r = reference_serial?;
    if period == "last7Days" {
        return Some((r - 6, r));
    }
    let kind = DynamicFilterKind::from_xlsx_type(period)?;
    DynamicFilter {
        kind,
        reference_serial: Some(r),
        val: None,
        max_val: None,
    }
    .day_bounds()
}

/// Excel serial day for a Unix timestamp at a stated UTC
/// offset (minutes east). The model still has no clock of
/// its own: the host/UI supplies `unix_secs` and the offset,
/// and the resulting anchor is stored explicitly in the
/// filter label (`dynamic:today@2026-12-18`), never hidden.
/// `None` outside Excel's serial range.
pub fn unix_to_excel_serial(unix_secs: i64, utc_offset_mins: i32) -> Option<i64> {
    let shifted = unix_secs.checked_add(utc_offset_mins as i64 * 60)?;
    let days = shifted.div_euclid(86_400);
    // Unix epoch day 0 = 1970-01-01 = Excel serial 25569.
    let serial = days.checked_add(25_569)?;
    (1..=2_958_465).contains(&serial).then_some(serial)
}

/// Outcome of [`Sheet::reanchor_dynamic_filters`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReanchorReport {
    /// Date-kind filters moved to the new anchor.
    pub changed: usize,
    /// Date-kind filters already anchored to that day.
    pub already_current: usize,
    /// Of `changed`, how many had only imported bounds
    /// (no anchor) before.
    pub from_imported_bounds: usize,
    /// Average/quarter/month filters left untouched.
    pub not_date_kinds: usize,
}

impl ReanchorReport {
    pub fn label(&self) -> String {
        format!(
            "{} dynamic filter(s) re-anchored ({} from imported bounds), {} already current, {} not date-based",
            self.changed, self.from_imported_bounds, self.already_current, self.not_date_kinds
        )
    }
}

/// One filter column: exactly one form at a time, mirroring
/// Excel — checkbox values, custom criteria (Leap-17),
/// top-10, colour, or dynamic (Leap-18). When a non-checkbox
/// form is present it decides and the checkbox fields are
/// ignored.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ColumnFilter {
    /// Allowed display values (case-insensitive exact match).
    pub allowed: Vec<String>,
    pub include_blanks: bool,
    /// Comparison/custom criteria; at most two in Excel, the
    /// model accepts a bounded list joined by AND/OR.
    pub custom: Vec<CustomCriterion>,
    /// Join custom criteria with AND (true) or OR (false).
    pub custom_and: bool,
    pub top: Option<TopFilter>,
    pub colour: Option<ColourFilter>,
    pub dynamic: Option<DynamicFilter>,
}

impl ColumnFilter {
    pub fn values(allowed: Vec<String>, include_blanks: bool) -> Self {
        Self {
            allowed,
            include_blanks,
            custom: Vec::new(),
            custom_and: true,
            top: None,
            colour: None,
            dynamic: None,
        }
    }
    pub fn custom(criteria: Vec<CustomCriterion>, and: bool) -> Self {
        Self {
            allowed: Vec::new(),
            include_blanks: false,
            // Canonical: the join is meaningless for a single
            // criterion (ODS groups it under filter-or, XLSX
            // omits `and`), so round-trips compare equal.
            custom_and: and || criteria.len() <= 1,
            custom: criteria,
            top: None,
            colour: None,
            dynamic: None,
        }
    }
    pub fn top(top: TopFilter) -> Self {
        Self {
            top: Some(top),
            ..Self::default()
        }
    }
    pub fn colour(colour: ColourFilter) -> Self {
        Self {
            colour: Some(colour),
            ..Self::default()
        }
    }
    pub fn dynamic(dynamic: DynamicFilter) -> Self {
        Self {
            dynamic: Some(dynamic),
            ..Self::default()
        }
    }
    /// True for the Leap-18 forms, which need column context
    /// (top/dynamic) or cell format (colour) to evaluate.
    pub fn needs_context(&self) -> bool {
        self.top.is_some() || self.colour.is_some() || self.dynamic.is_some()
    }
    pub fn is_custom(&self) -> bool {
        !self.custom.is_empty()
    }
    /// Does a cell pass this column? `display` is the
    /// formatted text (checkbox form), `value` the typed
    /// value (custom form, so numbers compare numerically).
    pub fn matches(&self, display: &str, value: &CellValue) -> bool {
        if self.needs_context() {
            // Top/colour/dynamic need the column/format; the
            // sheet evaluates them in `row_hidden`. Refusing
            // here (hide) would silently empty the grid if a
            // caller used the context-free path, so pass and
            // let the contextual path decide.
            return true;
        }
        if self.is_custom() {
            if self.custom_and {
                self.custom.iter().all(|c| c.matches(value))
            } else {
                self.custom.iter().any(|c| c.matches(value))
            }
        } else if display.is_empty() {
            self.include_blanks
        } else {
            self.allowed.iter().any(|a| a.eq_ignore_ascii_case(display))
        }
    }
    /// Prompt spelling of the whole column criterion:
    /// `>10 and <20`, `contains:foo`, or `North,South,(blanks)`.
    pub fn label(&self) -> String {
        if let Some(top) = &self.top {
            return top.label();
        }
        if let Some(colour) = &self.colour {
            return colour.label();
        }
        if let Some(dynamic) = &self.dynamic {
            return dynamic.label();
        }
        if self.is_custom() {
            let joiner = if self.custom_and { " and " } else { " or " };
            self.custom
                .iter()
                .map(|c| c.label())
                .collect::<Vec<_>>()
                .join(joiner)
        } else {
            let mut parts = self.allowed.clone();
            if self.include_blanks {
                parts.push("(blanks)".into());
            }
            parts.join(",")
        }
    }
    /// Parse the prompt spelling back. Empty text is `None`
    /// (clear the column). Comparison forms: `>100`, `>=`,
    /// `<`, `<=`, `<>x`, `=x`, two joined by ` and `/` or `;
    /// text forms `contains:`, `notcontains:`, `begins:`,
    /// `ends:`; anything else is a comma-separated checkbox
    /// value list with an optional `(blanks)` token.
    pub fn parse(text: &str) -> Option<Self> {
        Self::parse_at(text, None)
    }
    /// Parse with a host-supplied clock anchor (Leap-19):
    /// `dynamic:today` without `@date` anchors to
    /// `reference_serial` when given; without one it is
    /// still refused rather than guessing today. An explicit
    /// `@date` always wins over the supplied anchor.
    pub fn parse_at(text: &str, reference_serial: Option<i64>) -> Option<Self> {
        let text = text.trim();
        if text.is_empty() {
            return None;
        }
        // Leap-18 forms: top:10, bottom:10%, colour:FF0000,
        // colour:none, fontcolour:0000FF, above-average,
        // dynamic:today@2026-12-18, dynamic:q1.
        {
            let lower = text.to_ascii_lowercase();
            for (prefix, bottom) in [("top:", false), ("bottom:", true)] {
                if let Some(rest) = lower.strip_prefix(prefix) {
                    let (num, percent) = match rest.strip_suffix('%') {
                        Some(n) => (n, true),
                        None => (rest, false),
                    };
                    let count: u32 = num.trim().parse().ok()?;
                    return TopFilter::new(count, percent, bottom).map(Self::top);
                }
            }
            for (prefix, font) in [
                ("fontcolour:", true),
                ("fontcolor:", true),
                ("colour:", false),
                ("color:", false),
            ] {
                if let Some(rest) = lower.strip_prefix(prefix) {
                    let rest = rest.trim().trim_start_matches('#');
                    let colour = if rest == "none" {
                        None
                    } else {
                        if rest.len() != 6 || !rest.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return None;
                        }
                        Some(u32::from_str_radix(rest, 16).ok()?)
                    };
                    return Some(Self::colour(ColourFilter { colour, font }));
                }
            }
            if let Some(rest) = lower.strip_prefix("dynamic:") {
                let (kind_text, reference) = match rest.split_once('@') {
                    Some((k, date)) => {
                        let serial = cell_serial_day(&CellValue::Text(date.trim().to_string()))?;
                        (k, Some(serial))
                    }
                    None => (rest, reference_serial),
                };
                let kind = DynamicFilterKind::from_token(kind_text)?;
                // Average/quarter/month kinds take no anchor
                // even when the host supplied one.
                let reference = if kind.needs_reference() {
                    reference
                } else {
                    None
                };
                return DynamicFilter::new(kind, reference).map(Self::dynamic);
            }
            if matches!(lower.as_str(), "above-average" | "below-average") {
                let kind = DynamicFilterKind::from_token(&lower)?;
                return DynamicFilter::new(kind, None).map(Self::dynamic);
            }
        }
        for (joiner, and) in [(" and ", true), (" or ", false)] {
            if let Some((a, b)) = text.split_once(joiner) {
                let (Some(a), Some(b)) = (
                    Self::parse_at(a, reference_serial),
                    Self::parse_at(b, reference_serial),
                ) else {
                    return None;
                };
                if a.is_custom() && b.is_custom() {
                    let mut custom = a.custom;
                    custom.extend(b.custom);
                    if custom.len() <= 8 {
                        return Some(Self::custom(custom, and));
                    }
                }
                return None;
            }
        }
        for (prefix, op) in [
            ("contains:", FilterOp::Contains),
            ("notcontains:", FilterOp::NotContains),
            ("begins:", FilterOp::BeginsWith),
            ("ends:", FilterOp::EndsWith),
            (">=", FilterOp::GreaterOrEqual),
            ("<=", FilterOp::LessOrEqual),
            ("<>", FilterOp::NotEqual),
            (">", FilterOp::GreaterThan),
            ("<", FilterOp::LessThan),
            ("=", FilterOp::Equal),
        ] {
            if let Some(rest) = text.strip_prefix(prefix) {
                let value = rest.trim();
                if value.is_empty() {
                    return None;
                }
                return Some(Self::custom(vec![CustomCriterion::new(op, value)], true));
            }
        }
        let mut allowed = Vec::new();
        let mut blanks = false;
        for part in text.split(',') {
            let part = part.trim();
            if part.eq_ignore_ascii_case("(blanks)") {
                blanks = true;
            } else if !part.is_empty() && allowed.len() < 10_000 {
                allowed.push(part.to_string());
            }
        }
        Some(Self::values(allowed, blanks))
    }
}

/// AutoFilter over a header row plus data rows (Leap-16,
/// custom criteria Leap-17, top-10/colour/dynamic
/// Leap-18). A row is hidden when any criterion column
/// rejects it. The header row itself is never hidden.
#[derive(Clone, Debug, PartialEq)]
pub struct AutoFilter {
    pub lo: CellAddr,
    pub hi: CellAddr,
    pub criteria: BTreeMap<u32, ColumnFilter>,
}

impl AutoFilter {
    pub fn reference(&self) -> String {
        format!("{}:{}", self.lo.name(), self.hi.name())
    }
}

/// Conditional-formatting differential style (Leap-20): only
/// the properties a rule actually sets; `None` leaves the
/// cell's own format (or a lower-priority rule) in place.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CfStyle {
    pub fill: Option<u32>,
    pub ink: Option<u32>,
    pub bold: Option<bool>,
    pub italic: Option<bool>,
}

impl CfStyle {
    pub fn is_empty(&self) -> bool {
        self.fill.is_none() && self.ink.is_none() && self.bold.is_none() && self.italic.is_none()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CfOp {
    Equal,
    NotEqual,
    GreaterThan,
    GreaterEqual,
    LessThan,
    LessEqual,
    Between,
    NotBetween,
}

impl CfOp {
    pub fn token(self) -> &'static str {
        match self {
            Self::Equal => "equal",
            Self::NotEqual => "notEqual",
            Self::GreaterThan => "greaterThan",
            Self::GreaterEqual => "greaterThanOrEqual",
            Self::LessThan => "lessThan",
            Self::LessEqual => "lessThanOrEqual",
            Self::Between => "between",
            Self::NotBetween => "notBetween",
        }
    }
    pub fn from_token(text: &str) -> Option<Self> {
        Some(match text {
            "equal" => Self::Equal,
            "notEqual" => Self::NotEqual,
            "greaterThan" => Self::GreaterThan,
            "greaterThanOrEqual" => Self::GreaterEqual,
            "lessThan" => Self::LessThan,
            "lessThanOrEqual" => Self::LessEqual,
            "between" => Self::Between,
            "notBetween" => Self::NotBetween,
            _ => return None,
        })
    }
    fn test(self, value: f64, a: f64, b: Option<f64>) -> bool {
        match self {
            Self::Equal => value == a,
            Self::NotEqual => value != a,
            Self::GreaterThan => value > a,
            Self::GreaterEqual => value >= a,
            Self::LessThan => value < a,
            Self::LessEqual => value <= a,
            Self::Between => b.is_some_and(|b| value >= a.min(b) && value <= a.max(b)),
            Self::NotBetween => b.is_some_and(|b| value < a.min(b) || value > a.max(b)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CfTextOp {
    Contains,
    NotContains,
    BeginsWith,
    EndsWith,
    Equal,
}

impl CfTextOp {
    pub fn token(self) -> &'static str {
        match self {
            Self::Contains => "containsText",
            Self::NotContains => "notContainsText",
            Self::BeginsWith => "beginsWith",
            Self::EndsWith => "endsWith",
            Self::Equal => "equalText",
        }
    }
    pub fn from_token(text: &str) -> Option<Self> {
        Some(match text {
            "containsText" => Self::Contains,
            "notContainsText" => Self::NotContains,
            "beginsWith" => Self::BeginsWith,
            "endsWith" => Self::EndsWith,
            "equalText" => Self::Equal,
            _ => return None,
        })
    }
    fn test(self, value: &str, needle: &str) -> bool {
        let (v, n) = (value.to_lowercase(), needle.to_lowercase());
        match self {
            Self::Contains => v.contains(&n),
            Self::NotContains => !v.contains(&n),
            Self::BeginsWith => v.starts_with(&n),
            Self::EndsWith => v.ends_with(&n),
            Self::Equal => v == n,
        }
    }
}

/// CFVO threshold (Leap-21 colour scales / data bars / icon
/// sets): Excel's `<cfvo type=... val=.../>`. `value` is the
/// number/percent/percentile text or formula text; `min`/`max`
/// carry none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CfThresholdKind {
    Min,
    Max,
    Num,
    Percent,
    Percentile,
    Formula,
}

impl CfThresholdKind {
    pub fn token(self) -> &'static str {
        match self {
            Self::Min => "min",
            Self::Max => "max",
            Self::Num => "num",
            Self::Percent => "percent",
            Self::Percentile => "percentile",
            Self::Formula => "formula",
        }
    }
    pub fn from_token(text: &str) -> Option<Self> {
        Some(match text {
            "min" => Self::Min,
            "max" => Self::Max,
            "num" => Self::Num,
            "percent" => Self::Percent,
            "percentile" => Self::Percentile,
            "formula" => Self::Formula,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CfThreshold {
    pub kind: CfThresholdKind,
    pub value: Option<String>,
}

impl CfThreshold {
    pub fn min() -> Self {
        Self {
            kind: CfThresholdKind::Min,
            value: None,
        }
    }
    pub fn max() -> Self {
        Self {
            kind: CfThresholdKind::Max,
            value: None,
        }
    }
    pub fn num(v: f64) -> Self {
        Self {
            kind: CfThresholdKind::Num,
            value: Some(format_number(v)),
        }
    }
    pub fn percent(v: f64) -> Self {
        Self {
            kind: CfThresholdKind::Percent,
            value: Some(format_number(v)),
        }
    }
    pub fn percentile(v: f64) -> Self {
        Self {
            kind: CfThresholdKind::Percentile,
            value: Some(format_number(v)),
        }
    }
    pub fn is_valid(&self) -> bool {
        match self.kind {
            CfThresholdKind::Min | CfThresholdKind::Max => self.value.is_none(),
            CfThresholdKind::Formula => self
                .value
                .as_ref()
                .is_some_and(|v| !v.is_empty() && v.len() <= 1_024),
            CfThresholdKind::Percent | CfThresholdKind::Percentile => self
                .value
                .as_ref()
                .and_then(|v| v.parse::<f64>().ok())
                .is_some_and(|v| v.is_finite() && (0.0..=100.0).contains(&v)),
            CfThresholdKind::Num => self
                .value
                .as_ref()
                .and_then(|v| v.parse::<f64>().ok())
                .is_some_and(|v| v.is_finite()),
        }
    }
    /// Own-format token: `min`, `num:5`, `percent:50`, ...
    pub fn encode(&self) -> String {
        match &self.value {
            Some(v) => format!("{}:{v}", self.kind.token()),
            None => self.kind.token().to_string(),
        }
    }
    pub fn decode(text: &str) -> Option<Self> {
        let (kind, value) = match text.split_once(':') {
            Some((k, v)) => (CfThresholdKind::from_token(k)?, Some(v.to_string())),
            None => (CfThresholdKind::from_token(text)?, None),
        };
        let t = Self { kind, value };
        t.is_valid().then_some(t)
    }
    pub fn label(&self) -> String {
        self.encode()
    }
}

/// Excel icon-set names this model carries (Leap-21).
pub const CF_ICON_SETS: &[&str] = &[
    "3Arrows",
    "3ArrowsGray",
    "3Flags",
    "3TrafficLights1",
    "3TrafficLights2",
    "3Signs",
    "3Symbols",
    "3Symbols2",
    "4Arrows",
    "4ArrowsGray",
    "4RedToBlack",
    "4Rating",
    "4TrafficLights",
    "5Arrows",
    "5ArrowsGray",
    "5Rating",
    "5Quarters",
];

/// Icon count of a set name, `None` for an unknown set.
pub fn cf_icon_count(set: &str) -> Option<usize> {
    CF_ICON_SETS
        .contains(&set)
        .then(|| set.as_bytes()[0] as usize - b'0' as usize)
}

/// Excel `timePeriod` values (Leap-21).
pub const CF_TIME_PERIODS: &[&str] = &[
    "today",
    "yesterday",
    "tomorrow",
    "last7Days",
    "thisWeek",
    "lastWeek",
    "nextWeek",
    "thisMonth",
    "lastMonth",
    "nextMonth",
];

/// Non-format visual a cell renders with from visual CF
/// rules (Leap-21): a data bar (fraction 0..=1, colour,
/// show the value text) and/or an icon (set, index from the
/// lowest bucket, bucket count, show value).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CfVisual {
    pub bar: Option<(f64, u32, bool)>,
    pub icon: Option<(String, usize, usize, bool)>,
}

impl CfVisual {
    pub fn is_empty(&self) -> bool {
        self.bar.is_none() && self.icon.is_none()
    }
    pub fn label(&self) -> String {
        let mut parts = Vec::new();
        if let Some((fraction, colour, _)) = self.bar {
            parts.push(format!("data bar {:.0}% #{colour:06x}", fraction * 100.0));
        }
        if let Some((set, index, count, _)) = &self.icon {
            parts.push(format!("icon {set} {}/{}", index + 1, count));
        }
        parts.join(", ")
    }
}

/// What a conditional-formatting rule tests (Leap-20).
/// `CellIs` operands are formula text (`100`, `$B$1`,
/// `AVERAGE($A$1:$A$9)`), evaluated per cell like Excel.
/// `Formula` is relative to the rule range's top-left cell:
/// relative refs shift per cell, `$`-anchored axes stay.
#[derive(Clone, Debug, PartialEq)]
pub enum CfKind {
    CellIs {
        op: CfOp,
        value: String,
        value2: Option<String>,
    },
    Text {
        op: CfTextOp,
        text: String,
    },
    Duplicate {
        unique: bool,
    },
    Top {
        count: u32,
        percent: bool,
        bottom: bool,
    },
    AboveAverage {
        below: bool,
        equal: bool,
    },
    Formula(String),
    /// 2- or 3-stop colour scale (Leap-21): the cell fill is
    /// interpolated between stop colours by resolved
    /// threshold position.
    ColorScale {
        stops: Vec<(CfThreshold, u32)>,
    },
    /// Data bar (Leap-21): bar length is the value's position
    /// between the resolved min/max thresholds, clamped.
    DataBar {
        min: CfThreshold,
        max: CfThreshold,
        colour: u32,
        show_value: bool,
    },
    /// Icon set (Leap-21): bucket index from resolved
    /// thresholds (one per icon, Excel cfvo order).
    IconSet {
        set: String,
        thresholds: Vec<CfThreshold>,
        reverse: bool,
        show_value: bool,
    },
    /// Date-period rule (Leap-21). The model has no clock:
    /// `reference_serial` is the explicit anchor day (prompt
    /// `@date`, UI today, or re-anchor); an imported rule
    /// without one matches nothing until re-anchored, never
    /// guessing today.
    TimePeriod {
        period: String,
        reference_serial: Option<i64>,
    },
}

/// One conditional-formatting rule over an inclusive range.
/// Rules are priority-ordered in [`Sheet::cf_rules`]: earlier
/// wins per property, later rules still contribute properties
/// the earlier ones did not set, and `stop_if_true` ends the
/// cascade for a cell it matches (Excel semantics).
#[derive(Clone, Debug, PartialEq)]
pub struct CfRule {
    pub lo: CellAddr,
    pub hi: CellAddr,
    pub kind: CfKind,
    pub style: CfStyle,
    pub stop_if_true: bool,
}

pub const MAX_CF_RULES: usize = 256;
pub const MAX_CF_RANGE_CELLS: u64 = 1_000_000;

impl CfRule {
    pub fn reference(&self) -> String {
        if self.lo == self.hi {
            self.lo.name()
        } else {
            format!("{}:{}", self.lo.name(), self.hi.name())
        }
    }
    pub fn contains(&self, addr: CellAddr) -> bool {
        addr.col >= self.lo.col
            && addr.col <= self.hi.col
            && addr.row >= self.lo.row
            && addr.row <= self.hi.row
    }
    pub fn label(&self) -> String {
        let what = match &self.kind {
            CfKind::CellIs { op, value, value2 } => match value2 {
                Some(v2) => format!("{} {value} and {v2}", op.token()),
                None => format!("{} {value}", op.token()),
            },
            CfKind::Text { op, text } => format!("{} {text:?}", op.token()),
            CfKind::Duplicate { unique } => {
                if *unique {
                    "unique values".into()
                } else {
                    "duplicate values".into()
                }
            }
            CfKind::Top {
                count,
                percent,
                bottom,
            } => format!(
                "{} {count}{}",
                if *bottom { "bottom" } else { "top" },
                if *percent { "%" } else { "" }
            ),
            CfKind::AboveAverage { below, equal } => format!(
                "{}{} average",
                if *below { "below" } else { "above" },
                if *equal { " or equal" } else { "" }
            ),
            CfKind::Formula(expr) => format!("formula {expr}"),
            CfKind::ColorScale { stops } => format!(
                "colour scale {}",
                stops
                    .iter()
                    .map(|(t, c)| format!("{} #{c:06x}", t.label()))
                    .collect::<Vec<_>>()
                    .join(" - ")
            ),
            CfKind::DataBar {
                min,
                max,
                colour,
                show_value,
            } => format!(
                "data bar {}..{} #{colour:06x}{}",
                min.label(),
                max.label(),
                if *show_value { "" } else { " (value hidden)" }
            ),
            CfKind::IconSet {
                set,
                reverse,
                show_value,
                ..
            } => format!(
                "icon set {set}{}{}",
                if *reverse { " reversed" } else { "" },
                if *show_value { "" } else { " (value hidden)" }
            ),
            CfKind::TimePeriod {
                period,
                reference_serial,
            } => match reference_serial {
                Some(r) => {
                    let (y, m, d) = excel_serial_ymd(*r);
                    format!("time period {period} anchored {y:04}-{m:02}-{d:02}")
                }
                None => format!("time period {period} (no anchor; re-anchor to evaluate)"),
            },
        };
        format!("{}: {what}", self.reference())
    }

    pub fn parse(text: &str, lo: CellAddr, hi: CellAddr) -> Option<Self> {
        Self::parse_at(text, lo, hi, None)
    }

    /// Prompt spelling (Data > Conditional): `>100`,
    /// `between 10 20`, `contains:foo`, `begins:`, `ends:`,
    /// `duplicate`, `unique`, `top:10`, `bottom:10%`,
    /// `above-average`, `below-average`, `formula:$B2>100`,
    /// each optionally followed by style tokens
    /// `fill:FFC7CE ink:9C0006 bold italic stop`. No style
    /// token means the default light-amber highlight.
    /// [`Self::parse`] with a host clock anchor for bare
    /// `time:today` (Leap-21; explicit `@YYYY-MM-DD` wins,
    /// no anchor refuses rather than guessing).
    pub fn parse_at(
        text: &str,
        lo: CellAddr,
        hi: CellAddr,
        reference_serial: Option<i64>,
    ) -> Option<Self> {
        let mut style = CfStyle::default();
        let mut stop_if_true = false;
        let mut reverse = false;
        let mut hide_value = false;
        let mut words: Vec<&str> = Vec::new();
        for word in text.split_whitespace() {
            if let Some(hex) = word.strip_prefix("fill:") {
                style.fill = Some(u32::from_str_radix(hex, 16).ok()? & 0xFF_FFFF);
            } else if let Some(hex) = word.strip_prefix("ink:") {
                style.ink = Some(u32::from_str_radix(hex, 16).ok()? & 0xFF_FFFF);
            } else if word == "bold" {
                style.bold = Some(true);
            } else if word == "italic" {
                style.italic = Some(true);
            } else if word == "stop" {
                stop_if_true = true;
            } else if word == "reverse" {
                reverse = true;
            } else if word == "hidevalue" {
                hide_value = true;
            } else {
                words.push(word);
            }
        }
        let first = *words.first()?;
        let visual =
            first.starts_with("scale:") || first.starts_with("bar:") || first.starts_with("icons:");
        if style.is_empty() && !visual {
            style.fill = Some(0xFF_E6_99);
            style.ink = Some(0x7F_60_03);
        }
        let kind = if let Some(rest) = first.strip_prefix("scale:") {
            // scale:F8696B-63BE7B or scale:F8696B-FFEB84-63BE7B
            let colours: Vec<u32> = rest
                .split('-')
                .map(|h| {
                    (h.len() == 6)
                        .then(|| u32::from_str_radix(h, 16).ok())
                        .flatten()
                })
                .collect::<Option<Vec<_>>>()?;
            let stops = match colours.as_slice() {
                [lo_c, hi_c] => vec![(CfThreshold::min(), *lo_c), (CfThreshold::max(), *hi_c)],
                [lo_c, mid_c, hi_c] => vec![
                    (CfThreshold::min(), *lo_c),
                    (CfThreshold::percentile(50.0), *mid_c),
                    (CfThreshold::max(), *hi_c),
                ],
                _ => return None,
            };
            CfKind::ColorScale { stops }
        } else if let Some(rest) = first.strip_prefix("bar:") {
            let colour = (rest.len() == 6)
                .then(|| u32::from_str_radix(rest, 16).ok())
                .flatten()?;
            CfKind::DataBar {
                min: CfThreshold::min(),
                max: CfThreshold::max(),
                colour,
                show_value: !hide_value,
            }
        } else if let Some(rest) = first.strip_prefix("icons:") {
            let set = match rest.to_ascii_lowercase().as_str() {
                "3arrows" => "3Arrows",
                "3flags" => "3Flags",
                "3traffic" | "3trafficlights" => "3TrafficLights1",
                "3symbols" => "3Symbols",
                "4arrows" => "4Arrows",
                "4rating" => "4Rating",
                "4traffic" | "4trafficlights" => "4TrafficLights",
                "5arrows" => "5Arrows",
                "5rating" => "5Rating",
                "5quarters" => "5Quarters",
                _ => CF_ICON_SETS.iter().copied().find(|name| *name == rest)?,
            };
            let count = cf_icon_count(set)?;
            let thresholds = (0..count)
                .map(|i| CfThreshold::percent(i as f64 * 100.0 / count as f64))
                .collect();
            CfKind::IconSet {
                set: set.to_string(),
                thresholds,
                reverse,
                show_value: !hide_value,
            }
        } else if let Some(rest) = first.strip_prefix("time:") {
            let (name, anchor) = match rest.split_once('@') {
                Some((name, date)) => {
                    let serial = cell_serial_day(&CellValue::Text(date.to_string()))?;
                    (name, Some(serial))
                }
                None => (rest, reference_serial),
            };
            let period = match name.to_ascii_lowercase().as_str() {
                "today" => "today",
                "yesterday" => "yesterday",
                "tomorrow" => "tomorrow",
                "last7days" | "last-7-days" => "last7Days",
                "thisweek" | "this-week" => "thisWeek",
                "lastweek" | "last-week" => "lastWeek",
                "nextweek" | "next-week" => "nextWeek",
                "thismonth" | "this-month" => "thisMonth",
                "lastmonth" | "last-month" => "lastMonth",
                "nextmonth" | "next-month" => "nextMonth",
                _ => return None,
            };
            CfKind::TimePeriod {
                period: period.to_string(),
                reference_serial: Some(anchor?),
            }
        } else if let Some(rest) = first.strip_prefix("contains:") {
            CfKind::Text {
                op: CfTextOp::Contains,
                text: rest.to_string(),
            }
        } else if let Some(rest) = first.strip_prefix("notcontains:") {
            CfKind::Text {
                op: CfTextOp::NotContains,
                text: rest.to_string(),
            }
        } else if let Some(rest) = first.strip_prefix("begins:") {
            CfKind::Text {
                op: CfTextOp::BeginsWith,
                text: rest.to_string(),
            }
        } else if let Some(rest) = first.strip_prefix("ends:") {
            CfKind::Text {
                op: CfTextOp::EndsWith,
                text: rest.to_string(),
            }
        } else if let Some(rest) = first.strip_prefix("formula:") {
            if rest.is_empty() {
                return None;
            }
            // The rest of the prompt is the formula (style
            // tokens were already lifted out above).
            let expr = std::iter::once(rest)
                .chain(words[1..].iter().copied())
                .collect::<Vec<_>>()
                .join(" ");
            CfKind::Formula(expr)
        } else if first == "duplicate" {
            CfKind::Duplicate { unique: false }
        } else if first == "unique" {
            CfKind::Duplicate { unique: true }
        } else if first == "above-average" {
            CfKind::AboveAverage {
                below: false,
                equal: false,
            }
        } else if first == "below-average" {
            CfKind::AboveAverage {
                below: true,
                equal: false,
            }
        } else if first == "above-equal-average" {
            CfKind::AboveAverage {
                below: false,
                equal: true,
            }
        } else if first == "below-equal-average" {
            CfKind::AboveAverage {
                below: true,
                equal: true,
            }
        } else if let Some(rest) = first
            .strip_prefix("top:")
            .or_else(|| first.strip_prefix("bottom:"))
        {
            let bottom = first.starts_with("bottom:");
            let (count, percent) = match rest.strip_suffix('%') {
                Some(n) => (n.parse::<u32>().ok()?, true),
                None => (rest.parse::<u32>().ok()?, false),
            };
            TopFilter::new(count, percent, bottom)?;
            CfKind::Top {
                count,
                percent,
                bottom,
            }
        } else if first == "between" || first == "notbetween" {
            CfKind::CellIs {
                op: if first == "between" {
                    CfOp::Between
                } else {
                    CfOp::NotBetween
                },
                value: words.get(1)?.to_string(),
                value2: Some(words.get(2)?.to_string()),
            }
        } else {
            // Comparison form: >100, >=$B$1, =done, <>0 ...
            let (op, operand) = [
                (">=", CfOp::GreaterEqual),
                ("<=", CfOp::LessEqual),
                ("<>", CfOp::NotEqual),
                (">", CfOp::GreaterThan),
                ("<", CfOp::LessThan),
                ("=", CfOp::Equal),
            ]
            .iter()
            .find_map(|(prefix, op)| first.strip_prefix(prefix).map(|rest| (*op, rest)))?;
            if operand.is_empty() {
                return None;
            }
            CfKind::CellIs {
                op,
                value: operand.to_string(),
                value2: None,
            }
        };
        Some(Self {
            lo: CellAddr::new(lo.col.min(hi.col), lo.row.min(hi.row)),
            hi: CellAddr::new(lo.col.max(hi.col), lo.row.max(hi.row)),
            kind,
            style,
            stop_if_true,
        })
    }
}

// ---------------- data validation (Leap-22) ----------------

/// What happens when an entered value breaks a validation
/// rule (Excel error alert styles).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DvErrorStyle {
    /// Reject the entry.
    #[default]
    Stop,
    /// Accept, but warn (the UI surfaces the message).
    Warning,
    /// Accept with an informational note.
    Information,
}

impl DvErrorStyle {
    pub fn token(self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::Warning => "warning",
            Self::Information => "information",
        }
    }
    pub fn from_token(text: &str) -> Option<Self> {
        match text {
            "stop" => Some(Self::Stop),
            "warning" => Some(Self::Warning),
            "information" => Some(Self::Information),
            _ => None,
        }
    }
}

/// One validation condition. Operands are formula text
/// evaluated relative to the rule's top-left, exactly like
/// conditional-formatting operands (`$` axes stay fixed).
#[derive(Clone, Debug, PartialEq)]
pub enum DvKind {
    Whole {
        op: CfOp,
        formula1: String,
        formula2: Option<String>,
    },
    Decimal {
        op: CfOp,
        formula1: String,
        formula2: Option<String>,
    },
    /// Date serial comparison; ISO date text in a cell counts
    /// as its serial (the sheet has no date cell type).
    Date {
        op: CfOp,
        formula1: String,
        formula2: Option<String>,
    },
    /// Time-of-day fraction comparison (`0.5` = noon);
    /// `HH:MM` text in a cell counts as its fraction.
    Time {
        op: CfOp,
        formula1: String,
        formula2: Option<String>,
    },
    TextLength {
        op: CfOp,
        formula1: String,
        formula2: Option<String>,
    },
    /// Fixed choice list (Excel's `"Red,Green,Blue"`).
    List { items: Vec<String> },
    /// Choices read live from a range on this sheet.
    ListRange { lo: CellAddr, hi: CellAddr },
    /// Custom formula that must evaluate truthy for the cell
    /// (relative refs shift per cell, as in Excel).
    Custom { formula: String },
}

impl DvKind {
    pub fn type_token(&self) -> &'static str {
        match self {
            Self::Whole { .. } => "whole",
            Self::Decimal { .. } => "decimal",
            Self::Date { .. } => "date",
            Self::Time { .. } => "time",
            Self::TextLength { .. } => "textLength",
            Self::List { .. } | Self::ListRange { .. } => "list",
            Self::Custom { .. } => "custom",
        }
    }
    fn label(&self) -> String {
        let cmp = |what: &str, op: CfOp, f1: &str, f2: &Option<String>| match f2 {
            Some(f2) => format!("{what} {} {f1} and {f2}", op.token()),
            None => format!("{what} {} {f1}", op.token()),
        };
        match self {
            Self::Whole {
                op,
                formula1,
                formula2,
            } => cmp("whole number", *op, formula1, formula2),
            Self::Decimal {
                op,
                formula1,
                formula2,
            } => cmp("decimal", *op, formula1, formula2),
            Self::Date {
                op,
                formula1,
                formula2,
            } => cmp("date", *op, formula1, formula2),
            Self::Time {
                op,
                formula1,
                formula2,
            } => cmp("time", *op, formula1, formula2),
            Self::TextLength {
                op,
                formula1,
                formula2,
            } => cmp("text length", *op, formula1, formula2),
            Self::List { items } => format!("one of {}", items.join(", ")),
            Self::ListRange { lo, hi } => {
                format!("one of {}:{}", lo.name(), hi.name())
            }
            Self::Custom { formula } => format!("custom {formula}"),
        }
    }
}

/// One data-validation rule over an inclusive range.
#[derive(Clone, Debug, PartialEq)]
pub struct DvRule {
    pub lo: CellAddr,
    pub hi: CellAddr,
    pub kind: DvKind,
    /// Blank cells pass (Excel default).
    pub allow_blank: bool,
    /// Show the in-cell dropdown for list rules. (OOXML stores
    /// this inverted as `showDropDown`; the model keeps the
    /// honest polarity and export/import flip it.)
    pub show_dropdown: bool,
    pub error_style: DvErrorStyle,
    pub show_error: bool,
    pub error_title: String,
    pub error_message: String,
    pub show_prompt: bool,
    pub prompt_title: String,
    pub prompt_message: String,
}

pub const MAX_DV_RULES: usize = 256;
pub const MAX_DV_LIST_ITEMS: usize = 1_000;

impl Default for DvRule {
    fn default() -> Self {
        Self {
            lo: CellAddr::new(0, 0),
            hi: CellAddr::new(0, 0),
            kind: DvKind::Decimal {
                op: CfOp::GreaterEqual,
                formula1: "0".into(),
                formula2: None,
            },
            allow_blank: true,
            show_dropdown: true,
            error_style: DvErrorStyle::Stop,
            show_error: true,
            error_title: String::new(),
            error_message: String::new(),
            show_prompt: false,
            prompt_title: String::new(),
            prompt_message: String::new(),
        }
    }
}

impl DvRule {
    pub fn reference(&self) -> String {
        if self.lo == self.hi {
            self.lo.name()
        } else {
            format!("{}:{}", self.lo.name(), self.hi.name())
        }
    }
    pub fn contains(&self, addr: CellAddr) -> bool {
        addr.col >= self.lo.col
            && addr.col <= self.hi.col
            && addr.row >= self.lo.row
            && addr.row <= self.hi.row
    }
    pub fn label(&self) -> String {
        format!("{}: {}", self.reference(), self.kind.label())
    }
    /// Message shown when a value breaks this rule: the
    /// author's error text when set, else the rule label.
    pub fn violation_message(&self) -> String {
        if !self.error_message.is_empty() {
            self.error_message.clone()
        } else if !self.error_title.is_empty() {
            self.error_title.clone()
        } else {
            format!("value must be {}", self.kind.label())
        }
    }
    fn shape_ok(&self) -> bool {
        let text_ok = |t: &str| t.len() <= 1_024;
        if !text_ok(&self.error_title)
            || !text_ok(&self.error_message)
            || !text_ok(&self.prompt_title)
            || !text_ok(&self.prompt_message)
        {
            return false;
        }
        let operand_ok = |f1: &String, f2: &Option<String>, op: CfOp| {
            !f1.is_empty()
                && f1.len() <= 1_024
                && match (op, f2) {
                    (CfOp::Between | CfOp::NotBetween, Some(f2)) => {
                        !f2.is_empty() && f2.len() <= 1_024
                    }
                    (CfOp::Between | CfOp::NotBetween, None) => false,
                    _ => true,
                }
        };
        match &self.kind {
            DvKind::Whole {
                op,
                formula1,
                formula2,
            }
            | DvKind::Decimal {
                op,
                formula1,
                formula2,
            }
            | DvKind::Date {
                op,
                formula1,
                formula2,
            }
            | DvKind::Time {
                op,
                formula1,
                formula2,
            }
            | DvKind::TextLength {
                op,
                formula1,
                formula2,
            } => operand_ok(formula1, formula2, *op),
            DvKind::List { items } => {
                !items.is_empty()
                    && items.len() <= MAX_DV_LIST_ITEMS
                    && items.iter().all(|i| !i.is_empty() && i.len() <= 255)
            }
            DvKind::ListRange { lo, hi } => {
                u64::from(hi.col.abs_diff(lo.col) + 1) * u64::from(hi.row.abs_diff(lo.row) + 1)
                    <= MAX_CF_RANGE_CELLS
            }
            DvKind::Custom { formula } => !formula.is_empty() && formula.len() <= 4_096,
        }
    }

    /// Prompt spelling (Data > Validate):
    /// `whole between 1 10`, `decimal >0`, `decimal >=$B$1`,
    /// `list:Red,Green,Blue`, `list:$F$1:$F$3`,
    /// `date >=2026-01-01`, `time between 0.25 0.75`,
    /// `textlen <=20`, `custom:$A1>0`, with option tokens
    /// `no-blank`, `warn`, `info`, `no-dropdown`,
    /// `msg:<text-without-spaces>`.
    pub fn parse(text: &str, lo: CellAddr, hi: CellAddr) -> Option<Self> {
        let mut rule = Self {
            lo: CellAddr::new(lo.col.min(hi.col), lo.row.min(hi.row)),
            hi: CellAddr::new(lo.col.max(hi.col), lo.row.max(hi.row)),
            ..Self::default()
        };
        let mut words: Vec<&str> = Vec::new();
        for word in text.split_whitespace() {
            match word {
                "no-blank" => rule.allow_blank = false,
                "blank" => rule.allow_blank = true,
                "warn" => rule.error_style = DvErrorStyle::Warning,
                "info" => rule.error_style = DvErrorStyle::Information,
                "stop" => rule.error_style = DvErrorStyle::Stop,
                "no-dropdown" => rule.show_dropdown = false,
                _ => {
                    if let Some(msg) = word.strip_prefix("msg:") {
                        rule.error_message = msg.replace('_', " ");
                    } else {
                        words.push(word);
                    }
                }
            }
        }
        let first = *words.first()?;
        let comparison = |words: &[&str]| -> Option<(CfOp, String, Option<String>)> {
            // `between a b` / `notbetween a b` / `>a` / `>=a` ...
            match words.first().copied() {
                Some("between") | Some("notbetween") => Some((
                    if words[0] == "between" {
                        CfOp::Between
                    } else {
                        CfOp::NotBetween
                    },
                    words.get(1)?.to_string(),
                    Some(words.get(2)?.to_string()),
                )),
                Some(word) => {
                    let (op, operand) = [
                        (">=", CfOp::GreaterEqual),
                        ("<=", CfOp::LessEqual),
                        ("<>", CfOp::NotEqual),
                        (">", CfOp::GreaterThan),
                        ("<", CfOp::LessThan),
                        ("=", CfOp::Equal),
                    ]
                    .iter()
                    .find_map(|(prefix, op)| word.strip_prefix(prefix).map(|rest| (*op, rest)))?;
                    if operand.is_empty() {
                        return None;
                    }
                    Some((op, operand.to_string(), None))
                }
                None => None,
            }
        };
        rule.kind = if let Some(rest) = first.strip_prefix("list:") {
            if rest.is_empty() {
                return None;
            }
            // A range spelling (A1:B3, $ optional) is a list
            // source; anything else is a comma list. A single
            // ref is a one-cell source.
            let cleaned: String = rest.chars().filter(|c| *c != '$').collect();
            let range = cleaned
                .split_once(':')
                .and_then(|(a, b)| Some((CellAddr::parse(a)?, CellAddr::parse(b)?)));
            match range {
                Some((a, b)) if !rest.contains(',') => DvKind::ListRange {
                    lo: CellAddr::new(a.col.min(b.col), a.row.min(b.row)),
                    hi: CellAddr::new(a.col.max(b.col), a.row.max(b.row)),
                },
                _ => {
                    // Join remaining words so `list:Red, Green`
                    // still reads as two items.
                    let joined = std::iter::once(rest)
                        .chain(words[1..].iter().copied())
                        .collect::<Vec<_>>()
                        .join(" ");
                    let items: Vec<String> = joined
                        .split(',')
                        .map(|i| i.trim().to_string())
                        .filter(|i| !i.is_empty())
                        .collect();
                    if items.is_empty() {
                        return None;
                    }
                    DvKind::List { items }
                }
            }
        } else if let Some(rest) = first.strip_prefix("custom:") {
            if rest.is_empty() {
                return None;
            }
            let formula = std::iter::once(rest)
                .chain(words[1..].iter().copied())
                .collect::<Vec<_>>()
                .join(" ");
            DvKind::Custom { formula }
        } else {
            let (op, formula1, formula2) = comparison(&words[1..])?;
            match first.to_ascii_lowercase().as_str() {
                "whole" => DvKind::Whole {
                    op,
                    formula1,
                    formula2,
                },
                "decimal" => DvKind::Decimal {
                    op,
                    formula1,
                    formula2,
                },
                "date" => DvKind::Date {
                    op,
                    formula1,
                    formula2,
                },
                "time" => DvKind::Time {
                    op,
                    formula1,
                    formula2,
                },
                "textlen" | "text-length" => DvKind::TextLength {
                    op,
                    formula1,
                    formula2,
                },
                _ => return None,
            }
        };
        rule.shape_ok().then_some(rule)
    }
}

/// A value breaking a validation rule.
#[derive(Clone, Debug, PartialEq)]
pub struct DvViolation {
    pub addr: CellAddr,
    pub rule_index: usize,
    pub style: DvErrorStyle,
    pub message: String,
}

/// Snapshot of another workbook sheet's computed values +
/// defined names, installed by [`recalc_workbook`] so
/// sheet-qualified formulas (`Sheet2!A1`) can evaluate.
/// Not persisted: the formula text persists, links rebuild
/// on workbook recalc. A cross-sheet ref with no link (sheet
/// not in the workbook, or recalc never ran) is `#REF!`.
#[derive(Clone, Debug, Default)]
pub struct LinkedSheet {
    pub name: String,
    pub values: BTreeMap<CellAddr, CellValue>,
    pub names: BTreeMap<String, NamedRange>,
    /// Spill rectangles on that sheet (Leap-26), so a
    /// cross-sheet `Sheet2!A1#` resolves to the landed
    /// rectangle; ghost values ride in `values` (the cache
    /// already holds them).
    pub spills: BTreeMap<CellAddr, SpillInfo>,
}

/// One dynamic-array spill from the last recalc (Leap-25).
#[derive(Clone, Debug, PartialEq)]
pub struct SpillInfo {
    pub anchor: CellAddr,
    pub rows: u32,
    pub cols: u32,
    /// Cells blocking the spill rectangle (non-empty stored
    /// cells, merge overlaps, earlier spills); empty when the
    /// spill landed. Non-empty means the anchor shows
    /// `#SPILL!` and no ghost values were written.
    pub obstructed_by: Vec<CellAddr>,
}

impl SpillInfo {
    pub fn landed(&self) -> bool {
        self.obstructed_by.is_empty()
    }
    pub fn contains(&self, addr: CellAddr) -> bool {
        addr.col >= self.anchor.col
            && addr.col < self.anchor.col + self.cols
            && addr.row >= self.anchor.row
            && addr.row < self.anchor.row + self.rows
    }
    pub fn summary(&self) -> String {
        if self.landed() {
            format!(
                "spills {}x{} from {}",
                self.rows,
                self.cols,
                self.anchor.name()
            )
        } else {
            format!(
                "#SPILL! at {}: blocked by {}",
                self.anchor.name(),
                self.obstructed_by
                    .iter()
                    .map(|a| a.name())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
    }
}

#[derive(Clone, Debug)]
pub struct Sheet {
    pub name: String,
    pub cells: BTreeMap<CellAddr, Cell>,
    /// Merged ranges as normalized inclusive (top-left,
    /// bottom-right) pairs, non-overlapping, never single-cell.
    /// Only the top-left anchor holds a value.
    pub merges: Vec<(CellAddr, CellAddr)>,
    pub col_widths: BTreeMap<u32, f32>,
    /// Defined names keyed by upper-cased name (lookup is
    /// case-insensitive, display case preserved in the value).
    pub names: BTreeMap<String, NamedRange>,
    /// Frozen panes: (columns, rows) pinned at top-left.
    pub freeze: (u32, u32),
    pub filter: Option<AutoFilter>,
    /// Conditional-formatting rules, priority order (Leap-20).
    pub cf_rules: Vec<CfRule>,
    /// Data-validation rules (Leap-22), in added order.
    pub dv_rules: Vec<DvRule>,
    pub selected: CellAddr,
    pub dirty: bool,
    /// Dynamic-array spills computed by the last recalc
    /// (Leap-25), keyed by anchor cell. Not persisted: the
    /// anchor formula persists and the spill rebuilds.
    pub spills: BTreeMap<CellAddr, SpillInfo>,
    /// Ghost values of unobstructed spills (every spilled
    /// cell except the anchor, which holds the formula).
    /// Ghosts are not stored cells: typing into one creates
    /// a real cell and obstructs the spill (`#SPILL!`).
    pub spill_values: BTreeMap<CellAddr, CellValue>,
    /// Other sheets' value snapshots for cross-sheet formulas.
    pub linked: Vec<LinkedSheet>,
    /// Workbook tab order (names), for 3-D ranges.
    pub workbook_order: Vec<String>,
    /// Volatile-function generation (Leap-26): mixed from OS
    /// time + process + a process counter at creation and
    /// refreshed by every volatile recalc, so `RANDARRAY` /
    /// `RAND` redraw on edit (Excel volatility) while staying
    /// stable inside one recalc. Not persisted.
    rand_generation: u64,
    cache: HashMap<CellAddr, CellValue>,
    undo: Vec<SheetSnapshot>,
    redo: Vec<SheetSnapshot>,
}

impl Default for Sheet {
    fn default() -> Self {
        Self::new("Sheet1")
    }
}

impl Sheet {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            cells: BTreeMap::new(),
            merges: Vec::new(),
            col_widths: BTreeMap::new(),
            names: BTreeMap::new(),
            freeze: (0, 0),
            filter: None,
            cf_rules: Vec::new(),
            dv_rules: Vec::new(),
            selected: CellAddr::new(0, 0),
            dirty: false,
            spills: BTreeMap::new(),
            spill_values: BTreeMap::new(),
            linked: Vec::new(),
            workbook_order: Vec::new(),
            rand_generation: fresh_rand_generation(),
            cache: HashMap::new(),
            undo: Vec::new(),
            redo: Vec::new(),
        }
    }

    fn checkpoint(&mut self) {
        self.undo.push((
            self.cells.clone(),
            self.merges.clone(),
            self.names.clone(),
            self.cf_rules.clone(),
            self.dv_rules.clone(),
        ));
        if self.undo.len() > UNDO_CAP {
            self.undo.remove(0);
        }
        self.redo.clear();
        self.dirty = true;
    }
    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }
    pub fn undo(&mut self) -> bool {
        match self.undo.pop() {
            Some((prev_cells, prev_merges, prev_names, prev_cf, prev_dv)) => {
                let cur = (
                    std::mem::replace(&mut self.cells, prev_cells),
                    std::mem::replace(&mut self.merges, prev_merges),
                    std::mem::replace(&mut self.names, prev_names),
                    std::mem::replace(&mut self.cf_rules, prev_cf),
                    std::mem::replace(&mut self.dv_rules, prev_dv),
                );
                self.redo.push(cur);
                self.recalc();
                true
            }
            None => false,
        }
    }
    pub fn redo(&mut self) -> bool {
        match self.redo.pop() {
            Some((next_cells, next_merges, next_names, next_cf, next_dv)) => {
                let cur = (
                    std::mem::replace(&mut self.cells, next_cells),
                    std::mem::replace(&mut self.merges, next_merges),
                    std::mem::replace(&mut self.names, next_names),
                    std::mem::replace(&mut self.cf_rules, next_cf),
                    std::mem::replace(&mut self.dv_rules, next_dv),
                );
                self.undo.push(cur);
                self.recalc();
                true
            }
            None => false,
        }
    }

    /// Set a cell from user input (literal or `=formula`).
    /// Empty input clears the cell. Recalculates dependents.
    pub fn set(&mut self, addr: CellAddr, input: impl Into<String>) {
        let input = input.into();
        self.checkpoint();
        if input.trim().is_empty() {
            self.cells.remove(&addr);
        } else {
            let format = self.cells.get(&addr).map(|c| c.format).unwrap_or_default();
            self.cells.insert(addr, Cell { input, format });
        }
        self.recalc();
    }
    pub fn set_format(&mut self, addr: CellAddr, format: CellFormat) {
        self.checkpoint();
        self.cells
            .entry(addr)
            .or_insert_with(|| Cell {
                input: String::new(),
                format: CellFormat::default(),
            })
            .format = format;
    }
    pub fn input(&self, addr: CellAddr) -> &str {
        self.cells
            .get(&addr)
            .map(|c| c.input.as_str())
            .unwrap_or("")
    }
    pub fn format(&self, addr: CellAddr) -> CellFormat {
        self.cells.get(&addr).map(|c| c.format).unwrap_or_default()
    }
    pub fn value(&self, addr: CellAddr) -> CellValue {
        self.cache.get(&addr).cloned().unwrap_or(CellValue::Empty)
    }
    pub fn display(&self, addr: CellAddr) -> String {
        self.format(addr).num_fmt.format(&self.value(addr))
    }
    pub fn is_formula(&self, addr: CellAddr) -> bool {
        self.cells.get(&addr).is_some_and(|c| c.is_formula())
    }
    /// The spill covering `addr` (as anchor or ghost), if any.
    pub fn spill_at(&self, addr: CellAddr) -> Option<&SpillInfo> {
        self.spills.values().find(|sp| sp.contains(addr))
    }
    /// True when `addr` shows a spilled ghost value (not a
    /// stored cell; the formula lives at the anchor).
    pub fn is_spill_ghost(&self, addr: CellAddr) -> bool {
        self.spill_values.contains_key(&addr)
    }
    /// (max_col, max_row) over non-empty cells, if any.
    pub fn used_range(&self) -> Option<(u32, u32)> {
        self.cells.keys().fold(None, |acc: Option<(u32, u32)>, a| {
            Some(match acc {
                None => (a.col, a.row),
                Some((c, r)) => (c.max(a.col), r.max(a.row)),
            })
        })
    }
    pub fn col_width(&self, col: u32) -> f32 {
        self.col_widths.get(&col).copied().unwrap_or(104.0)
    }
    /// Pin `cols` columns and `rows` rows (0,0 unfreezes).
    /// Bounded to the grid; returns false when out of bounds.
    pub fn set_freeze(&mut self, cols: u32, rows: u32) -> bool {
        if cols > 16_384 || rows > 1_048_576 {
            return false;
        }
        self.freeze = (cols, rows);
        self.dirty = true;
        true
    }
    /// Install/replace the AutoFilter over lo..=hi (lo is the
    /// header row). Criteria outside the range are dropped.
    pub fn set_filter(&mut self, mut filter: AutoFilter) -> bool {
        if filter.lo.col > filter.hi.col || filter.lo.row >= filter.hi.row {
            return false;
        }
        filter
            .criteria
            .retain(|c, _| *c >= filter.lo.col && *c <= filter.hi.col);
        self.filter = Some(filter);
        self.dirty = true;
        true
    }
    pub fn clear_filter(&mut self) -> bool {
        let had = self.filter.take().is_some();
        if had {
            self.dirty = true;
        }
        had
    }
    /// Set one column's allowed display values (empty allowed
    /// list + no blanks hides every data row, as Excel does).
    pub fn set_filter_criterion(
        &mut self,
        col: u32,
        allowed: Vec<String>,
        include_blanks: bool,
    ) -> bool {
        let Some(f) = &mut self.filter else {
            return false;
        };
        if col < f.lo.col || col > f.hi.col || allowed.len() > 10_000 {
            return false;
        }
        f.criteria
            .insert(col, ColumnFilter::values(allowed, include_blanks));
        self.dirty = true;
        true
    }
    /// Set one column's comparison/custom criteria (Leap-17),
    /// replacing any checkbox criterion on that column.
    /// Bounded to 8 criteria with bounded values.
    pub fn set_filter_custom(
        &mut self,
        col: u32,
        criteria: Vec<CustomCriterion>,
        and: bool,
    ) -> bool {
        let Some(f) = &mut self.filter else {
            return false;
        };
        if col < f.lo.col
            || col > f.hi.col
            || criteria.is_empty()
            || criteria.len() > 8
            || criteria.iter().any(|c| c.value.len() > 1_024)
        {
            return false;
        }
        f.criteria.insert(col, ColumnFilter::custom(criteria, and));
        self.dirty = true;
        true
    }
    /// Set/replace/remove one column's whole criterion from
    /// its prompt spelling (see [`ColumnFilter::parse`]);
    /// empty text clears the column. Returns false when
    /// there is no filter, the column is outside it, or the
    /// text does not parse.
    pub fn set_filter_column_text(&mut self, col: u32, text: &str) -> bool {
        let Some(f) = &mut self.filter else {
            return false;
        };
        if col < f.lo.col || col > f.hi.col {
            return false;
        }
        if text.trim().is_empty() {
            f.criteria.remove(&col);
            self.dirty = true;
            return true;
        }
        let Some(column) = ColumnFilter::parse(text) else {
            return false;
        };
        f.criteria.insert(col, column);
        self.dirty = true;
        true
    }
    /// Set one column's top-10 filter (Leap-18), replacing
    /// any other criterion on that column.
    pub fn set_filter_top(&mut self, col: u32, top: TopFilter) -> bool {
        self.set_filter_column(col, ColumnFilter::top(top))
    }
    /// Set one column's colour filter (Leap-18).
    pub fn set_filter_colour(&mut self, col: u32, colour: ColourFilter) -> bool {
        self.set_filter_column(col, ColumnFilter::colour(colour))
    }
    /// Set one column's dynamic filter (Leap-18).
    pub fn set_filter_dynamic(&mut self, col: u32, dynamic: DynamicFilter) -> bool {
        self.set_filter_column(col, ColumnFilter::dynamic(dynamic))
    }
    /// Prompt-text criterion with a host clock anchor
    /// (Leap-19): `dynamic:today` anchors to
    /// `reference_serial`; see [`ColumnFilter::parse_at`].
    pub fn set_filter_column_text_at(
        &mut self,
        col: u32,
        text: &str,
        reference_serial: Option<i64>,
    ) -> bool {
        let Some(f) = &mut self.filter else {
            return false;
        };
        if col < f.lo.col || col > f.hi.col {
            return false;
        }
        if text.trim().is_empty() {
            f.criteria.remove(&col);
            self.dirty = true;
            return true;
        }
        let Some(column) = ColumnFilter::parse_at(text, reference_serial) else {
            return false;
        };
        f.criteria.insert(col, column);
        self.dirty = true;
        true
    }
    /// Re-anchor every date-kind dynamic filter to
    /// `reference_serial` (Leap-19): the "recalculate
    /// today/this-month filters against the real clock"
    /// action Excel performs on open. Imported-bounds
    /// filters gain a real anchor; average/quarter/month
    /// filters are untouched. Marks the sheet dirty only
    /// when something actually changed.
    pub fn reanchor_dynamic_filters(&mut self, reference_serial: i64) -> ReanchorReport {
        let mut report = ReanchorReport::default();
        let Some(f) = &mut self.filter else {
            return report;
        };
        for column in f.criteria.values_mut() {
            let Some(dynamic) = &mut column.dynamic else {
                continue;
            };
            if !dynamic.kind.needs_reference() {
                report.not_date_kinds += 1;
                continue;
            }
            if dynamic.reference_serial == Some(reference_serial) {
                report.already_current += 1;
                continue;
            }
            if dynamic.reference_serial.is_none() {
                report.from_imported_bounds += 1;
            }
            if let Some(next) = dynamic.reanchored(reference_serial) {
                *dynamic = next;
                report.changed += 1;
            }
        }
        if report.changed > 0 {
            self.dirty = true;
        }
        report
    }
    /// Columns whose dynamic filter is stale relative to
    /// `reference_serial`, with the filter, in column order.
    pub fn stale_dynamic_filters(&self, reference_serial: i64) -> Vec<(u32, DynamicFilter)> {
        let Some(f) = &self.filter else {
            return Vec::new();
        };
        f.criteria
            .iter()
            .filter_map(|(col, c)| {
                c.dynamic
                    .filter(|d| d.is_stale(reference_serial))
                    .map(|d| (*col, d))
            })
            .collect()
    }
    fn set_filter_column(&mut self, col: u32, column: ColumnFilter) -> bool {
        let Some(f) = &mut self.filter else {
            return false;
        };
        if col < f.lo.col || col > f.hi.col {
            return false;
        }
        f.criteria.insert(col, column);
        self.dirty = true;
        true
    }
    /// Numeric values in one filter column's data rows.
    fn filter_column_numbers(&self, col: u32) -> Vec<f64> {
        let Some(f) = &self.filter else {
            return Vec::new();
        };
        ((f.lo.row + 1)..=f.hi.row)
            .filter_map(|row| match self.value(CellAddr::new(col, row)) {
                CellValue::Number(n) if n.is_finite() => Some(n),
                _ => None,
            })
            .collect()
    }
    /// Distinct fill / font colours present in a filter
    /// column's data rows (the colour-filter dropdown list),
    /// sorted, with a no-colour-present flag.
    pub fn filter_colours(&self, col: u32, font: bool) -> (Vec<u32>, bool) {
        let Some(f) = &self.filter else {
            return (Vec::new(), false);
        };
        let mut seen: Vec<u32> = Vec::new();
        let mut none_present = false;
        for row in (f.lo.row + 1)..=f.hi.row {
            let format = self.format(CellAddr::new(col, row));
            match if font { format.ink } else { format.fill } {
                Some(c) => {
                    let c = c & 0xFF_FFFF;
                    if !seen.contains(&c) {
                        seen.push(c);
                    }
                }
                None => none_present = true,
            }
        }
        seen.sort_unstable();
        (seen, none_present)
    }
    /// Distinct display values in a filter column's data rows,
    /// sorted case-insensitively, with a blank-present flag:
    /// the checkbox list a filter dropdown shows.
    pub fn filter_values(&self, col: u32) -> (Vec<String>, bool) {
        let Some(f) = &self.filter else {
            return (Vec::new(), false);
        };
        let mut seen: Vec<String> = Vec::new();
        let mut blank = false;
        for row in (f.lo.row + 1)..=f.hi.row {
            let v = self.display(CellAddr::new(col, row));
            if v.is_empty() {
                blank = true;
            } else if !seen.iter().any(|x| x.eq_ignore_ascii_case(&v)) {
                seen.push(v);
            }
        }
        seen.sort_by_key(|a| a.to_lowercase());
        (seen, blank)
    }
    /// Is `row` hidden by the filter? Header and rows outside
    /// the filter range are never hidden.
    pub fn row_hidden(&self, row: u32) -> bool {
        let Some(f) = &self.filter else { return false };
        if row <= f.lo.row || row > f.hi.row {
            return false;
        }
        f.criteria
            .iter()
            .any(|(col, column)| !self.filter_column_passes(*col, column, row, None))
    }
    /// One column's verdict for one row. `numbers` lets
    /// bulk callers pass the column's numeric values once
    /// instead of rescanning per row (top/dynamic forms).
    fn filter_column_passes(
        &self,
        col: u32,
        column: &ColumnFilter,
        row: u32,
        numbers: Option<&[f64]>,
    ) -> bool {
        let addr = CellAddr::new(col, row);
        if let Some(top) = &column.top {
            let owned;
            let nums: &[f64] = match numbers {
                Some(n) => n,
                None => {
                    owned = self.filter_column_numbers(col);
                    // Leak-free borrow trick is impossible
                    // here; recompute threshold from owned.
                    return match (top.threshold(&owned), self.value(addr)) {
                        (Some(t), CellValue::Number(n)) if n.is_finite() => {
                            if top.bottom {
                                n <= t
                            } else {
                                n >= t
                            }
                        }
                        _ => false,
                    };
                }
            };
            return match (top.threshold(nums), self.value(addr)) {
                (Some(t), CellValue::Number(n)) if n.is_finite() => {
                    if top.bottom {
                        n <= t
                    } else {
                        n >= t
                    }
                }
                _ => false,
            };
        }
        if let Some(colour) = &column.colour {
            return colour.matches(self.format(addr));
        }
        if let Some(dynamic) = &column.dynamic {
            let owned;
            let nums: &[f64] = match numbers {
                Some(n) => n,
                None => {
                    owned = self.filter_column_numbers(col);
                    return dynamic.matches(&self.value(addr), &owned);
                }
            };
            return dynamic.matches(&self.value(addr), nums);
        }
        column.matches(&self.display(addr), &self.value(addr))
    }
    /// Every hidden data row under the filter, computed in
    /// one pass (column numbers gathered once per
    /// top/dynamic column, so counts stay linear).
    pub fn hidden_rows(&self) -> Vec<u32> {
        let Some(f) = &self.filter else {
            return Vec::new();
        };
        let numbers: std::collections::BTreeMap<u32, Vec<f64>> = f
            .criteria
            .iter()
            .filter(|(_, c)| c.top.is_some() || c.dynamic.is_some())
            .map(|(col, _)| (*col, self.filter_column_numbers(*col)))
            .collect();
        ((f.lo.row + 1)..=f.hi.row)
            .filter(|row| {
                f.criteria.iter().any(|(col, column)| {
                    !self.filter_column_passes(*col, column, *row, numbers.get(col).map(|v| &v[..]))
                })
            })
            .collect()
    }
    /// (visible, total) data rows under the filter.
    pub fn filter_counts(&self) -> (usize, usize) {
        let Some(f) = &self.filter else { return (0, 0) };
        let total = (f.hi.row - f.lo.row) as usize;
        (total - self.hidden_rows().len(), total)
    }

    /// Add a conditional-formatting rule at the end of the
    /// priority list (one undo step). Bounded: at most
    /// [`MAX_CF_RULES`] rules, each over at most
    /// [`MAX_CF_RANGE_CELLS`] cells, operands bounded.
    pub fn add_cf_rule(&mut self, mut rule: CfRule) -> bool {
        let (lo, hi) = (
            CellAddr::new(rule.lo.col.min(rule.hi.col), rule.lo.row.min(rule.hi.row)),
            CellAddr::new(rule.lo.col.max(rule.hi.col), rule.lo.row.max(rule.hi.row)),
        );
        rule.lo = lo;
        rule.hi = hi;
        let cells = u64::from(hi.col - lo.col + 1) * u64::from(hi.row - lo.row + 1);
        let operand_ok = match &rule.kind {
            CfKind::CellIs { value, value2, .. } => {
                !value.is_empty()
                    && value.len() <= 1_024
                    && value2
                        .as_ref()
                        .is_none_or(|v| !v.is_empty() && v.len() <= 1_024)
            }
            CfKind::Text { text, .. } => text.len() <= 1_024,
            CfKind::Formula(expr) => !expr.is_empty() && expr.len() <= 4_096,
            CfKind::Top {
                count,
                percent,
                bottom,
            } => TopFilter::new(*count, *percent, *bottom).is_some(),
            CfKind::ColorScale { stops } => {
                (2..=3).contains(&stops.len()) && stops.iter().all(|(t, _)| t.is_valid())
            }
            CfKind::DataBar { min, max, .. } => min.is_valid() && max.is_valid(),
            CfKind::IconSet {
                set, thresholds, ..
            } => {
                cf_icon_count(set).is_some_and(|n| thresholds.len() == n)
                    && thresholds.iter().all(|t| t.is_valid())
            }
            CfKind::TimePeriod {
                period,
                reference_serial,
            } => {
                CF_TIME_PERIODS.contains(&period.as_str())
                    && reference_serial.is_none_or(|r| (1..=2_958_465).contains(&r))
            }
            _ => true,
        };
        if self.cf_rules.len() >= MAX_CF_RULES || cells > MAX_CF_RANGE_CELLS || !operand_ok {
            return false;
        }
        self.checkpoint();
        self.cf_rules.push(rule);
        true
    }
    /// Record a rule without undo (import / own-format load).
    pub(crate) fn add_cf_rule_quiet(&mut self, rule: CfRule) -> bool {
        let cells =
            u64::from(rule.hi.col - rule.lo.col + 1) * u64::from(rule.hi.row - rule.lo.row + 1);
        if self.cf_rules.len() >= MAX_CF_RULES || cells > MAX_CF_RANGE_CELLS {
            return false;
        }
        self.cf_rules.push(rule);
        true
    }
    pub fn remove_cf_rule(&mut self, index: usize) -> bool {
        if index >= self.cf_rules.len() {
            return false;
        }
        self.checkpoint();
        self.cf_rules.remove(index);
        true
    }
    /// Remove every rule intersecting `lo..=hi` (Excel's
    /// Clear Rules from Selected Cells); returns how many.
    pub fn clear_cf_rules_in(&mut self, lo: CellAddr, hi: CellAddr) -> usize {
        let before = self.cf_rules.len();
        if before == 0 {
            return 0;
        }
        self.checkpoint();
        self.cf_rules.retain(|r| {
            r.hi.col < lo.col || r.lo.col > hi.col || r.hi.row < lo.row || r.lo.row > hi.row
        });
        let removed = before - self.cf_rules.len();
        if removed == 0 {
            self.undo.pop();
        }
        removed
    }
    /// Add a data-validation rule (one undo step). Bounded
    /// like CF: at most [`MAX_DV_RULES`] rules over at most
    /// [`MAX_CF_RANGE_CELLS`] cells, shape-checked.
    pub fn add_dv_rule(&mut self, mut rule: DvRule) -> bool {
        let (lo, hi) = (
            CellAddr::new(rule.lo.col.min(rule.hi.col), rule.lo.row.min(rule.hi.row)),
            CellAddr::new(rule.lo.col.max(rule.hi.col), rule.lo.row.max(rule.hi.row)),
        );
        rule.lo = lo;
        rule.hi = hi;
        let cells = u64::from(hi.col - lo.col + 1) * u64::from(hi.row - lo.row + 1);
        if self.dv_rules.len() >= MAX_DV_RULES || cells > MAX_CF_RANGE_CELLS || !rule.shape_ok() {
            return false;
        }
        self.checkpoint();
        self.dv_rules.push(rule);
        true
    }
    /// Record a rule without undo (import / own-format load).
    pub(crate) fn add_dv_rule_quiet(&mut self, rule: DvRule) -> bool {
        let cells = u64::from(rule.hi.col.abs_diff(rule.lo.col) + 1)
            * u64::from(rule.hi.row.abs_diff(rule.lo.row) + 1);
        if self.dv_rules.len() >= MAX_DV_RULES || cells > MAX_CF_RANGE_CELLS || !rule.shape_ok() {
            return false;
        }
        self.dv_rules.push(rule);
        true
    }
    pub fn remove_dv_rule(&mut self, index: usize) -> bool {
        if index >= self.dv_rules.len() {
            return false;
        }
        self.checkpoint();
        self.dv_rules.remove(index);
        true
    }
    /// Remove every validation rule intersecting `lo..=hi`;
    /// returns how many (Excel's Clear All in the dialog).
    pub fn clear_dv_rules_in(&mut self, lo: CellAddr, hi: CellAddr) -> usize {
        let before = self.dv_rules.len();
        if before == 0 {
            return 0;
        }
        self.checkpoint();
        self.dv_rules.retain(|r| {
            r.hi.col < lo.col || r.lo.col > hi.col || r.hi.row < lo.row || r.lo.row > hi.row
        });
        let removed = before - self.dv_rules.len();
        if removed == 0 {
            self.undo.pop();
        }
        removed
    }
    /// Rules covering `addr`, in added order.
    pub fn dv_rules_at(&self, addr: CellAddr) -> Vec<&DvRule> {
        self.dv_rules.iter().filter(|r| r.contains(addr)).collect()
    }
    /// Evaluate a validation operand at `addr` (relative refs
    /// shift from the rule's top-left, as for CF operands).
    fn dv_operand(&self, rule: &DvRule, addr: CellAddr, text: &str) -> Option<CellValue> {
        let shifted = translate_formula(
            text,
            i64::from(addr.col) - i64::from(rule.lo.col),
            i64::from(addr.row) - i64::from(rule.lo.row),
        );
        match parse_formula(&shifted) {
            Ok(expr) => {
                let mut visiting = HashSet::new();
                self.eval(&expr, &mut visiting).ok()
            }
            Err(_) => Some(CellValue::Text(text.to_string())),
        }
    }
    fn dv_number(&self, rule: &DvRule, addr: CellAddr, text: &str) -> Option<f64> {
        match self.dv_operand(rule, addr, text)? {
            CellValue::Number(n) if n.is_finite() => Some(n),
            CellValue::Text(t) => t.trim().parse::<f64>().ok().filter(|n| n.is_finite()),
            _ => None,
        }
    }
    /// Does `value` satisfy `rule` at `addr`? Blank handling
    /// is the caller's (`allow_blank`); an error value never
    /// satisfies a rule, and an operand that cannot evaluate
    /// makes the rule unsatisfiable rather than silently
    /// passing (lint names such rules).
    pub fn dv_satisfied(&self, rule: &DvRule, addr: CellAddr, value: &CellValue) -> bool {
        if matches!(value, CellValue::Error(_)) {
            return false;
        }
        let cmp = |op: CfOp, f1: &str, f2: &Option<String>, x: f64| -> bool {
            let Some(a) = self.dv_number(rule, addr, f1) else {
                return false;
            };
            let b = match f2 {
                Some(f2) => match self.dv_number(rule, addr, f2) {
                    Some(b) => Some(b),
                    None => return false,
                },
                None => None,
            };
            op.test(x, a, b)
        };
        match &rule.kind {
            DvKind::Whole {
                op,
                formula1,
                formula2,
            } => match value {
                CellValue::Number(n) => {
                    n.is_finite() && n.fract() == 0.0 && cmp(*op, formula1, formula2, *n)
                }
                _ => false,
            },
            DvKind::Decimal {
                op,
                formula1,
                formula2,
            } => match value {
                CellValue::Number(n) => n.is_finite() && cmp(*op, formula1, formula2, *n),
                _ => false,
            },
            DvKind::Date {
                op,
                formula1,
                formula2,
            } => {
                // Operand may be an ISO date; convert both sides
                // to serials. Cell side: serial number or ISO
                // text (no date cell type in this sheet).
                let serial = |v: &CellValue| -> Option<f64> {
                    cell_serial_day(v).map(|s| s as f64).or(match v {
                        CellValue::Number(n) if n.is_finite() => Some(*n),
                        _ => None,
                    })
                };
                let Some(x) = serial(value) else { return false };
                // An ISO operand is a date, not arithmetic:
                // `2026-01-01` must not evaluate as 2026-1-1.
                let operand_serial = |text: &str| -> Option<f64> {
                    cell_serial_day(&CellValue::Text(text.trim().to_string()))
                        .map(|s| s as f64)
                        .or_else(|| self.dv_operand(rule, addr, text).and_then(|v| serial(&v)))
                };
                let Some(a) = operand_serial(formula1) else {
                    return false;
                };
                let b = match formula2 {
                    Some(f2) => match operand_serial(f2) {
                        Some(b) => Some(b),
                        None => return false,
                    },
                    None => None,
                };
                op.test(x, a, b)
            }
            DvKind::Time {
                op,
                formula1,
                formula2,
            } => {
                let fraction = |v: &CellValue| -> Option<f64> {
                    match v {
                        CellValue::Number(n) if n.is_finite() => Some(n.fract().abs()),
                        CellValue::Text(t) => {
                            let (h, m) = t.trim().split_once(':')?;
                            let h: f64 = h.parse().ok()?;
                            let m: f64 = m.parse().ok()?;
                            ((0.0..24.0).contains(&h) && (0.0..60.0).contains(&m))
                                .then_some((h * 60.0 + m) / 1440.0)
                        }
                        _ => None,
                    }
                };
                let Some(x) = fraction(value) else {
                    return false;
                };
                let Some(a) = self
                    .dv_operand(rule, addr, formula1)
                    .and_then(|v| fraction(&v))
                else {
                    return false;
                };
                let b = match formula2 {
                    Some(f2) => match self.dv_operand(rule, addr, f2).and_then(|v| fraction(&v)) {
                        Some(b) => Some(b),
                        None => return false,
                    },
                    None => None,
                };
                op.test(x, a, b)
            }
            DvKind::TextLength {
                op,
                formula1,
                formula2,
            } => {
                let len = value.display().chars().count() as f64;
                cmp(*op, formula1, formula2, len)
            }
            DvKind::List { items } => {
                let shown = value.display();
                items.iter().any(|i| i.eq_ignore_ascii_case(&shown))
            }
            DvKind::ListRange { lo, hi } => {
                let shown = value.display();
                (lo.row..=hi.row).any(|row| {
                    (lo.col..=hi.col).any(|col| {
                        let cell = self.value(CellAddr::new(col, row));
                        !matches!(cell, CellValue::Empty)
                            && cell.display().eq_ignore_ascii_case(&shown)
                    })
                })
            }
            DvKind::Custom { formula } => {
                let shifted = translate_formula(
                    formula,
                    i64::from(addr.col) - i64::from(rule.lo.col),
                    i64::from(addr.row) - i64::from(rule.lo.row),
                );
                match parse_formula(&shifted) {
                    Ok(expr) => {
                        let mut visiting = HashSet::new();
                        self.eval(&expr, &mut visiting)
                            .is_ok_and(|v| v.truthy().unwrap_or(false))
                    }
                    Err(_) => false,
                }
            }
        }
    }
    /// First violation of any rule covering `addr` for
    /// `value` (the cell's current value when `None`).
    pub fn dv_violation(&self, addr: CellAddr, value: Option<&CellValue>) -> Option<DvViolation> {
        let current;
        let value = match value {
            Some(v) => v,
            None => {
                current = self.value(addr);
                &current
            }
        };
        for (index, rule) in self.dv_rules.iter().enumerate() {
            if !rule.contains(addr) {
                continue;
            }
            if matches!(value, CellValue::Empty) {
                if rule.allow_blank {
                    continue;
                }
                return Some(DvViolation {
                    addr,
                    rule_index: index,
                    style: rule.error_style,
                    message: rule.violation_message(),
                });
            }
            if !self.dv_satisfied(rule, addr, value) {
                return Some(DvViolation {
                    addr,
                    rule_index: index,
                    style: rule.error_style,
                    message: rule.violation_message(),
                });
            }
        }
        None
    }
    /// Would entering `input` at `addr` break a rule? Literal
    /// input is judged as its literal value; formula input is
    /// not judged here (Excel validates typed entry, not
    /// formula results — `invalid_cells` circles those).
    pub fn dv_check_input(&self, addr: CellAddr, input: &str) -> Option<DvViolation> {
        if input.trim_start().starts_with('=') {
            return None;
        }
        let value = literal_value(input);
        self.dv_violation(addr, Some(&value))
    }

    /// In-cell dropdown choices for `addr` (Leap-26 picker
    /// backend): the first list rule covering the cell with
    /// `show_dropdown`, as display strings. Fixed lists keep
    /// authored order; range lists read live cell display
    /// values row-major, skipping blanks and de-duplicating
    /// case-insensitively (first spelling wins). Bounded to
    /// [`MAX_DV_LIST_ITEMS`]. `None` when no dropdown rule
    /// covers the cell. The window picker that renders these
    /// is still owed; this is the model it will drive.
    pub fn dv_dropdown_choices(&self, addr: CellAddr) -> Option<Vec<String>> {
        let rule = self.dv_rules.iter().find(|r| {
            r.show_dropdown
                && r.contains(addr)
                && matches!(r.kind, DvKind::List { .. } | DvKind::ListRange { .. })
        })?;
        let mut out: Vec<String> = Vec::new();
        let push = |item: String, out: &mut Vec<String>| {
            if !item.is_empty()
                && out.len() < MAX_DV_LIST_ITEMS
                && !out.iter().any(|seen| seen.eq_ignore_ascii_case(&item))
            {
                out.push(item);
            }
        };
        match &rule.kind {
            DvKind::List { items } => {
                for item in items {
                    push(item.clone(), &mut out);
                }
            }
            DvKind::ListRange { lo, hi } => {
                for row in lo.row..=hi.row {
                    for col in lo.col..=hi.col {
                        let value = self.value(CellAddr::new(col, row));
                        if !matches!(value, CellValue::Empty) {
                            push(value.display(), &mut out);
                        }
                    }
                }
            }
            _ => unreachable!("filtered to list kinds above"),
        }
        Some(out)
    }

    /// Apply a dropdown choice to `addr` (Leap-26): the choice
    /// must be one of [`Self::dv_dropdown_choices`] (exact
    /// spelling from the list, so a picker cannot smuggle an
    /// unlisted value past a Stop rule) and must pass every
    /// validation rule covering the cell. One undo step.
    /// Returns false and changes nothing otherwise.
    pub fn dv_apply_choice(&mut self, addr: CellAddr, choice: &str) -> bool {
        let Some(choices) = self.dv_dropdown_choices(addr) else {
            return false;
        };
        if !choices.iter().any(|c| c == choice) {
            return false;
        }
        if self
            .dv_violation(addr, Some(&CellValue::Text(choice.to_string())))
            .is_some_and(|v| v.style == DvErrorStyle::Stop)
        {
            return false;
        }
        self.set(addr, choice.to_string());
        true
    }

    /// Cells inside validation ranges whose current value
    /// breaks a rule (Excel's Circle Invalid Data): at most
    /// `limit` addresses plus the exact total. Only non-empty
    /// cells are scanned unless a rule forbids blanks, in
    /// which case its whole range is scanned (bounded by the
    /// rule range cap).
    pub fn dv_invalid_cells(&self, limit: usize) -> (Vec<CellAddr>, usize) {
        let mut out = Vec::new();
        let mut total = 0usize;
        let mut seen: HashSet<CellAddr> = HashSet::new();
        for rule in &self.dv_rules {
            if rule.allow_blank {
                for addr in self.cells.keys() {
                    if !rule.contains(*addr) || seen.contains(addr) {
                        continue;
                    }
                    if self.dv_violation(*addr, None).is_some() {
                        seen.insert(*addr);
                        total += 1;
                        if out.len() < limit {
                            out.push(*addr);
                        }
                    }
                }
            } else {
                for row in rule.lo.row..=rule.hi.row {
                    for col in rule.lo.col..=rule.hi.col {
                        let addr = CellAddr::new(col, row);
                        if seen.contains(&addr) {
                            continue;
                        }
                        if self.dv_violation(addr, None).is_some() {
                            seen.insert(addr);
                            total += 1;
                            if out.len() < limit {
                                out.push(addr);
                            }
                        }
                    }
                }
            }
        }
        out.sort_by_key(|a| (a.row, a.col));
        (out, total)
    }
    /// Numeric values inside a rule range (finite only).
    fn cf_numbers(&self, rule: &CfRule) -> Vec<f64> {
        let mut out = Vec::new();
        for row in rule.lo.row..=rule.hi.row {
            for col in rule.lo.col..=rule.hi.col {
                if let CellValue::Number(n) = self.value(CellAddr::new(col, row)) {
                    if n.is_finite() {
                        out.push(n);
                    }
                }
            }
        }
        out
    }
    /// Evaluate a CellIs operand / formula text at `addr`:
    /// formula text is translated from the rule's top-left
    /// (relative refs shift, `$` axes stay) and evaluated;
    /// a bare word that is not a formula is its literal text.
    fn cf_eval_operand(&self, rule: &CfRule, addr: CellAddr, text: &str) -> Option<CellValue> {
        let shifted = translate_formula(
            text,
            i64::from(addr.col) - i64::from(rule.lo.col),
            i64::from(addr.row) - i64::from(rule.lo.row),
        );
        match parse_formula(&shifted) {
            Ok(expr) => {
                let mut visiting = HashSet::new();
                self.eval(&expr, &mut visiting).ok()
            }
            Err(_) => Some(CellValue::Text(text.to_string())),
        }
    }
    /// Does `rule` match the cell at `addr`? Aggregates
    /// (top/average/duplicate) scan the rule range; callers
    /// rendering a viewport pay that per visible cell, bounded
    /// by [`MAX_CF_RANGE_CELLS`] at rule creation.
    pub fn cf_matches(&self, rule: &CfRule, addr: CellAddr) -> bool {
        if !rule.contains(addr) {
            return false;
        }
        let value = self.value(addr);
        match &rule.kind {
            CfKind::CellIs {
                op,
                value: operand,
                value2,
            } => {
                // Excel cellIs compares numbers numerically and
                // text/bools by equality; errors/empties match
                // nothing except notEqual on a present value.
                let Some(a) = self.cf_eval_operand(rule, addr, operand) else {
                    return false;
                };
                match (&value, &a) {
                    (CellValue::Number(n), CellValue::Number(m)) if n.is_finite() => {
                        let b = value2
                            .as_ref()
                            .and_then(|t| self.cf_eval_operand(rule, addr, t))
                            .and_then(|v| match v {
                                CellValue::Number(x) => Some(x),
                                _ => None,
                            });
                        op.test(*n, *m, b)
                    }
                    (CellValue::Empty, _) | (CellValue::Error(_), _) => false,
                    _ => match op {
                        CfOp::Equal => value.display().eq_ignore_ascii_case(&a.display()),
                        CfOp::NotEqual => !value.display().eq_ignore_ascii_case(&a.display()),
                        _ => false,
                    },
                }
            }
            CfKind::Text { op, text } => match &value {
                CellValue::Empty | CellValue::Error(_) => false,
                _ => op.test(&value.display(), text),
            },
            CfKind::Duplicate { unique } => {
                if matches!(value, CellValue::Empty) {
                    return false;
                }
                let key = cf_value_key(&value);
                let mut count = 0usize;
                'scan: for row in rule.lo.row..=rule.hi.row {
                    for col in rule.lo.col..=rule.hi.col {
                        if cf_value_key(&self.value(CellAddr::new(col, row))) == key {
                            count += 1;
                            if count > 1 {
                                break 'scan; // both answers decided
                            }
                        }
                    }
                }
                if *unique {
                    count == 1
                } else {
                    count > 1
                }
            }
            CfKind::Top {
                count,
                percent,
                bottom,
            } => {
                let Some(top) = TopFilter::new(*count, *percent, *bottom) else {
                    return false;
                };
                match (top.threshold(&self.cf_numbers(rule)), value) {
                    (Some(t), CellValue::Number(n)) if n.is_finite() => {
                        if *bottom {
                            n <= t
                        } else {
                            n >= t
                        }
                    }
                    _ => false,
                }
            }
            CfKind::AboveAverage { below, equal } => {
                let nums = self.cf_numbers(rule);
                if nums.is_empty() {
                    return false;
                }
                let avg = nums.iter().sum::<f64>() / nums.len() as f64;
                match value {
                    CellValue::Number(n) if n.is_finite() => match (below, equal) {
                        (false, false) => n > avg,
                        (false, true) => n >= avg,
                        (true, false) => n < avg,
                        (true, true) => n <= avg,
                    },
                    _ => false,
                }
            }
            CfKind::Formula(expr) => match self.cf_eval_operand(rule, addr, expr) {
                Some(v) => v.truthy().unwrap_or(false),
                None => false,
            },
            CfKind::ColorScale { .. } | CfKind::DataBar { .. } | CfKind::IconSet { .. } => {
                matches!(value, CellValue::Number(n) if n.is_finite())
            }
            CfKind::TimePeriod {
                period,
                reference_serial,
            } => {
                let (Some(bounds), Some(serial)) = (
                    cf_time_period_bounds(period, *reference_serial),
                    cell_serial_day(&value),
                ) else {
                    return false;
                };
                (bounds.0..=bounds.1).contains(&serial)
            }
        }
    }

    /// Resolve a CFVO threshold against the rule range's
    /// numeric values (Leap-21). Percent is a position
    /// between min and max; percentile interpolates the
    /// sorted values (Excel PERCENTILE.INC); formula
    /// evaluates like a CellIs operand. `None` when the
    /// range has no numbers or the formula is not numeric.
    fn cf_threshold_value(
        &self,
        rule: &CfRule,
        threshold: &CfThreshold,
        addr: CellAddr,
        numbers: &[f64],
    ) -> Option<f64> {
        if numbers.is_empty() {
            return None;
        }
        let lo = numbers.iter().copied().fold(f64::INFINITY, f64::min);
        let hi = numbers.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        match threshold.kind {
            CfThresholdKind::Min => Some(lo),
            CfThresholdKind::Max => Some(hi),
            CfThresholdKind::Num => threshold.value.as_ref()?.parse().ok(),
            CfThresholdKind::Percent => {
                let p: f64 = threshold.value.as_ref()?.parse().ok()?;
                Some(lo + (hi - lo) * p / 100.0)
            }
            CfThresholdKind::Percentile => {
                let p: f64 = threshold.value.as_ref()?.parse().ok()?;
                let mut sorted = numbers.to_vec();
                sorted.sort_by(|a, b| a.total_cmp(b));
                if sorted.len() == 1 {
                    return Some(sorted[0]);
                }
                let rank = p / 100.0 * (sorted.len() - 1) as f64;
                let lower = rank.floor() as usize;
                let frac = rank - lower as f64;
                let upper = (lower + 1).min(sorted.len() - 1);
                Some(sorted[lower] + (sorted[upper] - sorted[lower]) * frac)
            }
            CfThresholdKind::Formula => {
                match self.cf_eval_operand(rule, addr, threshold.value.as_ref()?) {
                    Some(CellValue::Number(n)) if n.is_finite() => Some(n),
                    _ => None,
                }
            }
        }
    }

    /// Interpolated colour-scale fill for `addr` under
    /// `rule`, if the rule is a scale and the cell numeric.
    fn cf_scale_fill(&self, rule: &CfRule, addr: CellAddr) -> Option<u32> {
        let CfKind::ColorScale { stops } = &rule.kind else {
            return None;
        };
        let CellValue::Number(value) = self.value(addr) else {
            return None;
        };
        if !value.is_finite() || stops.len() < 2 {
            return None;
        }
        let numbers = self.cf_numbers(rule);
        let resolved: Vec<(f64, u32)> = stops
            .iter()
            .filter_map(|(t, c)| {
                self.cf_threshold_value(rule, t, addr, &numbers)
                    .map(|v| (v, *c))
            })
            .collect();
        if resolved.len() != stops.len() {
            return None;
        }
        if value <= resolved[0].0 {
            return Some(resolved[0].1 & 0xFF_FFFF);
        }
        for pair in resolved.windows(2) {
            let (a, ca) = pair[0];
            let (b, cb) = pair[1];
            if value <= b || b == resolved[resolved.len() - 1].0 {
                if b <= a {
                    return Some(cb & 0xFF_FFFF);
                }
                let t = ((value - a) / (b - a)).clamp(0.0, 1.0);
                let mix = |shift: u32| -> u32 {
                    let x = f64::from((ca >> shift) & 0xFF);
                    let y = f64::from((cb >> shift) & 0xFF);
                    (x + (y - x) * t).round().clamp(0.0, 255.0) as u32
                };
                return Some((mix(16) << 16) | (mix(8) << 8) | mix(0));
            }
        }
        Some(resolved[resolved.len() - 1].1 & 0xFF_FFFF)
    }

    /// Data-bar / icon visual for a cell (Leap-21): the
    /// highest-priority matching bar and icon win
    /// independently, honouring stop-if-true.
    pub fn cf_visual(&self, addr: CellAddr) -> CfVisual {
        let mut visual = CfVisual::default();
        let CellValue::Number(value) = self.value(addr) else {
            return visual;
        };
        if !value.is_finite() {
            return visual;
        }
        for rule in self.cf_matching_rules(addr) {
            match &rule.kind {
                CfKind::DataBar {
                    min,
                    max,
                    colour,
                    show_value,
                } if visual.bar.is_none() => {
                    let numbers = self.cf_numbers(rule);
                    if let (Some(lo), Some(hi)) = (
                        self.cf_threshold_value(rule, min, addr, &numbers),
                        self.cf_threshold_value(rule, max, addr, &numbers),
                    ) {
                        let fraction = if hi > lo {
                            ((value - lo) / (hi - lo)).clamp(0.0, 1.0)
                        } else if value >= hi {
                            1.0
                        } else {
                            0.0
                        };
                        visual.bar = Some((fraction, colour & 0xFF_FFFF, *show_value));
                    }
                }
                CfKind::IconSet {
                    set,
                    thresholds,
                    reverse,
                    show_value,
                } if visual.icon.is_none() => {
                    if let Some(count) = cf_icon_count(set) {
                        let numbers = self.cf_numbers(rule);
                        let mut index = 0usize;
                        for threshold in thresholds.iter().skip(1) {
                            match self.cf_threshold_value(rule, threshold, addr, &numbers) {
                                Some(t) if value >= t => index += 1,
                                Some(_) => {}
                                None => {}
                            }
                        }
                        index = index.min(count - 1);
                        if *reverse {
                            index = count - 1 - index;
                        }
                        visual.icon = Some((set.clone(), index, count, *show_value));
                    }
                }
                _ => {}
            }
            if visual.bar.is_some() && visual.icon.is_some() {
                break;
            }
        }
        visual
    }

    /// Re-anchor every time-period CF rule to `serial`
    /// (Leap-21, mirroring dynamic-filter re-anchor).
    /// Returns how many rules changed anchor.
    pub fn reanchor_time_period_rules(&mut self, serial: i64) -> usize {
        if !(1..=2_958_465).contains(&serial) {
            return 0;
        }
        let mut changed = 0;
        for rule in &mut self.cf_rules {
            if let CfKind::TimePeriod {
                reference_serial, ..
            } = &mut rule.kind
            {
                if *reference_serial != Some(serial) {
                    *reference_serial = Some(serial);
                    changed += 1;
                }
            }
        }
        if changed > 0 {
            self.dirty = true;
        }
        changed
    }
    /// Rules matching `addr`, in priority order, honouring
    /// stop-if-true (the stopping rule is included).
    pub fn cf_matching_rules(&self, addr: CellAddr) -> Vec<&CfRule> {
        let mut out = Vec::new();
        for rule in &self.cf_rules {
            if self.cf_matches(rule, addr) {
                let stop = rule.stop_if_true;
                out.push(rule);
                if stop {
                    break;
                }
            }
        }
        out
    }
    /// The format a cell actually renders with: its own
    /// format overlaid by matching conditional rules, earlier
    /// (higher-priority) rules winning per property.
    pub fn effective_format(&self, addr: CellAddr) -> CellFormat {
        let mut fmt = self.format(addr);
        if self.cf_rules.is_empty() {
            return fmt;
        }
        let (mut fill_set, mut ink_set, mut bold_set, mut italic_set) =
            (false, false, false, false);
        for rule in self.cf_matching_rules(addr) {
            if !fill_set {
                if let Some(fill) = rule.style.fill.or_else(|| self.cf_scale_fill(rule, addr)) {
                    fmt.fill = Some(fill);
                    fill_set = true;
                }
            }
            if !ink_set {
                if let Some(ink) = rule.style.ink {
                    fmt.ink = Some(ink);
                    ink_set = true;
                }
            }
            if !bold_set {
                if let Some(bold) = rule.style.bold {
                    fmt.bold = bold;
                    bold_set = true;
                }
            }
            if !italic_set {
                if let Some(italic) = rule.style.italic {
                    fmt.italic = italic;
                    italic_set = true;
                }
            }
        }
        fmt
    }
    /// How many cells in `rule`'s range it currently matches
    /// (inspector/status counts; bounded by the range cap).
    pub fn cf_match_count(&self, rule: &CfRule) -> usize {
        // Aggregate kinds get one pass over the range instead
        // of a range scan per cell (quadratic on big ranges).
        match &rule.kind {
            CfKind::Duplicate { unique } => {
                let mut freq: std::collections::HashMap<String, usize> =
                    std::collections::HashMap::new();
                for row in rule.lo.row..=rule.hi.row {
                    for col in rule.lo.col..=rule.hi.col {
                        let v = self.value(CellAddr::new(col, row));
                        if !matches!(v, CellValue::Empty) {
                            *freq.entry(cf_value_key(&v)).or_default() += 1;
                        }
                    }
                }
                return freq
                    .values()
                    .filter(|&&n| if *unique { n == 1 } else { n > 1 })
                    .sum();
            }
            CfKind::Top {
                count,
                percent,
                bottom,
            } => {
                let Some(top) = TopFilter::new(*count, *percent, *bottom) else {
                    return 0;
                };
                let nums = self.cf_numbers(rule);
                let Some(t) = top.threshold(&nums) else {
                    return 0;
                };
                return nums
                    .iter()
                    .filter(|&&n| if *bottom { n <= t } else { n >= t })
                    .count();
            }
            CfKind::AboveAverage { below, equal } => {
                let nums = self.cf_numbers(rule);
                if nums.is_empty() {
                    return 0;
                }
                let avg = nums.iter().sum::<f64>() / nums.len() as f64;
                return nums
                    .iter()
                    .filter(|&&n| match (below, equal) {
                        (false, false) => n > avg,
                        (false, true) => n >= avg,
                        (true, false) => n < avg,
                        (true, true) => n <= avg,
                    })
                    .count();
            }
            _ => {}
        }
        let mut count = 0;
        for row in rule.lo.row..=rule.hi.row {
            for col in rule.lo.col..=rule.hi.col {
                if self.cf_matches(rule, CellAddr::new(col, row)) {
                    count += 1;
                }
            }
        }
        count
    }
    /// The merged range covering `addr`, if any.
    pub fn merge_at(&self, addr: CellAddr) -> Option<(CellAddr, CellAddr)> {
        self.merges.iter().copied().find(|(a, b)| {
            addr.col >= a.col && addr.col <= b.col && addr.row >= a.row && addr.row <= b.row
        })
    }
    /// True when `addr` is inside a merge but is not its anchor.
    pub fn is_covered(&self, addr: CellAddr) -> bool {
        self.merge_at(addr).is_some_and(|(a, _)| a != addr)
    }
    /// Record a normalized merge without touching cells or undo
    /// (import / own-format load). Rejects single-cell ranges
    /// and overlaps with existing merges.
    pub(crate) fn add_merge(&mut self, a: CellAddr, b: CellAddr) -> bool {
        let (lo, hi) = (
            CellAddr::new(a.col.min(b.col), a.row.min(b.row)),
            CellAddr::new(a.col.max(b.col), a.row.max(b.row)),
        );
        if lo == hi
            || self.merges.iter().any(|(x, y)| {
                lo.col <= y.col && hi.col >= x.col && lo.row <= y.row && hi.row >= x.row
            })
        {
            return false;
        }
        self.merges.push((lo, hi));
        self.merges.sort();
        true
    }
    /// Merge `a..=b` into one cell anchored at the top-left;
    /// non-anchor cells in the range are cleared (as in Excel /
    /// LibreOffice). Returns false for a single cell or a range
    /// overlapping an existing merge.
    pub fn merge_cells(&mut self, a: CellAddr, b: CellAddr) -> bool {
        let (lo, hi) = (
            CellAddr::new(a.col.min(b.col), a.row.min(b.row)),
            CellAddr::new(a.col.max(b.col), a.row.max(b.row)),
        );
        if lo == hi
            || self.merges.iter().any(|(x, y)| {
                lo.col <= y.col && hi.col >= x.col && lo.row <= y.row && hi.row >= x.row
            })
        {
            return false;
        }
        self.checkpoint();
        self.cells.retain(|addr, _| {
            *addr == lo
                || !(addr.col >= lo.col
                    && addr.col <= hi.col
                    && addr.row >= lo.row
                    && addr.row <= hi.row)
        });
        self.add_merge(lo, hi);
        self.recalc();
        true
    }
    /// Remove the merge covering `addr`, if any.
    pub fn unmerge_at(&mut self, addr: CellAddr) -> bool {
        let Some(range) = self.merge_at(addr) else {
            return false;
        };
        self.checkpoint();
        self.merges.retain(|m| *m != range);
        true
    }
    /// Define (or redefine) a named range. One undo step;
    /// formulas using the name recalculate. Errors name the
    /// problem (invalid name shape) instead of guessing.
    pub fn define_name(&mut self, name: &str, a: CellAddr, b: CellAddr) -> Result<(), String> {
        if !valid_defined_name(name) {
            return Err(format!("{name:?} is not a valid defined name"));
        }
        self.checkpoint();
        self.add_name(name, a, b);
        self.recalc();
        Ok(())
    }
    /// Record a name without undo (import / own-format load).
    /// Returns false for an invalid name.
    pub(crate) fn add_name(&mut self, name: &str, a: CellAddr, b: CellAddr) -> bool {
        if !valid_defined_name(name) {
            return false;
        }
        let (lo, hi) = (
            CellAddr::new(a.col.min(b.col), a.row.min(b.row)),
            CellAddr::new(a.col.max(b.col), a.row.max(b.row)),
        );
        self.names.insert(
            name.to_ascii_uppercase(),
            NamedRange {
                name: name.to_string(),
                lo,
                hi,
            },
        );
        true
    }
    /// The named range for `name` (case-insensitive), if any.
    pub fn named_range(&self, name: &str) -> Option<&NamedRange> {
        self.names.get(&name.to_ascii_uppercase())
    }
    /// All defined names, sorted by name.
    pub fn defined_names(&self) -> Vec<&NamedRange> {
        self.names.values().collect()
    }
    /// Delete a defined name; formulas using it become
    /// `#NAME?` (honest, as in Excel). One undo step.
    pub fn delete_name(&mut self, name: &str) -> bool {
        if !self.names.contains_key(&name.to_ascii_uppercase()) {
            return false;
        }
        self.checkpoint();
        self.names.remove(&name.to_ascii_uppercase());
        self.recalc();
        true
    }
    /// Rename a defined name, rewriting formula references
    /// (outside string literals) to the new name. One undo step.
    pub fn rename_name(&mut self, old: &str, new: &str) -> Result<(), String> {
        if !valid_defined_name(new) {
            return Err(format!("{new:?} is not a valid defined name"));
        }
        let Some(mut named) = self.names.get(&old.to_ascii_uppercase()).cloned() else {
            return Err(format!("no defined name {old:?}"));
        };
        if self.names.contains_key(&new.to_ascii_uppercase()) && !old.eq_ignore_ascii_case(new) {
            return Err(format!("defined name {new:?} already exists"));
        }
        self.checkpoint();
        self.names.remove(&old.to_ascii_uppercase());
        named.name = new.to_string();
        self.names.insert(new.to_ascii_uppercase(), named);
        for cell in self.cells.values_mut() {
            if cell.is_formula() {
                cell.input = rename_in_formula(&cell.input, old, new);
            }
        }
        self.recalc();
        Ok(())
    }
    /// Resolve an expression to a range: a literal range, or a
    /// defined name. `Ok(None)` = scalar expression,
    /// `Err("#NAME?")` = unknown defined name.
    fn resolve_range(
        &self,
        e: &Expr,
    ) -> Result<Option<(Option<String>, CellAddr, CellAddr)>, String> {
        match e {
            Expr::Range(sheet, a, b) => Ok(Some((
                sheet.clone(),
                CellAddr::new(a.col.min(b.col), a.row.min(b.row)),
                CellAddr::new(a.col.max(b.col), a.row.max(b.row)),
            ))),
            Expr::Name(sheet, name) => {
                let named = self.lookup_name(sheet.as_deref(), name)?;
                match named {
                    Some(named) => Ok(Some((sheet.clone(), named.lo, named.hi))),
                    None => Err("#NAME?".into()),
                }
            }
            // 3-D ranges expand in arg_values; scalar/range
            // contexts (INDEX, VLOOKUP, ROW...) refuse honestly.
            Expr::Range3d(..) => Err("#VALUE!".into()),
            // `A1#` resolves to the landed spill rectangle on
            // this sheet; an obstructed spill is `#SPILL!`, a
            // cell with no spill is `#REF!`, as in Excel.
            // Cross-sheet spill refs read the linked snapshot's
            // values but their rectangle is not in the snapshot,
            // so they refuse honestly.
            Expr::SpillRef(sheet, anchor) => {
                // Same-sheet reads the live spill table;
                // cross-sheet (Leap-26) reads the linked
                // snapshot's spill rectangles, installed by
                // `recalc_workbook`. No link, or no spill at
                // the anchor, is `#REF!`; an obstructed spill
                // is `#SPILL!`, as in Excel.
                let (info, qualifier) = match sheet {
                    None => (self.spills.get(anchor), None),
                    Some(name) if name.eq_ignore_ascii_case(&self.name) => {
                        (self.spills.get(anchor), None)
                    }
                    Some(name) => {
                        let linked = self
                            .linked
                            .iter()
                            .find(|l| l.name.eq_ignore_ascii_case(name))
                            .ok_or_else(|| "#REF!".to_string())?;
                        (linked.spills.get(anchor), Some(name.clone()))
                    }
                };
                match info {
                    Some(info) if info.landed() => Ok(Some((
                        qualifier,
                        *anchor,
                        CellAddr::new(anchor.col + info.cols - 1, anchor.row + info.rows - 1),
                    ))),
                    Some(_) => Err("#SPILL!".into()),
                    None => Err("#REF!".into()),
                }
            }
            _ => Ok(None),
        }
    }

    /// Defined-name lookup on this sheet (`None`) or a linked
    /// sheet. Missing linked sheet is `#REF!`, missing name on
    /// a present sheet is `Ok(None)` (-> `#NAME?` upstream).
    fn lookup_name(&self, sheet: Option<&str>, name: &str) -> Result<Option<NamedRange>, String> {
        match sheet {
            None => Ok(self.named_range(name).cloned()),
            Some(sheet) if sheet.eq_ignore_ascii_case(&self.name) => {
                Ok(self.named_range(name).cloned())
            }
            Some(sheet) => {
                let linked = self
                    .linked
                    .iter()
                    .find(|l| l.name.eq_ignore_ascii_case(sheet))
                    .ok_or_else(|| "#REF!".to_string())?;
                Ok(linked.names.get(&name.to_ascii_uppercase()).cloned())
            }
        }
    }

    /// Value of a possibly sheet-qualified ref. Cross-sheet
    /// values come from the linked snapshot installed by
    /// `recalc_workbook`; an unlinked sheet is `#REF!`, never
    /// a guessed zero.
    fn eval_ref(
        &self,
        sheet: &Option<String>,
        addr: CellAddr,
        visiting: &mut HashSet<CellAddr>,
    ) -> Result<CellValue, String> {
        match sheet {
            None => Ok(self.eval_cell(addr, visiting)),
            Some(sheet) if sheet.eq_ignore_ascii_case(&self.name) => {
                Ok(self.eval_cell(addr, visiting))
            }
            Some(sheet) => {
                let linked = self
                    .linked
                    .iter()
                    .find(|l| l.name.eq_ignore_ascii_case(sheet))
                    .ok_or_else(|| "#REF!".to_string())?;
                Ok(linked
                    .values
                    .get(&addr)
                    .cloned()
                    .unwrap_or(CellValue::Empty))
            }
        }
    }

    /// Sum / count / average of numeric cells in a rectangle
    /// (status-bar selection stats).
    pub fn range_stats(&self, a: CellAddr, b: CellAddr) -> (f64, usize, Option<f64>) {
        let mut sum = 0.0;
        let mut count = 0usize;
        for row in a.row.min(b.row)..=a.row.max(b.row) {
            for col in a.col.min(b.col)..=a.col.max(b.col) {
                if let CellValue::Number(n) = self.value(CellAddr::new(col, row)) {
                    sum += n;
                    count += 1;
                }
            }
        }
        (
            sum,
            count,
            if count > 0 {
                Some(sum / count as f64)
            } else {
                None
            },
        )
    }

    /// Copy rectangle `a..=b` into an internal clipboard.
    /// `None` when the rectangle exceeds
    /// [`MAX_CLIPBOARD_CELLS`].
    pub fn copy_range(&self, a: CellAddr, b: CellAddr) -> Option<SheetClipboard> {
        let lo = CellAddr::new(a.col.min(b.col), a.row.min(b.row));
        let hi = CellAddr::new(a.col.max(b.col), a.row.max(b.row));
        let width = hi.col - lo.col + 1;
        let height = hi.row - lo.row + 1;
        if u64::from(width) * u64::from(height) > MAX_CLIPBOARD_CELLS {
            return None;
        }
        let cells = self
            .cells
            .iter()
            .filter(|(addr, _)| {
                addr.col >= lo.col && addr.col <= hi.col && addr.row >= lo.row && addr.row <= hi.row
            })
            .map(|(addr, cell)| (addr.col - lo.col, addr.row - lo.row, cell.clone()))
            .collect();
        let merges = self
            .merges
            .iter()
            .filter(|(mlo, mhi)| {
                mlo.col >= lo.col && mhi.col <= hi.col && mlo.row >= lo.row && mhi.row <= hi.row
            })
            .map(|(mlo, mhi)| {
                (
                    (mlo.col - lo.col, mlo.row - lo.row),
                    (mhi.col - lo.col, mhi.row - lo.row),
                )
            })
            .collect();
        Some(SheetClipboard {
            origin: lo,
            width,
            height,
            cells,
            merges,
        })
    }

    /// Paste a copied rectangle with its top-left at `dest`,
    /// replacing the destination rectangle (empty source cells
    /// clear their destination). Formula refs translate by the
    /// paste offset on relative axes; `$`-anchored axes stay,
    /// and a ref pushed off the grid becomes `#REF!`. Merges
    /// fully inside the destination are replaced; a merge only
    /// partly overlapped refuses the paste (nothing changes).
    /// One undo step. Returns false on refusal/overflow.
    pub fn paste(&mut self, clip: &SheetClipboard, dest: CellAddr) -> bool {
        let Some(hi) = dest
            .col
            .checked_add(clip.width - 1)
            .zip(dest.row.checked_add(clip.height - 1))
            .map(|(col, row)| CellAddr::new(col, row))
        else {
            return false;
        };
        let overlaps = |mlo: CellAddr, mhi: CellAddr| {
            mlo.col <= hi.col && mhi.col >= dest.col && mlo.row <= hi.row && mhi.row >= dest.row
        };
        if self.merges.iter().any(|(mlo, mhi)| {
            overlaps(*mlo, *mhi)
                && !(mlo.col >= dest.col
                    && mhi.col <= hi.col
                    && mlo.row >= dest.row
                    && mhi.row <= hi.row)
        }) {
            return false;
        }
        self.checkpoint();
        self.merges.retain(|(mlo, mhi)| !overlaps(*mlo, *mhi));
        self.cells.retain(|addr, _| {
            !(addr.col >= dest.col
                && addr.col <= hi.col
                && addr.row >= dest.row
                && addr.row <= hi.row)
        });
        let dcol = i64::from(dest.col) - i64::from(clip.origin.col);
        let drow = i64::from(dest.row) - i64::from(clip.origin.row);
        for (dc, dr, cell) in &clip.cells {
            let mut cell = cell.clone();
            if cell.is_formula() {
                cell.input = translate_formula(&cell.input, dcol, drow);
            }
            self.cells
                .insert(CellAddr::new(dest.col + dc, dest.row + dr), cell);
        }
        for ((dc0, dr0), (dc1, dr1)) in &clip.merges {
            self.add_merge(
                CellAddr::new(dest.col + dc0, dest.row + dr0),
                CellAddr::new(dest.col + dc1, dest.row + dr1),
            );
        }
        self.recalc();
        true
    }

    /// Fill down (Ctrl+D semantics): copy the top row of
    /// `a..=b` into every row below it, translating formula
    /// refs per target row. Fill right is the transpose. No
    /// series extrapolation (numbers copy as-is, unlike a
    /// drag fill-handle with a two-cell pattern). Refused
    /// when the rectangle is one row/column tall/wide, too
    /// large, or intersects a merged range. One undo step.
    pub fn fill_down(&mut self, a: CellAddr, b: CellAddr) -> bool {
        self.fill(a, b, true)
    }
    pub fn fill_right(&mut self, a: CellAddr, b: CellAddr) -> bool {
        self.fill(a, b, false)
    }
    fn fill(&mut self, a: CellAddr, b: CellAddr, down: bool) -> bool {
        let lo = CellAddr::new(a.col.min(b.col), a.row.min(b.row));
        let hi = CellAddr::new(a.col.max(b.col), a.row.max(b.row));
        let (width, height) = (hi.col - lo.col + 1, hi.row - lo.row + 1);
        if (down && height < 2)
            || (!down && width < 2)
            || u64::from(width) * u64::from(height) > MAX_CLIPBOARD_CELLS
            || self.merges.iter().any(|(mlo, mhi)| {
                mlo.col <= hi.col && mhi.col >= lo.col && mlo.row <= hi.row && mhi.row >= lo.row
            })
        {
            return false;
        }
        // Snapshot the source line first so targets never feed
        // back into later targets.
        let source: Vec<Option<Cell>> = if down {
            (lo.col..=hi.col)
                .map(|col| self.cells.get(&CellAddr::new(col, lo.row)).cloned())
                .collect()
        } else {
            (lo.row..=hi.row)
                .map(|row| self.cells.get(&CellAddr::new(lo.col, row)).cloned())
                .collect()
        };
        self.checkpoint();
        if down {
            for row in lo.row + 1..=hi.row {
                for (i, cell) in source.iter().enumerate() {
                    let addr = CellAddr::new(lo.col + i as u32, row);
                    match cell {
                        Some(cell) => {
                            let mut cell = cell.clone();
                            if cell.is_formula() {
                                cell.input = translate_formula(
                                    &cell.input,
                                    0,
                                    i64::from(row) - i64::from(lo.row),
                                );
                            }
                            self.cells.insert(addr, cell);
                        }
                        None => {
                            self.cells.remove(&addr);
                        }
                    }
                }
            }
        } else {
            for col in lo.col + 1..=hi.col {
                for (i, cell) in source.iter().enumerate() {
                    let addr = CellAddr::new(col, lo.row + i as u32);
                    match cell {
                        Some(cell) => {
                            let mut cell = cell.clone();
                            if cell.is_formula() {
                                cell.input = translate_formula(
                                    &cell.input,
                                    i64::from(col) - i64::from(lo.col),
                                    0,
                                );
                            }
                            self.cells.insert(addr, cell);
                        }
                        None => {
                            self.cells.remove(&addr);
                        }
                    }
                }
            }
        }
        self.recalc();
        true
    }

    /// Insert a blank row at `at`, shifting cells down and
    /// rewriting formula row refs at/after `at`.
    pub fn insert_row(&mut self, at: u32) {
        self.checkpoint();
        let old = std::mem::take(&mut self.cells);
        for (addr, mut cell) in old {
            if cell.is_formula() {
                cell.input = shift_formula_refs(&cell.input, 0, at, 1);
            }
            let addr = if addr.row >= at {
                CellAddr::new(addr.col, addr.row + 1)
            } else {
                addr
            };
            self.cells.insert(addr, cell);
        }
        for (a, b) in &mut self.merges {
            if a.row >= at {
                a.row += 1;
            }
            if b.row >= at {
                b.row += 1;
            }
        }
        for named in self.names.values_mut() {
            if named.lo.row >= at {
                named.lo.row += 1;
            }
            if named.hi.row >= at {
                named.hi.row += 1;
            }
        }
        for rule in &mut self.cf_rules {
            if rule.lo.row >= at {
                rule.lo.row += 1;
            }
            if rule.hi.row >= at {
                rule.hi.row += 1;
            }
            match &mut rule.kind {
                CfKind::Formula(expr) => *expr = shift_formula_refs(expr, 0, at, 1),
                CfKind::CellIs { value, value2, .. } => {
                    *value = shift_formula_refs(value, 0, at, 1);
                    if let Some(v2) = value2 {
                        *v2 = shift_formula_refs(v2, 0, at, 1);
                    }
                }
                _ => {}
            }
        }
        for rule in &mut self.dv_rules {
            if rule.lo.row >= at {
                rule.lo.row += 1;
            }
            if rule.hi.row >= at {
                rule.hi.row += 1;
            }
            dv_shift_kind(&mut rule.kind, |text| shift_formula_refs(text, 0, at, 1));
            if let DvKind::ListRange { lo, hi } = &mut rule.kind {
                if lo.row >= at {
                    lo.row += 1;
                }
                if hi.row >= at {
                    hi.row += 1;
                }
            }
        }
        self.recalc();
    }
    /// Delete row `at`, shifting cells up. Formula refs below the
    /// row shift up; a standalone ref to the deleted row becomes
    /// `#REF!` (honest error, never a silently wrong value), while
    /// a range endpoint on the deleted row keeps its row number so
    /// the range shrinks onto the row that slides into place.
    pub fn delete_row(&mut self, at: u32) {
        self.checkpoint();
        let old = std::mem::take(&mut self.cells);
        for (addr, mut cell) in old {
            if addr.row == at {
                continue;
            }
            if cell.is_formula() {
                cell.input = rewrite_refs(&cell.input, |a, other| {
                    if a.row < at || (a.row == at && other.is_some_and(|o| o.row != at)) {
                        Some(a)
                    } else if a.row == at {
                        None
                    } else {
                        Some(CellAddr::new(a.col, a.row - 1))
                    }
                });
            }
            let addr = if addr.row > at {
                CellAddr::new(addr.col, addr.row - 1)
            } else {
                addr
            };
            self.cells.insert(addr, cell);
        }
        self.merges.retain_mut(|(a, b)| {
            if a.row == at && b.row == at {
                return false; // whole merge on the deleted row
            }
            if a.row > at {
                a.row -= 1;
            }
            if b.row >= at && b.row > a.row {
                b.row -= 1;
            }
            *a != *b
        });
        self.names.retain(|_, named| {
            if named.lo.row == at && named.hi.row == at {
                return false; // whole named range deleted
            }
            if named.lo.row > at {
                named.lo.row -= 1;
            }
            if named.hi.row >= at && named.hi.row > named.lo.row {
                named.hi.row -= 1;
            }
            true
        });
        self.cf_rules.retain_mut(|rule| {
            if rule.lo.row == at && rule.hi.row == at {
                return false;
            }
            if rule.lo.row > at {
                rule.lo.row -= 1;
            }
            if rule.hi.row >= at && rule.hi.row > rule.lo.row {
                rule.hi.row -= 1;
            }
            match &mut rule.kind {
                CfKind::Formula(expr) => {
                    *expr = rewrite_refs(expr, |a, other| {
                        if a.row < at || (a.row == at && other.is_some_and(|o| o.row != at)) {
                            Some(a)
                        } else if a.row == at {
                            None
                        } else {
                            Some(CellAddr::new(a.col, a.row - 1))
                        }
                    })
                }
                CfKind::CellIs { value, value2, .. } => {
                    let shift = |text: &str| {
                        rewrite_refs(text, |a, other| {
                            if a.row < at || (a.row == at && other.is_some_and(|o| o.row != at)) {
                                Some(a)
                            } else if a.row == at {
                                None
                            } else {
                                Some(CellAddr::new(a.col, a.row - 1))
                            }
                        })
                    };
                    *value = shift(value);
                    if let Some(v2) = value2 {
                        *v2 = shift(v2);
                    }
                }
                _ => {}
            }
            true
        });
        self.dv_rules.retain_mut(|rule| {
            if rule.lo.row == at && rule.hi.row == at {
                return false;
            }
            if rule.lo.row > at {
                rule.lo.row -= 1;
            }
            if rule.hi.row >= at && rule.hi.row > rule.lo.row {
                rule.hi.row -= 1;
            }
            dv_shift_kind(&mut rule.kind, |text| {
                rewrite_refs(text, |a, other| {
                    if a.row < at || (a.row == at && other.is_some_and(|o| o.row != at)) {
                        Some(a)
                    } else if a.row == at {
                        None
                    } else {
                        Some(CellAddr::new(a.col, a.row - 1))
                    }
                })
            });
            if let DvKind::ListRange { lo, hi } = &mut rule.kind {
                if lo.row > at {
                    lo.row -= 1;
                }
                if hi.row >= at && hi.row > lo.row {
                    hi.row -= 1;
                }
            }
            true
        });
        if self.selected.row > at {
            self.selected.row -= 1;
        }
        self.recalc();
    }

    /// Delete column `at`, shifting cells left; formula refs are
    /// rewritten exactly as in `delete_row`.
    pub fn delete_col(&mut self, at: u32) {
        self.checkpoint();
        let old = std::mem::take(&mut self.cells);
        for (addr, mut cell) in old {
            if addr.col == at {
                continue;
            }
            if cell.is_formula() {
                cell.input = rewrite_refs(&cell.input, |a, other| {
                    if a.col < at || (a.col == at && other.is_some_and(|o| o.col != at)) {
                        Some(a)
                    } else if a.col == at {
                        None
                    } else {
                        Some(CellAddr::new(a.col - 1, a.row))
                    }
                });
            }
            let addr = if addr.col > at {
                CellAddr::new(addr.col - 1, addr.row)
            } else {
                addr
            };
            self.cells.insert(addr, cell);
        }
        self.merges.retain_mut(|(a, b)| {
            if a.col == at && b.col == at {
                return false; // whole merge on the deleted col
            }
            if a.col > at {
                a.col -= 1;
            }
            if b.col >= at && b.col > a.col {
                b.col -= 1;
            }
            *a != *b
        });
        self.names.retain(|_, named| {
            if named.lo.col == at && named.hi.col == at {
                return false;
            }
            if named.lo.col > at {
                named.lo.col -= 1;
            }
            if named.hi.col >= at && named.hi.col > named.lo.col {
                named.hi.col -= 1;
            }
            true
        });
        self.cf_rules.retain_mut(|rule| {
            if rule.lo.col == at && rule.hi.col == at {
                return false;
            }
            if rule.lo.col > at {
                rule.lo.col -= 1;
            }
            if rule.hi.col >= at && rule.hi.col > rule.lo.col {
                rule.hi.col -= 1;
            }
            match &mut rule.kind {
                CfKind::Formula(expr) => {
                    *expr = rewrite_refs(expr, |a, other| {
                        if a.col < at || (a.col == at && other.is_some_and(|o| o.col != at)) {
                            Some(a)
                        } else if a.col == at {
                            None
                        } else {
                            Some(CellAddr::new(a.col - 1, a.row))
                        }
                    })
                }
                CfKind::CellIs { value, value2, .. } => {
                    let shift = |text: &str| {
                        rewrite_refs(text, |a, other| {
                            if a.col < at || (a.col == at && other.is_some_and(|o| o.col != at)) {
                                Some(a)
                            } else if a.col == at {
                                None
                            } else {
                                Some(CellAddr::new(a.col - 1, a.row))
                            }
                        })
                    };
                    *value = shift(value);
                    if let Some(v2) = value2 {
                        *v2 = shift(v2);
                    }
                }
                _ => {}
            }
            true
        });
        self.col_widths.remove(&at);
        self.dv_rules.retain_mut(|rule| {
            if rule.lo.col == at && rule.hi.col == at {
                return false;
            }
            if rule.lo.col > at {
                rule.lo.col -= 1;
            }
            if rule.hi.col >= at && rule.hi.col > rule.lo.col {
                rule.hi.col -= 1;
            }
            dv_shift_kind(&mut rule.kind, |text| {
                rewrite_refs(text, |a, other| {
                    if a.col < at || (a.col == at && other.is_some_and(|o| o.col != at)) {
                        Some(a)
                    } else if a.col == at {
                        None
                    } else {
                        Some(CellAddr::new(a.col - 1, a.row))
                    }
                })
            });
            if let DvKind::ListRange { lo, hi } = &mut rule.kind {
                if lo.col > at {
                    lo.col -= 1;
                }
                if hi.col >= at && hi.col > lo.col {
                    hi.col -= 1;
                }
            }
            true
        });
        if self.selected.col > at {
            self.selected.col -= 1;
        }
        self.recalc();
    }

    /// Sort rows `[first..=last]` by the numeric/text value in
    /// `by_col` (stable). Formulas move with their row as text.
    pub fn sort_rows(&mut self, first: u32, last: u32, by_col: u32, ascending: bool) {
        if last <= first {
            return;
        }
        self.checkpoint();
        // Row order changes under a merge would corrupt it.
        self.merges.retain(|(a, b)| b.row < first || a.row > last);
        let max_col = self.used_range().map(|(c, _)| c).unwrap_or(by_col);
        let rows: Vec<Vec<Option<Cell>>> = (first..=last)
            .map(|r| {
                (0..=max_col)
                    .map(|c| self.cells.get(&CellAddr::new(c, r)).cloned())
                    .collect()
            })
            .collect();
        // Sort by the evaluated value, not the raw input text:
        // formula cells (e.g. line totals) must order numerically,
        // not lexicographically by their "=B2*C2" source.
        let keys: Vec<(u8, f64, String)> = (first..=last)
            .map(|r| {
                let mut visiting = HashSet::new();
                match self.eval_cell(CellAddr::new(by_col, r), &mut visiting) {
                    CellValue::Number(n) => (0, n, String::new()),
                    CellValue::Empty => (2, 0.0, String::new()),
                    other => (1, 0.0, other.display().to_lowercase()),
                }
            })
            .collect();
        let mut keyed: Vec<((u8, f64, String), Vec<Option<Cell>>)> =
            keys.into_iter().zip(rows).collect();
        keyed.sort_by(|a, b| {
            let ord = a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal);
            if ascending {
                ord
            } else {
                ord.reverse()
            }
        });
        let rows: Vec<Vec<Option<Cell>>> = keyed.into_iter().map(|(_, r)| r).collect();
        for r in first..=last {
            for c in 0..=max_col {
                self.cells.remove(&CellAddr::new(c, r));
            }
        }
        for (i, row) in rows.into_iter().enumerate() {
            for (c, cell) in row.into_iter().enumerate() {
                if let Some(cell) = cell {
                    self.cells
                        .insert(CellAddr::new(c as u32, first + i as u32), cell);
                }
            }
        }
        self.recalc();
    }

    /// Recompute every cell value. Formula cells evaluate
    /// recursively with memoisation; cycles yield `#CYCLE!`.
    ///
    /// Leap-25 dynamic arrays: after the scalar pass, every
    /// anchor-capable formula (a spill function, broadcast
    /// arithmetic over a range/spill, `INDEX` whole row/column,
    /// multi-column `XLOOKUP`, elementwise `ABS`/`IF`/...)
    /// evaluates as an array and lands as ghost values, or
    /// `#SPILL!` at the anchor when its rectangle is blocked
    /// by stored cells, a merge, or an earlier spill. Passes
    /// repeat until cache + spills are stable (bounded), so a
    /// formula reading a ghost cell, and spills feeding
    /// spills, converge; sheets without spills run one pass.
    pub fn recalc(&mut self) {
        self.recalc_inner(true);
    }

    /// `refresh_volatile` redraws `RANDARRAY`/`RAND` seeds;
    /// workbook fixpoint rounds after the first keep the
    /// generation so cross-sheet dependents converge on the
    /// same draw instead of chasing a moving one.
    fn recalc_inner(&mut self, refresh_volatile: bool) {
        if refresh_volatile {
            self.rand_generation = fresh_rand_generation() ^ self.rand_generation.rotate_left(17);
        }
        let mut prev: Option<(
            HashMap<CellAddr, CellValue>,
            BTreeMap<CellAddr, SpillInfo>,
            BTreeMap<CellAddr, CellValue>,
        )> = None;
        for _pass in 0..32 {
            self.cache.clear();
            let addrs: Vec<CellAddr> = self.cells.keys().copied().collect();
            for addr in &addrs {
                let mut visiting = HashSet::new();
                let v = self.eval_cell(*addr, &mut visiting);
                self.cache.insert(*addr, v);
            }
            let (spills, ghosts, anchor_values) = self.compute_spills();
            for (addr, value) in &ghosts {
                self.cache.insert(*addr, value.clone());
            }
            // The anchor shows the array's top-left (or the
            // array error, e.g. FILTER's #CALC!, which the
            // scalar pass could only call #VALUE!).
            for (addr, value) in &anchor_values {
                self.cache.insert(*addr, value.clone());
            }
            for info in spills.values() {
                if !info.landed() {
                    self.cache
                        .insert(info.anchor, CellValue::Error("#SPILL!".into()));
                }
            }
            let state = (self.cache.clone(), spills, ghosts);
            let stable = prev.as_ref() == Some(&state);
            let has_spills = !state.1.is_empty() || !self.spill_values.is_empty();
            self.spills = state.1.clone();
            self.spill_values = state.2.clone();
            if stable || !has_spills {
                break;
            }
            prev = Some(state);
        }
    }

    /// Evaluate every anchor-capable formula as an array and
    /// place the results. Anchors are processed in address
    /// order; an earlier landed spill wins its rectangle and
    /// a later overlapping spill is obstructed, as in Excel.
    fn compute_spills(
        &self,
    ) -> (
        BTreeMap<CellAddr, SpillInfo>,
        BTreeMap<CellAddr, CellValue>,
        BTreeMap<CellAddr, CellValue>,
    ) {
        let mut spills: BTreeMap<CellAddr, SpillInfo> = BTreeMap::new();
        let mut ghosts: BTreeMap<CellAddr, CellValue> = BTreeMap::new();
        let mut anchor_values: BTreeMap<CellAddr, CellValue> = BTreeMap::new();
        for (anchor, cell) in &self.cells {
            if !cell.is_formula() {
                continue;
            }
            let Ok(expr) = parse_formula(&cell.input[1..]) else {
                continue;
            };
            if !is_anchor_expr(&expr) {
                continue;
            }
            let mut visiting = HashSet::new();
            visiting.insert(*anchor);
            eval_cell_push(*anchor);
            let grid = match self.eval_array(&expr, &mut visiting) {
                Ok(grid) => grid,
                Err(e) => {
                    // Spill functions refuse scalar context, so
                    // their real error (#CALC!, #N/A, ...) is
                    // named here; other anchor forms already
                    // got a scalar verdict.
                    if is_dynamic_call(&expr) {
                        anchor_values.insert(*anchor, CellValue::Error(e));
                    }
                    eval_cell_pop();
                    continue;
                }
            };
            eval_cell_pop();
            anchor_values.insert(*anchor, grid.rows[0][0].clone());
            if grid.height() == 1 && grid.width() == 1 {
                // A 1x1 dynamic-array result still owns its
                // spill rectangle, so `A1#` resolves (Excel);
                // a 1x1 range/name formula is not a spill.
                if is_dynamic_call(&expr) {
                    spills.insert(
                        *anchor,
                        SpillInfo {
                            anchor: *anchor,
                            rows: 1,
                            cols: 1,
                            obstructed_by: Vec::new(),
                        },
                    );
                }
                continue;
            }
            let (rows, cols) = (grid.height() as u32, grid.width() as u32);
            let mut obstructed_by: Vec<CellAddr> = Vec::new();
            if anchor.col + cols - 1 > 16_383 || anchor.row + rows - 1 > 1_048_575 {
                obstructed_by.push(*anchor);
            } else {
                for row in anchor.row..anchor.row + rows {
                    for col in anchor.col..anchor.col + cols {
                        let addr = CellAddr::new(col, row);
                        if addr == *anchor {
                            continue;
                        }
                        let stored = self
                            .cells
                            .get(&addr)
                            .is_some_and(|c| !c.input.trim().is_empty());
                        let merged = self.merges.iter().any(|(lo, hi)| {
                            addr.col >= lo.col
                                && addr.col <= hi.col
                                && addr.row >= lo.row
                                && addr.row <= hi.row
                        });
                        if (stored || merged || ghosts.contains_key(&addr))
                            && obstructed_by.len() < 16
                        {
                            obstructed_by.push(addr);
                        }
                    }
                }
                // A merge covering the anchor itself also blocks.
                if self.merges.iter().any(|(lo, hi)| {
                    anchor.col >= lo.col
                        && anchor.col <= hi.col
                        && anchor.row >= lo.row
                        && anchor.row <= hi.row
                }) && obstructed_by.is_empty()
                {
                    obstructed_by.push(*anchor);
                }
            }
            let info = SpillInfo {
                anchor: *anchor,
                rows,
                cols,
                obstructed_by,
            };
            if info.landed() {
                for (r, row) in grid.rows.iter().enumerate() {
                    for (c, value) in row.iter().enumerate() {
                        let addr = CellAddr::new(anchor.col + c as u32, anchor.row + r as u32);
                        if addr != *anchor {
                            ghosts.insert(addr, value.clone());
                        }
                    }
                }
            }
            spills.insert(*anchor, info);
        }
        (spills, ghosts, anchor_values)
    }
}

/// Outcome of [`recalc_workbook`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WorkbookRecalc {
    /// Fixpoint rounds run (1 = no cross-sheet change).
    pub rounds: usize,
    /// Formula cells in a cross-sheet (or mixed) reference
    /// cycle, as (sheet name, address); their value is
    /// `#CYCLE!`. Local-only cycles keep the evaluator's own
    /// `#CYCLE!` and are not listed here.
    pub cycle_cells: Vec<(String, CellAddr)>,
    /// Sheet names referenced by formulas but not present in
    /// the workbook (those refs evaluate to `#REF!`), sorted.
    pub missing_sheets: Vec<String>,
    /// Duplicate sheet names (case-insensitive): cross-sheet
    /// refs resolve to the first, and the duplication is named
    /// here rather than silently accepted.
    pub duplicate_sheets: Vec<String>,
}

impl WorkbookRecalc {
    pub fn summary(&self) -> String {
        format!(
            "{} round(s), {} cycle cell(s), {} missing sheet(s), {} duplicate sheet name(s)",
            self.rounds,
            self.cycle_cells.len(),
            self.missing_sheets.len(),
            self.duplicate_sheets.len()
        )
    }
}

/// Every (sheet, addr) a formula references, ranges expanded
/// (capped), names resolved against the owning sheet's names
/// for local names and the workbook for qualified names.
/// `own` is the sheet the formula lives on.
fn workbook_dependencies(e: &Expr, own: usize, sheets: &[Sheet], out: &mut Vec<(usize, CellAddr)>) {
    workbook_dependencies_scoped(e, own, sheets, &HashSet::new(), out)
}

fn workbook_dependencies_scoped(
    e: &Expr,
    own: usize,
    sheets: &[Sheet],
    bound: &HashSet<String>,
    out: &mut Vec<(usize, CellAddr)>,
) {
    let sheet_index = |name: &str| {
        sheets
            .iter()
            .position(|sh| sh.name.eq_ignore_ascii_case(name))
    };
    match e {
        Expr::Ref(sheet, addr) | Expr::SpillRef(sheet, addr) => {
            let idx = match sheet {
                None => Some(own),
                Some(name) => sheet_index(name),
            };
            if let Some(idx) = idx {
                out.push((idx, *addr));
            }
        }
        Expr::Range(sheet, a, b) => {
            let idx = match sheet {
                None => Some(own),
                Some(name) => sheet_index(name),
            };
            if let Some(idx) = idx {
                expand_range_deps(idx, *a, *b, out);
            }
        }
        Expr::Range3d(first, last, a, b) => {
            if let (Some(i), Some(j)) = (sheet_index(first), sheet_index(last)) {
                for idx in i.min(j)..=i.max(j) {
                    expand_range_deps(idx, *a, *b, out);
                    if out.len() > 100_000 {
                        return;
                    }
                }
            }
        }
        Expr::Name(sheet, name) => {
            if sheet.is_none() && bound.contains(&name.to_ascii_uppercase()) {
                return;
            }
            let idx = match sheet {
                None => Some(own),
                Some(name) => sheet_index(name),
            };
            if let Some(idx) = idx {
                if let Some(named) = sheets[idx].named_range(name) {
                    let (lo, hi) = (named.lo, named.hi);
                    expand_range_deps(idx, lo, hi, out);
                }
            }
        }
        Expr::Neg(x) | Expr::Percent(x) | Expr::Implicit(x) => {
            workbook_dependencies_scoped(x, own, sheets, bound, out)
        }
        Expr::Bin(a, _, b) => {
            workbook_dependencies_scoped(a, own, sheets, bound, out);
            workbook_dependencies_scoped(b, own, sheets, bound, out);
        }
        Expr::Invoke(callee, args) => {
            workbook_dependencies_scoped(callee, own, sheets, bound, out);
            for a in args {
                workbook_dependencies_scoped(a, own, sheets, bound, out);
            }
        }
        Expr::Lambda { params, body, .. } => {
            let mut inner = bound.clone();
            inner.extend(params.iter().map(|(n, _)| n.to_ascii_uppercase()));
            workbook_dependencies_scoped(body, own, sheets, &inner, out);
        }
        Expr::Call(name, args) if name == "LET" && args.len() >= 3 && args.len() % 2 == 1 => {
            let mut inner = bound.clone();
            for pair in args[..args.len() - 1].chunks(2) {
                workbook_dependencies_scoped(&pair[1], own, sheets, &inner, out);
                if let Expr::Name(None, var) = &pair[0] {
                    inner.insert(var.to_ascii_uppercase());
                }
            }
            workbook_dependencies_scoped(&args[args.len() - 1], own, sheets, &inner, out);
        }
        Expr::Call(name, args) if name == "LAMBDA" && !args.is_empty() => {
            let mut inner = bound.clone();
            for param in &args[..args.len() - 1] {
                if let Some((var, _)) = lambda_param_name(param) {
                    inner.insert(var.to_ascii_uppercase());
                }
            }
            workbook_dependencies_scoped(&args[args.len() - 1], own, sheets, &inner, out);
        }
        Expr::Call(name, _) if name == "ISOMITTED" => {}
        Expr::Call(_, args) => {
            for a in args {
                workbook_dependencies_scoped(a, own, sheets, bound, out);
            }
        }
        _ => {}
    }
}

fn expand_range_deps(idx: usize, a: CellAddr, b: CellAddr, out: &mut Vec<(usize, CellAddr)>) {
    for row in a.row.min(b.row)..=a.row.max(b.row) {
        for col in a.col.min(b.col)..=a.col.max(b.col) {
            out.push((idx, CellAddr::new(col, row)));
            if out.len() > 100_000 {
                return;
            }
        }
    }
}

/// Sheet names a formula qualifies refs with (for missing-sheet
/// reporting), including 3-D endpoints.
fn qualified_sheet_names(e: &Expr, out: &mut Vec<String>) {
    match e {
        Expr::Ref(Some(s), _)
        | Expr::SpillRef(Some(s), _)
        | Expr::Range(Some(s), ..)
        | Expr::Name(Some(s), _) => out.push(s.clone()),
        Expr::Range3d(first, last, ..) => {
            out.push(first.clone());
            out.push(last.clone());
        }
        Expr::Neg(x) | Expr::Percent(x) | Expr::Implicit(x) => qualified_sheet_names(x, out),
        Expr::Bin(a, _, b) => {
            qualified_sheet_names(a, out);
            qualified_sheet_names(b, out);
        }
        Expr::Invoke(callee, args) => {
            qualified_sheet_names(callee, out);
            for a in args {
                qualified_sheet_names(a, out);
            }
        }
        Expr::Lambda { body, .. } => qualified_sheet_names(body, out),
        Expr::Call(_, args) => {
            for a in args {
                qualified_sheet_names(a, out);
            }
        }
        _ => {}
    }
}

/// Recalculate a whole workbook so cross-sheet formulas
/// (`Sheet2!A1`, `SUM(Sheet2!A1:A9)`, `Sheet1:Sheet3!A1`,
/// `Sheet2!DefinedName`) resolve (Leap-23).
///
/// Mechanism, honestly: each sheet keeps a snapshot of the
/// other sheets' computed values (`linked`); recalc runs in
/// fixpoint rounds (install snapshots, recalc each sheet)
/// until no cache changes, bounded by sheet count + 2 rounds
/// — a dependency chain can cross each sheet at most once
/// without being a cycle. Reference cycles that span sheets
/// are found up front on the workbook dependency graph
/// (Tarjan SCC over formula cells) and forced to `#CYCLE!`
/// every round, so dependents propagate the error instead of
/// oscillating; local-only cycles keep the evaluator's own
/// `#CYCLE!`. Refs to absent sheets are `#REF!` and named in
/// the report. Single-sheet `recalc()` afterwards reuses the
/// last linked snapshot (stale until the next workbook
/// recalc — the UI runs one after every edit).
pub fn recalc_workbook(sheets: &mut [Sheet]) -> WorkbookRecalc {
    let mut report = WorkbookRecalc::default();
    if sheets.is_empty() {
        return report;
    }
    let order: Vec<String> = sheets.iter().map(|s| s.name.clone()).collect();
    for (i, name) in order.iter().enumerate() {
        if order[..i].iter().any(|n| n.eq_ignore_ascii_case(name))
            && !report
                .duplicate_sheets
                .iter()
                .any(|n| n.eq_ignore_ascii_case(name))
        {
            report.duplicate_sheets.push(name.clone());
        }
    }
    // Missing qualified sheets + cycle graph over formula cells.
    let mut nodes: Vec<(usize, CellAddr)> = Vec::new();
    let mut node_index: std::collections::HashMap<(usize, CellAddr), usize> =
        std::collections::HashMap::new();
    for (i, sheet) in sheets.iter().enumerate() {
        for (addr, cell) in &sheet.cells {
            if cell.is_formula() {
                node_index.insert((i, *addr), nodes.len());
                nodes.push((i, *addr));
            }
        }
    }
    let mut edges: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    let mut missing: Vec<String> = Vec::new();
    for (n, &(i, addr)) in nodes.iter().enumerate() {
        let input = sheets[i].cells[&addr].input.clone();
        let Ok(expr) = parse_formula(&input[1..]) else {
            continue;
        };
        let mut names = Vec::new();
        qualified_sheet_names(&expr, &mut names);
        for name in names {
            if !order.iter().any(|o| o.eq_ignore_ascii_case(&name))
                && !missing.iter().any(|m| m.eq_ignore_ascii_case(&name))
            {
                missing.push(name);
            }
        }
        let mut deps = Vec::new();
        workbook_dependencies(&expr, i, sheets, &mut deps);
        let mut seen = std::collections::HashSet::new();
        for dep in deps {
            if let Some(&m) = node_index.get(&dep) {
                if seen.insert(m) {
                    edges[n].push(m);
                }
            }
        }
    }
    missing.sort();
    report.missing_sheets = missing;
    // Tarjan SCC (iterative): components of size > 1, plus
    // self-loops, are cycles. Only components spanning more
    // than one sheet are forced here; a single-sheet component
    // is the evaluator's own #CYCLE! already.
    let cycle_nodes = tarjan_cycle_nodes(&edges);
    let mut forced: Vec<(usize, CellAddr)> = Vec::new();
    {
        let mut by_component: std::collections::HashMap<usize, Vec<usize>> =
            std::collections::HashMap::new();
        for (node, comp) in &cycle_nodes {
            by_component.entry(*comp).or_default().push(*node);
        }
        for members in by_component.values() {
            let spans_sheets = members.iter().any(|&m| nodes[m].0 != nodes[members[0]].0);
            if spans_sheets {
                for &m in members {
                    forced.push(nodes[m]);
                    report
                        .cycle_cells
                        .push((order[nodes[m].0].clone(), nodes[m].1));
                }
            }
        }
    }
    report.cycle_cells.sort();
    // Fixpoint rounds.
    let max_rounds = sheets.len() + 2;
    for round in 1..=max_rounds {
        report.rounds = round;
        let before: Vec<std::collections::HashMap<CellAddr, CellValue>> =
            sheets.iter().map(|s| s.cache.clone()).collect();
        // Install linked snapshots from current caches. On the
        // first round caches may be empty/stale; each sheet
        // recalcs below and later rounds converge.
        let snapshots: Vec<LinkedSheet> = sheets
            .iter()
            .map(|s| LinkedSheet {
                name: s.name.clone(),
                values: s.cache.iter().map(|(a, v)| (*a, v.clone())).collect(),
                names: s.names.clone(),
                spills: s.spills.clone(),
            })
            .collect();
        for (i, sheet) in sheets.iter_mut().enumerate() {
            sheet.workbook_order = order.clone();
            sheet.linked = snapshots
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, l)| l.clone())
                .collect();
            sheet.recalc_inner(round == 1);
        }
        for &(i, addr) in &forced {
            sheets[i]
                .cache
                .insert(addr, CellValue::Error("#CYCLE!".into()));
        }
        let unchanged = sheets.iter().zip(&before).all(|(s, b)| &s.cache == b);
        if unchanged && round > 1 {
            break;
        }
        if round == max_rounds {
            break;
        }
    }
    report
}

/// Iterative Tarjan: returns (node, component id) for nodes in
/// a cycle (SCC size > 1 or a self-loop).
fn tarjan_cycle_nodes(edges: &[Vec<usize>]) -> Vec<(usize, usize)> {
    let n = edges.len();
    let mut index = vec![usize::MAX; n];
    let mut low = vec![0usize; n];
    let mut on_stack = vec![false; n];
    let mut stack: Vec<usize> = Vec::new();
    let mut next_index = 0usize;
    let mut comp_id = 0usize;
    let mut out = Vec::new();
    for start in 0..n {
        if index[start] != usize::MAX {
            continue;
        }
        // (node, next edge cursor)
        let mut work: Vec<(usize, usize)> = vec![(start, 0)];
        while let Some(&(v, cursor)) = work.last() {
            if cursor == 0 {
                index[v] = next_index;
                low[v] = next_index;
                next_index += 1;
                stack.push(v);
                on_stack[v] = true;
            }
            if cursor < edges[v].len() {
                let w = edges[v][cursor];
                work.last_mut().unwrap().1 += 1;
                if index[w] == usize::MAX {
                    work.push((w, 0));
                } else if on_stack[w] {
                    low[v] = low[v].min(index[w]);
                }
            } else {
                work.pop();
                if let Some(&(parent, _)) = work.last() {
                    low[parent] = low[parent].min(low[v]);
                }
                if low[v] == index[v] {
                    let mut members = Vec::new();
                    loop {
                        let w = stack.pop().unwrap();
                        on_stack[w] = false;
                        members.push(w);
                        if w == v {
                            break;
                        }
                    }
                    let self_loop = members.len() == 1 && edges[v].contains(&v);
                    if members.len() > 1 || self_loop {
                        for m in members {
                            out.push((m, comp_id));
                        }
                        comp_id += 1;
                    }
                }
            }
        }
    }
    out
}

/// A value as a literal expression (elementwise broadcast).
fn literal_expr(v: &CellValue) -> Expr {
    match v {
        CellValue::Number(n) => Expr::Num(*n),
        CellValue::Text(t) => Expr::Str(t.clone()),
        CellValue::Bool(b) => Expr::Bool(*b),
        CellValue::Error(e) => Expr::Err(e.clone()),
        CellValue::Empty => Expr::Num(0.0),
    }
}

/// Broadcast shape (Leap-26): a 1-wide axis stretches, and a
/// genuine size mismatch pads the shorter side with `#N/A`
/// to the larger extent, as in Excel (`{1;2;3}+{10;20}` is
/// `11, 22, #N/A`) — Leap-25 refused the whole array.
/// A fresh volatile seed from OS time, process id and a
/// process-wide counter (two sheets created in the same
/// nanosecond still differ). No external entropy crate: the
/// clock + pid + counter is the honest std-only source, and
/// spreadsheet randomness needs no cryptographic quality.
fn fresh_rand_generation() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut z = nanos
        ^ (u64::from(std::process::id()) << 32)
        ^ COUNTER.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
    // SplitMix64 finaliser so nearby seeds decorrelate.
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

thread_local! {
    /// Stack of formula cells currently evaluating (Leap-26),
    /// innermost last, each with its volatile-draw sequence.
    /// Implicit intersection (`@`, legacy scalar ranges),
    /// `ROW()`/`COLUMN()` with no argument, and the
    /// `RANDARRAY`/`RAND` seed all need "the cell this
    /// formula lives in", which the recursive evaluator
    /// otherwise does not carry. A referenced formula pushes
    /// its own cell, so its `@` and its random draw are
    /// relative to itself, never to the referencing cell.
    static EVAL_CELLS: std::cell::RefCell<Vec<(CellAddr, u64)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn eval_cell_push(addr: CellAddr) {
    EVAL_CELLS.with(|c| {
        let mut stack = c.borrow_mut();
        if stack.is_empty() {
            // Fresh LAMBDA invocation budget per top-level
            // cell evaluation tree (Leap-50).
            LAMBDA_CALLS.with(|n| n.set(0));
        }
        stack.push((addr, 0));
    });
}

thread_local! {
    /// Nested LAMBDA invocation depth and total invocations
    /// in the current top-level evaluation (Leap-50):
    /// recursive/hostile lambdas (`LAMBDA(x,x(x))` applied
    /// to itself, exponential fib) refuse `#NUM!` instead
    /// of overflowing the stack or hanging the recalc.
    static LAMBDA_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LAMBDA_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// Fresh self-reference marker counter for recursive
    /// LET-bound lambdas (Leap-50).
    static LAMBDA_MARKER: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Most nested LAMBDA invocations (recursion depth).
const MAX_LAMBDA_DEPTH: usize = 96;
/// Most LAMBDA invocations in one top-level cell
/// evaluation (a 100,000-cell MAP is well inside this).
const MAX_LAMBDA_CALLS: u64 = 2_000_000;
fn eval_cell_pop() {
    EVAL_CELLS.with(|c| {
        c.borrow_mut().pop();
    });
}
/// The innermost formula cell being evaluated, if any.
fn host_cell() -> Option<CellAddr> {
    EVAL_CELLS.with(|c| c.borrow().last().map(|(a, _)| *a))
}
/// Next volatile-draw sequence number for the innermost
/// formula cell (two RANDARRAYs in one formula differ; the
/// same formula re-evaluated in the same recalc repeats).
fn volatile_seq() -> u64 {
    EVAL_CELLS.with(|c| {
        let mut stack = c.borrow_mut();
        match stack.last_mut() {
            Some((_, seq)) => {
                let out = *seq;
                *seq += 1;
                out
            }
            None => 0,
        }
    })
}

/// One value as `VALUETOTEXT` renders it. Concise is the
/// General display; strict quotes text (doubling embedded
/// quotes) so the result parses back in the formula bar,
/// while numbers, booleans and errors stay bare. A blank
/// coerces to `0` in both formats, as in Excel; an error
/// value becomes its code as text, never an error result.
fn value_to_text(v: &CellValue, strict: bool) -> String {
    match v {
        CellValue::Empty => "0".into(),
        CellValue::Text(t) if strict => format!("\"{}\"", t.replace('"', "\"\"")),
        other => other.display(),
    }
}

/// `ARRAYTOTEXT` over a grid: concise is the row-major
/// `, `-joined list in one cell; strict is the array-constant
/// spelling `{a,b;c,d}` with quoted text. Excel's 32,767-char
/// cell limit is an honest `#VALUE!`, not truncation (the
/// same rule `TEXTJOIN` uses).
fn array_to_text(grid: &ArrayGrid, strict: bool) -> Result<String, String> {
    let out = if strict {
        let rows: Vec<String> = grid
            .rows
            .iter()
            .map(|row| {
                row.iter()
                    .map(|v| value_to_text(v, true))
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .collect();
        format!("{{{}}}", rows.join(";"))
    } else {
        grid.flatten()
            .iter()
            .map(|v| value_to_text(v, false))
            .collect::<Vec<_>>()
            .join(", ")
    };
    if out.chars().count() > 32_767 {
        return Err("#VALUE!".into());
    }
    Ok(out)
}

/// `TEXTBEFORE` / `TEXTAFTER` core (Excel semantics):
/// `instance` counts delimiter occurrences from the front
/// (positive) or the back (negative, scanning from the end
/// so overlapping delimiters segment in reverse); several
/// delimiters may be given and the earliest (from the back:
/// latest-ending) match wins, longest first at one position,
/// occurrences never overlap. `match_end` adds the end of
/// the text as one extra virtual occurrence. An empty
/// delimiter matches immediately: before is empty from the
/// front / the whole text from the back, after the reverse.
/// Returns `None` when the requested occurrence does not
/// exist (the caller applies `if_not_found` / `#N/A`).
/// Case-insensitive matching folds with Unicode lowercase;
/// indices are Unicode scalar positions, so a match never
/// splits a character.
fn text_before_after(
    before: bool,
    text: &str,
    delimiters: &[String],
    instance: i64,
    case_insensitive: bool,
    match_end: bool,
) -> Option<String> {
    let chars: Vec<char> = text.chars().collect();
    if delimiters.iter().any(|d| d.is_empty()) {
        return Some(match (before, instance > 0) {
            (true, true) | (false, false) => String::new(),
            _ => text.to_string(),
        });
    }
    let fold = |c: char| -> Vec<char> {
        if case_insensitive {
            c.to_lowercase().collect()
        } else {
            vec![c]
        }
    };
    let folded: Vec<Vec<char>> = chars.iter().map(|c| fold(*c)).collect();
    let delims: Vec<Vec<char>> = delimiters.iter().map(|d| d.chars().collect()).collect();
    // Every (start, end) occurrence, overlaps included;
    // selection below picks the non-overlapping sequence in
    // the scan direction.
    let mut occurrences: Vec<(usize, usize)> = Vec::new();
    for delim in &delims {
        if delim.len() > chars.len() {
            continue;
        }
        let folded_delim: Vec<Vec<char>> = delim.iter().map(|c| fold(*c)).collect();
        for start in 0..=chars.len() - delim.len() {
            if folded[start..start + delim.len()] == folded_delim[..] {
                occurrences.push((start, start + delim.len()));
            }
        }
    }
    if match_end {
        occurrences.push((chars.len(), chars.len()));
    }
    let mut selected: Vec<(usize, usize)> = Vec::new();
    if instance > 0 {
        occurrences.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
        let mut cursor = 0usize;
        for (start, end) in occurrences {
            if start >= cursor {
                selected.push((start, end));
                cursor = end;
            }
        }
        let (start, end) = selected.get(instance as usize - 1)?;
        Some(
            if before {
                &chars[..*start]
            } else {
                &chars[*end..]
            }
            .iter()
            .collect(),
        )
    } else {
        occurrences.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let mut cursor = chars.len();
        for (start, end) in occurrences {
            if end <= cursor {
                selected.push((start, end));
                cursor = start;
            }
        }
        let (start, end) = selected.get(instance.unsigned_abs() as usize - 1)?;
        Some(
            if before {
                &chars[..*start]
            } else {
                &chars[*end..]
            }
            .iter()
            .collect(),
        )
    }
}

/// First-match `REGEXEXTRACT` (return_mode 0) for one
/// compiled pattern: the matched text, `#N/A` when the
/// pattern does not match, `#VALUE!` when matching exhausts
/// its step budget.
fn regex_extract_first(re: &crate::regex_funcs::Regex, text: &str) -> Result<CellValue, String> {
    match re.find_first(text) {
        Ok(Some(m)) => Ok(CellValue::Text(crate::regex_funcs::slice_chars(
            text, m.start, m.end,
        ))),
        Ok(None) => Err("#N/A".into()),
        Err(()) => Err("#VALUE!".into()),
    }
}

/// One broadcast element of mode-0 `REGEXEXTRACT`.
fn regex_extract_scalar(
    text_value: &CellValue,
    pattern_value: &CellValue,
    case_insensitive: bool,
) -> Result<CellValue, String> {
    if let CellValue::Error(e) = text_value {
        return Err(e.clone());
    }
    if let CellValue::Error(e) = pattern_value {
        return Err(e.clone());
    }
    let re = crate::regex_funcs::Regex::compile(&pattern_value.display(), case_insensitive)
        .map_err(|_| "#VALUE!".to_string())?;
    regex_extract_first(&re, &text_value.display())
}

fn broadcast_dims(a: &ArrayGrid, b: &ArrayGrid) -> Result<(usize, usize), String> {
    let rows = a.height().max(b.height());
    let cols = a.width().max(b.width());
    if rows.saturating_mul(cols) > spill::MAX_SPILL_CELLS {
        return Err("#VALUE!".into());
    }
    Ok((rows, cols))
}

fn broadcast_get(grid: &ArrayGrid, row: usize, col: usize) -> CellValue {
    let r = if grid.height() == 1 { 0 } else { row };
    let c = if grid.width() == 1 { 0 } else { col };
    if r >= grid.height() || c >= grid.width() {
        return CellValue::Error("#N/A".into());
    }
    grid.rows[r][c].clone()
}

// ---------------- LET / LAMBDA family (Leap-50) ----------------
//
// `LET`, `LAMBDA`, `MAP`, `REDUCE`, `SCAN`, `BYROW`,
// `BYCOL`, `MAKEARRAY` and `ISOMITTED` were entirely
// absent. The engine is closure-by-substitution: a bound
// variable's materialised value (scalar literal, array
// constant grid, or `Expr::Lambda` with its own captures
// already substituted in) replaces the variable in the
// body, respecting inner LET/LAMBDA shadowing. A
// LET-bound lambda may call itself by its binding name
// (recursive LAMBDA): the self-reference becomes a
// unique marker name that each invocation substitutes
// with the lambda itself, so no cyclic value is needed.
// Nested invocation depth and total invocations per
// top-level cell are capped (`#NUM!`), so hostile
// self-application or exponential recursion refuses
// instead of hanging or overflowing the stack.

/// Substitute bound variables (uppercase name ->
/// materialised value) and ISOMITTED verdicts into `e`,
/// respecting inner LET/LAMBDA shadowing: a LET value
/// sees earlier bindings, later values and the body see
/// the new binding shadow the outer one; a LAMBDA body
/// sees its parameters shadow outer bindings (including
/// ISOMITTED verdicts for the same spelling). A call
/// whose name is a bound variable `f(5)` becomes an
/// invocation of the bound value.
fn substitute_expr(
    e: &Expr,
    bindings: &BTreeMap<String, Expr>,
    omitted: &BTreeMap<String, bool>,
) -> Expr {
    match e {
        Expr::Name(None, name) => bindings
            .get(&name.to_ascii_uppercase())
            .cloned()
            .unwrap_or_else(|| e.clone()),
        Expr::Neg(x) => Expr::Neg(Box::new(substitute_expr(x, bindings, omitted))),
        Expr::Percent(x) => Expr::Percent(Box::new(substitute_expr(x, bindings, omitted))),
        Expr::Implicit(x) => Expr::Implicit(Box::new(substitute_expr(x, bindings, omitted))),
        Expr::Bin(a, op, b) => Expr::Bin(
            Box::new(substitute_expr(a, bindings, omitted)),
            *op,
            Box::new(substitute_expr(b, bindings, omitted)),
        ),
        Expr::Invoke(callee, args) => Expr::Invoke(
            Box::new(substitute_expr(callee, bindings, omitted)),
            args.iter()
                .map(|a| substitute_expr(a, bindings, omitted))
                .collect(),
        ),
        Expr::Lambda {
            params,
            body,
            self_markers,
        } => {
            let mut inner_bindings = bindings.clone();
            let mut inner_omitted = omitted.clone();
            for (name, _) in params {
                inner_bindings.remove(&name.to_ascii_uppercase());
                inner_omitted.remove(&name.to_ascii_uppercase());
            }
            Expr::Lambda {
                params: params.clone(),
                body: Box::new(substitute_expr(body, &inner_bindings, &inner_omitted)),
                self_markers: self_markers.clone(),
            }
        }
        Expr::Call(name, args) => {
            // ISOMITTED(param): a parameter reference, not
            // a value. Replace only when this invocation
            // knows the verdict; otherwise leave it for the
            // evaluator to refuse `#VALUE!` (outside a
            // LAMBDA, or for a non-parameter name).
            if name == "ISOMITTED" {
                if let [Expr::Name(None, param)] = args.as_slice() {
                    if let Some(verdict) = omitted.get(&param.to_ascii_uppercase()) {
                        return Expr::Bool(*verdict);
                    }
                }
                return e.clone();
            }
            if name == "LET" && args.len() >= 3 && args.len() % 2 == 1 {
                let mut inner_bindings = bindings.clone();
                let mut inner_omitted = omitted.clone();
                let mut out = Vec::with_capacity(args.len());
                for pair in args[..args.len() - 1].chunks(2) {
                    out.push(pair[0].clone());
                    out.push(substitute_expr(&pair[1], &inner_bindings, &inner_omitted));
                    if let Expr::Name(None, var) = &pair[0] {
                        inner_bindings.remove(&var.to_ascii_uppercase());
                        inner_omitted.remove(&var.to_ascii_uppercase());
                    }
                }
                out.push(substitute_expr(
                    &args[args.len() - 1],
                    &inner_bindings,
                    &inner_omitted,
                ));
                return Expr::Call(name.clone(), out);
            }
            if name == "LAMBDA" && !args.is_empty() {
                let mut inner_bindings = bindings.clone();
                let mut inner_omitted = omitted.clone();
                for param in &args[..args.len() - 1] {
                    if let Some((var, _)) = lambda_param_name(param) {
                        inner_bindings.remove(&var.to_ascii_uppercase());
                        inner_omitted.remove(&var.to_ascii_uppercase());
                    }
                }
                let mut out: Vec<Expr> = args[..args.len() - 1].to_vec();
                out.push(substitute_expr(
                    &args[args.len() - 1],
                    &inner_bindings,
                    &inner_omitted,
                ));
                return Expr::Call(name.clone(), out);
            }
            let substituted: Vec<Expr> = args
                .iter()
                .map(|a| substitute_expr(a, bindings, omitted))
                .collect();
            match bindings.get(name) {
                // `f(5)` where `f` is a bound variable:
                // invoke the bound value (a non-lambda
                // bound value refuses `#VALUE!` there).
                Some(bound) => Expr::Invoke(Box::new(bound.clone()), substituted),
                None => Expr::Call(name.clone(), substituted),
            }
        }
        _ => e.clone(),
    }
}

/// Validate a parsed `LAMBDA(params.., body)` call into a
/// materialised `Expr::Lambda`. Parameter names follow
/// defined-name rules (never a cell reference, never
/// TRUE/FALSE), duplicates refuse, and an optional `[x]`
/// parameter may not precede a required one.
fn parse_lambda_call(args: &[Expr]) -> Result<Expr, String> {
    if args.is_empty() || args.len() > 254 {
        return Err("#VALUE!".into());
    }
    let mut params: Vec<(String, bool)> = Vec::new();
    let mut seen_optional = false;
    for param in &args[..args.len() - 1] {
        let (name, optional) = lambda_param_name(param).ok_or_else(|| "#VALUE!".to_string())?;
        if !valid_defined_name(&name)
            || params.iter().any(|(n, _)| n.eq_ignore_ascii_case(&name))
            || (seen_optional && !optional)
        {
            return Err("#VALUE!".into());
        }
        seen_optional |= optional;
        params.push((name, optional));
    }
    Ok(Expr::Lambda {
        params,
        body: Box::new(args[args.len() - 1].clone()),
        self_markers: Vec::new(),
    })
}

/// A materialised bound value as a grid: array values
/// spill, scalars are 1x1, an error value is the array
/// error, an uncalled LAMBDA is `#CALC!` (as in Excel),
/// and an omitted value reads as 0.
fn bound_to_grid(bound: &Expr) -> Result<ArrayGrid, String> {
    match bound {
        Expr::Array(rows) => ArrayGrid::new(rows.clone()),
        Expr::Err(e) => Err(e.clone()),
        Expr::Lambda { .. } => Err("#CALC!".into()),
        Expr::Missing => Ok(ArrayGrid::scalar(CellValue::Number(0.0))),
        Expr::Num(n) => Ok(ArrayGrid::scalar(CellValue::Number(*n))),
        Expr::Str(t) => Ok(ArrayGrid::scalar(CellValue::Text(t.clone()))),
        Expr::Bool(b) => Ok(ArrayGrid::scalar(CellValue::Bool(*b))),
        _ => Err("#VALUE!".into()),
    }
}

/// A materialised bound value as one MAP/BYROW/BYCOL/
/// MAKEARRAY/SCAN result cell: an error value is an
/// error cell (the rest of the spill still lands), a
/// multi-cell array or uncalled LAMBDA result is a
/// `#CALC!` cell, as in Excel.
fn bound_to_cell(bound: &Expr) -> CellValue {
    match bound {
        Expr::Array(rows) if rows.len() == 1 && rows[0].len() == 1 => rows[0][0].clone(),
        Expr::Array(_) | Expr::Lambda { .. } => CellValue::Error("#CALC!".into()),
        Expr::Err(e) => CellValue::Error(e.clone()),
        Expr::Missing => CellValue::Number(0.0),
        Expr::Num(n) => CellValue::Number(*n),
        Expr::Str(t) => CellValue::Text(t.clone()),
        Expr::Bool(b) => CellValue::Bool(*b),
        _ => CellValue::Error("#VALUE!".into()),
    }
}

/// Does this expression produce an array (range, spill ref,
/// spill/elementwise call, broadcast arithmetic)?
fn contains_array(e: &Expr) -> bool {
    match e {
        Expr::Range(..) | Expr::SpillRef(..) | Expr::Array(..) => true,
        Expr::Name(..) => true,
        Expr::Neg(x) | Expr::Percent(x) => contains_array(x),
        // `@` reduces to a scalar; Missing is empty.
        Expr::Implicit(_) | Expr::Missing => false,
        Expr::Bin(a, _, b) => contains_array(a) || contains_array(b),
        // A LAMBDA invocation / LET / REDUCE may return an
        // array (Leap-50); treating it as array-capable lets
        // aggregates flatten it and scalar contexts implicit-
        // intersect it, exactly like a spill function.
        Expr::Invoke(..) => true,
        Expr::Call(name, args) => {
            spill::is_spill_function(name)
                || matches!(name.as_str(), "LET" | "REDUCE")
                || matches!(name.as_str(), "INDEX" | "XLOOKUP")
                // TEXTBEFORE/AFTER broadcast over an array
                // text (and array if_not_found); an array
                // delimiter is a delimiter list, not a spill.
                || (matches!(name.as_str(), "TEXTBEFORE" | "TEXTAFTER")
                    && (args.first().is_some_and(contains_array)
                        || args.get(5).is_some_and(contains_array)))
                || (is_elementwise_function(name) && args.iter().any(contains_array))
                // Lazy branch functions return whichever array
                // the taken branch holds (Leap-26):
                // CHOOSE(1,SORT(A1:A9)) spills like SORT does.
                || (matches!(
                    name.as_str(),
                    "CHOOSE" | "SWITCH" | "IFS" | "IF" | "IFERROR" | "IFNA"
                ) && args.iter().any(contains_array))
        }
        _ => false,
    }
}

/// Scalar functions that broadcast elementwise over arrays.
fn is_elementwise_function(name: &str) -> bool {
    matches!(
        name,
        "ABS"
            | "SQRT"
            | "INT"
            | "SIGN"
            | "ROUND"
            | "ROUNDUP"
            | "ROUNDDOWN"
            | "TRUNC"
            | "UPPER"
            | "LOWER"
            | "TRIM"
            | "LEN"
            | "PROPER"
            | "IF"
            | "IFERROR"
            | "IFNA"
            | "ISBLANK"
            | "ISNUMBER"
            | "ISTEXT"
            | "ISERROR"
            | "ISNA"
            | "ISLOGICAL"
            | "ISERR"
            | "ISEVEN"
            | "ISODD"
            | "ERROR.TYPE"
            | "ASC"
            | "DBCS"
            | "JIS"
            | "BAHTTEXT"
            | "NUMBERVALUE"
            | "PHONETIC"
            | "INFO"
            | "NOT"
            | "VALUE"
            | "TEXT"
            | "LEFT"
            | "RIGHT"
            | "MID"
            | "SUBSTITUTE"
            | "REPLACE"
            | "REPT"
            | "EXACT"
            | "FIND"
            | "SEARCH"
            | "CHAR"
            | "CODE"
            | "UNICHAR"
            | "UNICODE"
            | "CLEAN"
            | "VALUETOTEXT"
            | "REGEXTEST"
            | "REGEXREPLACE"
            | "COMPLEX"
            | "IMABS"
            | "IMAGINARY"
            | "IMARGUMENT"
            | "IMCONJUGATE"
            | "IMCOS"
            | "IMCOSH"
            | "IMCOT"
            | "IMCSC"
            | "IMCSCH"
            | "IMDIV"
            | "IMEXP"
            | "IMLN"
            | "IMLOG10"
            | "IMLOG2"
            | "IMPOWER"
            | "IMPRODUCT"
            | "IMREAL"
            | "IMSEC"
            | "IMSECH"
            | "IMSIN"
            | "IMSINH"
            | "IMSQRT"
            | "IMSUB"
            | "IMSUM"
            | "IMTAN"
            | "BIN2DEC"
            | "BIN2HEX"
            | "BIN2OCT"
            | "DEC2BIN"
            | "DEC2HEX"
            | "DEC2OCT"
            | "HEX2BIN"
            | "HEX2DEC"
            | "HEX2OCT"
            | "OCT2BIN"
            | "OCT2DEC"
            | "OCT2HEX"
            | "CONVERT"
            | "BESSELI"
            | "BESSELJ"
            | "BESSELK"
            | "BESSELY"
            | "BITAND"
            | "BITOR"
            | "BITXOR"
            | "BITLSHIFT"
            | "BITRSHIFT"
            | "ACOT"
            | "ACOTH"
            | "COT"
            | "COTH"
            | "CSC"
            | "CSCH"
            | "SEC"
            | "SECH"
            | "BASE"
            | "DECIMAL"
            | "FLOOR.PRECISE"
            | "CEILING.PRECISE"
            | "ISO.CEILING"
            | "ARABIC"
            | "COMBINA"
            | "PERMUTATIONA"
            | "DAYS360"
            | "YEARFRAC"
            | "COUPDAYBS"
            | "COUPDAYS"
            | "COUPDAYSNC"
            | "COUPNCD"
            | "COUPNUM"
            | "COUPPCD"
            | "ACCRINT"
            | "ACCRINTM"
            | "PRICE"
            | "PRICEDISC"
            | "PRICEMAT"
            | "YIELD"
            | "YIELDDISC"
            | "YIELDMAT"
            | "DURATION"
            | "MDURATION"
            | "DISC"
            | "INTRATE"
            | "RECEIVED"
            | "TBILLEQ"
            | "TBILLPRICE"
            | "TBILLYIELD"
            | "ODDFPRICE"
            | "ODDFYIELD"
            | "ODDLPRICE"
            | "ODDLYIELD"
            | "AMORLINC"
            | "AMORDEGRC"
            | "NORM.DIST"
            | "NORM.S.DIST"
            | "NORM.INV"
            | "NORM.S.INV"
            | "LOGNORM.DIST"
            | "LOGNORM.INV"
            | "EXPON.DIST"
            | "WEIBULL.DIST"
            | "BINOM.DIST"
            | "BINOM.INV"
            | "BINOM.DIST.RANGE"
            | "POISSON.DIST"
            | "HYPGEOM.DIST"
            | "NEGBINOM.DIST"
            | "GAMMA.DIST"
            | "GAMMA.INV"
            | "GAMMALN.PRECISE"
            | "BETA.DIST"
            | "BETA.INV"
            | "CHISQ.DIST"
            | "CHISQ.DIST.RT"
            | "CHISQ.INV"
            | "CHISQ.INV.RT"
            | "F.DIST"
            | "F.DIST.RT"
            | "F.INV"
            | "F.INV.RT"
            | "T.DIST"
            | "T.DIST.2T"
            | "T.DIST.RT"
            | "T.INV"
            | "T.INV.2T"
            | "CONFIDENCE.NORM"
            | "CONFIDENCE.T"
            | "ERF.PRECISE"
            | "ERFC.PRECISE"
            | "NORMDIST"
            | "NORMSDIST"
            | "NORMINV"
            | "NORMSINV"
            | "LOGNORMDIST"
            | "EXPONDIST"
            | "WEIBULL"
            | "BINOMDIST"
            | "CRITBINOM"
            | "POISSON"
            | "HYPGEOMDIST"
            | "NEGBINOMDIST"
            | "GAMMADIST"
            | "GAMMAINV"
            | "GAMMALN"
            | "BETADIST"
            | "BETAINV"
            | "CHIDIST"
            | "CHIINV"
            | "FDIST"
            | "FINV"
            | "TDIST"
            | "TINV"
            | "CONFIDENCE"
            | "ERF"
            | "ERFC"
    )
}

/// A dynamic-array call whose 1x1 result still owns its
/// spill rectangle (`A1#` resolves) and whose array error
/// is the anchor value: spill functions plus the Leap-50
/// LET/REDUCE/LAMBDA-invocation forms.
fn is_dynamic_call(e: &Expr) -> bool {
    matches!(e, Expr::Invoke(..))
        || matches!(e, Expr::Call(name, _)
            if spill::is_spill_function(name) || matches!(name.as_str(), "LET" | "REDUCE"))
}

/// Can this top-level formula anchor a spill (or need array
/// evaluation for its anchor value)?
fn is_anchor_expr(e: &Expr) -> bool {
    match e {
        Expr::Invoke(..) => true,
        Expr::Call(name, args) => {
            spill::is_spill_function(name)
                || matches!(name.as_str(), "LET" | "REDUCE")
                || matches!(name.as_str(), "INDEX" | "XLOOKUP")
                || (matches!(name.as_str(), "TEXTBEFORE" | "TEXTAFTER")
                    && (args.first().is_some_and(contains_array)
                        || args.get(5).is_some_and(contains_array)))
                || (is_elementwise_function(name) && args.iter().any(contains_array))
                || (matches!(
                    name.as_str(),
                    "CHOOSE" | "SWITCH" | "IFS" | "IF" | "IFERROR" | "IFNA"
                ) && args.iter().any(contains_array))
        }
        Expr::Bin(..) | Expr::Neg(_) | Expr::Percent(_) => contains_array(e),
        // A bare range / name / spill ref spills its rectangle
        // (Leap-26; `=A1:A9`, `=Sheet2!A1#`), as in Excel.
        Expr::SpillRef(..) | Expr::Range(..) | Expr::Name(..) => true,
        Expr::SpillRef(..) | Expr::Array(..) => true,
        _ => false,
    }
}

impl Sheet {
    /// Seed for one volatile draw (`RANDARRAY`/`RAND`) in the
    /// innermost formula cell: generation + host address +
    /// draw sequence, so anchor, ghosts and dependents in one
    /// recalc all see the same grid.
    fn volatile_seed(&self) -> u64 {
        let host = host_cell().unwrap_or(CellAddr::new(0, 0));
        let mut z = self.rand_generation
            ^ (u64::from(host.col) << 32)
            ^ u64::from(host.row)
            ^ volatile_seq().wrapping_mul(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Implicit intersection (Leap-26): reduce an array
    /// expression to the single value at the host formula
    /// cell's row/column. A range/name/spill-ref carries its
    /// origin rectangle, so the host must lie in the
    /// rectangle's rows (for a vertical array), columns (for
    /// a horizontal one) or both (2-D); a pure array result
    /// (`@SORT(...)`, a scalar-context spill function) is
    /// indexed by the host's own row/column. Outside the
    /// extent is `#VALUE!`, as in Excel.
    fn implicit_intersect(
        &self,
        e: &Expr,
        visiting: &mut HashSet<CellAddr>,
    ) -> Result<CellValue, String> {
        let host = host_cell().ok_or_else(|| "#VALUE!".to_string())?;
        // Origin rectangle for ref-shaped expressions.
        let origin = match e {
            Expr::Range(..) | Expr::Name(..) | Expr::SpillRef(..) => {
                match self.resolve_range(e)? {
                    Some((_, lo, _)) => Some(lo),
                    None => return self.eval(e, visiting),
                }
            }
            _ => None,
        };
        let grid = self.eval_array(e, visiting)?;
        if grid.height() == 1 && grid.width() == 1 {
            return Ok(grid.rows[0][0].clone());
        }
        let (row_off, col_off) = match origin {
            Some(lo) => (
                i64::from(host.row) - i64::from(lo.row),
                i64::from(host.col) - i64::from(lo.col),
            ),
            None => (i64::from(host.row), i64::from(host.col)),
        };
        let row = if grid.height() == 1 {
            0
        } else if (0..grid.height() as i64).contains(&row_off) {
            row_off as usize
        } else {
            return Err("#VALUE!".into());
        };
        let col = if grid.width() == 1 {
            0
        } else if (0..grid.width() as i64).contains(&col_off) {
            col_off as usize
        } else {
            return Err("#VALUE!".into());
        };
        Ok(grid.rows[row][col].clone())
    }

    fn eval_cell(&self, addr: CellAddr, visiting: &mut HashSet<CellAddr>) -> CellValue {
        let Some(cell) = self.cells.get(&addr) else {
            // A spilled ghost value (Leap-25) reads as the
            // value it shows; it has no stored input.
            return self
                .spill_values
                .get(&addr)
                .cloned()
                .unwrap_or(CellValue::Empty);
        };
        if !cell.is_formula() {
            return literal_value(&cell.input);
        }
        if !visiting.insert(addr) {
            return CellValue::Error("#CYCLE!".into());
        }
        eval_cell_push(addr);
        let result = match parse_formula(&cell.input[1..]) {
            // An anchor-capable formula's own cell shows the
            // array top-left (or the array error, e.g.
            // FILTER's #CALC!); ghosts come from compute_spills.
            // This also makes ranges covering the anchor read
            // the shown value, not a scalar-context error.
            Ok(expr) if is_anchor_expr(&expr) => match self.eval_array(&expr, visiting) {
                Ok(grid) => grid.rows[0][0].clone(),
                Err(e) => CellValue::Error(e),
            },
            Ok(expr) => match self.eval(&expr, visiting) {
                Ok(v) => v,
                Err(e) => CellValue::Error(e),
            },
            Err(e) => CellValue::Error(e),
        };
        eval_cell_pop();
        visiting.remove(&addr);
        result
    }

    fn eval(&self, e: &Expr, visiting: &mut HashSet<CellAddr>) -> Result<CellValue, String> {
        match e {
            Expr::Num(n) => Ok(CellValue::Number(*n)),
            Expr::Str(s) => Ok(CellValue::Text(s.clone())),
            Expr::Bool(b) => Ok(CellValue::Bool(*b)),
            Expr::Ref(sheet, a) => self.eval_ref(sheet, *a, visiting),
            // Scalar context (Leap-26): a range / spill ref /
            // multi-cell name implicitly intersects with the
            // host cell's row/column, exactly as `@` spells
            // explicitly. At a cell's top level these spill
            // instead (is_anchor_expr), and aggregate/lookup
            // arguments take the whole array (arg_values).
            Expr::Range(..) | Expr::SpillRef(..) => self.implicit_intersect(e, visiting),
            Expr::Range3d(..) | Expr::Array(..) => Err("#VALUE!".into()),
            Expr::Name(sheet, name) => match self.lookup_name(sheet.as_deref(), name)? {
                Some(named) if named.lo == named.hi => self.eval_ref(sheet, named.lo, visiting),
                Some(_) => self.implicit_intersect(e, visiting),
                None => Err("#NAME?".into()),
            },
            Expr::Implicit(x) => self.implicit_intersect(x, visiting),
            // An omitted argument in a required position reads
            // as 0, as in Excel; optional parameters intercept
            // Missing before this and take their default.
            Expr::Missing => Ok(CellValue::Number(0.0)),
            Expr::Neg(x) => Ok(CellValue::Number(-self.eval(x, visiting)?.as_number()?)),
            Expr::Percent(x) => Ok(CellValue::Number(
                self.eval(x, visiting)?.as_number()? / 100.0,
            )),
            Expr::Bin(a, op, b) => self.eval_bin(a, *op, b, visiting),
            Expr::Call(name, args) => {
                // An array-returning call in scalar context
                // implicitly intersects (Leap-26), e.g.
                // `=@SORT(A1:A9)` spelled without the `@`, or
                // `PMT(SORT(...),...)`.
                if is_anchor_expr(e) {
                    self.implicit_intersect(e, visiting)
                } else {
                    self.eval_call(name, args, visiting)
                }
            }
            // LAMBDA invocation in scalar context implicit-
            // intersects its result (Leap-50), like a spill
            // function; at the top level it spills instead.
            Expr::Invoke(..) => self.implicit_intersect(e, visiting),
            // An uncalled LAMBDA value in a cell is `#CALC!`
            // in Excel; an optional-parameter marker outside
            // LAMBDA parameter position is `#VALUE!`.
            Expr::Lambda { .. } => Err("#CALC!".into()),
            Expr::OptParam(_) => Err("#VALUE!".into()),
            Expr::Err(e) => Ok(CellValue::Error(e.clone())),
        }
    }

    fn eval_bin(
        &self,
        a: &Expr,
        op: BinOp,
        b: &Expr,
        visiting: &mut HashSet<CellAddr>,
    ) -> Result<CellValue, String> {
        if op == BinOp::Concat {
            let l = self.eval(a, visiting)?;
            let r = self.eval(b, visiting)?;
            if let CellValue::Error(e) = &l {
                return Err(e.clone());
            }
            if let CellValue::Error(e) = &r {
                return Err(e.clone());
            }
            return Ok(CellValue::Text(format!("{}{}", l.display(), r.display())));
        }
        let l = self.eval(a, visiting)?;
        let r = self.eval(b, visiting)?;
        match op {
            BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                let ord = compare(&l, &r)?;
                let v = match op {
                    BinOp::Eq => ord == std::cmp::Ordering::Equal,
                    BinOp::Ne => ord != std::cmp::Ordering::Equal,
                    BinOp::Lt => ord == std::cmp::Ordering::Less,
                    BinOp::Le => ord != std::cmp::Ordering::Greater,
                    BinOp::Gt => ord == std::cmp::Ordering::Greater,
                    _ => ord != std::cmp::Ordering::Less,
                };
                Ok(CellValue::Bool(v))
            }
            _ => {
                let (x, y) = (l.as_number()?, r.as_number()?);
                let v = match op {
                    BinOp::Add => x + y,
                    BinOp::Sub => x - y,
                    BinOp::Mul => x * y,
                    BinOp::Div => {
                        if y == 0.0 {
                            return Err("#DIV/0!".into());
                        }
                        x / y
                    }
                    BinOp::Pow => x.powf(y),
                    _ => unreachable!(),
                };
                if !v.is_finite() {
                    return Err("#NUM!".into());
                }
                Ok(CellValue::Number(v))
            }
        }
    }

    /// Flatten an argument into values (ranges expand row-major).
    fn arg_values(
        &self,
        e: &Expr,
        visiting: &mut HashSet<CellAddr>,
    ) -> Result<Vec<CellValue>, String> {
        if let Expr::Range3d(first, last, a, b) = e {
            return self.arg_values_3d(first, last, *a, *b, visiting);
        }
        // A spill function in aggregate context contributes
        // its whole array, row-major: SUM(SORT(A1:A3)),
        // COUNT(UNIQUE(B1:B9)), SUM(A1#) via resolve_range.
        if matches!(e, Expr::Missing) {
            // Omitted aggregate argument contributes nothing
            // countable: SUM(1,,2) is 3, COUNT(1,,2) is 2.
            return Ok(vec![CellValue::Empty]);
        }
        if is_anchor_expr(e) {
            return Ok(self.eval_array(e, visiting)?.flatten());
        }
        match self.resolve_range(e)? {
            Some((sheet, lo, hi)) => {
                let mut out = Vec::new();
                for row in lo.row..=hi.row {
                    for col in lo.col..=hi.col {
                        out.push(self.eval_ref(&sheet, CellAddr::new(col, row), visiting)?);
                        if out.len() > 100_000 {
                            return Err("#VALUE!".into());
                        }
                    }
                }
                Ok(out)
            }
            None => Ok(vec![self.eval(e, visiting)?]),
        }
    }

    /// Values for `SUBTOTAL`/`AGGREGATE` (chief lane 4,
    /// 2026-12-23): like `arg_values`, but same-sheet
    /// reference cells on filter-hidden rows (when
    /// `ignore_hidden`) and cells whose formula contains a
    /// nested call named in `nested` are excluded, as in
    /// Excel. Direct scalar/array arguments and
    /// cross-sheet/3-D references (values-only snapshots,
    /// no row/formula facts) contribute as `arg_values`.
    fn aggregate_values(
        &self,
        args: &[Expr],
        ignore_hidden: bool,
        nested: &[&str],
        visiting: &mut HashSet<CellAddr>,
    ) -> Result<Vec<CellValue>, String> {
        fn contains_call(e: &Expr, names: &[&str]) -> bool {
            match e {
                Expr::Call(name, args) => {
                    names.contains(&name.as_str()) || args.iter().any(|a| contains_call(a, names))
                }
                Expr::Neg(x) | Expr::Percent(x) | Expr::Implicit(x) => contains_call(x, names),
                Expr::Bin(a, _, b) => contains_call(a, names) || contains_call(b, names),
                Expr::Invoke(callee, args) => {
                    contains_call(callee, names) || args.iter().any(|a| contains_call(a, names))
                }
                _ => false,
            }
        }
        let mut out: Vec<CellValue> = Vec::new();
        for arg in args {
            // Same-sheet rectangle (range, defined name,
            // spill ref) or single ref: row/formula facts
            // are available per cell.
            let rectangle = match arg {
                Expr::Ref(sheet, addr)
                    if sheet.is_none()
                        || sheet
                            .as_deref()
                            .is_some_and(|s| s.eq_ignore_ascii_case(&self.name)) =>
                {
                    Some((*addr, *addr))
                }
                Expr::Range(..) | Expr::Name(..) | Expr::SpillRef(..) => {
                    match self.resolve_range(arg)? {
                        Some((sheet, lo, hi))
                            if sheet.is_none()
                                || sheet
                                    .as_deref()
                                    .is_some_and(|s| s.eq_ignore_ascii_case(&self.name)) =>
                        {
                            Some((lo, hi))
                        }
                        _ => None,
                    }
                }
                _ => None,
            };
            match rectangle {
                Some((lo, hi)) => {
                    for row in lo.row..=hi.row {
                        if ignore_hidden && self.row_hidden(row) {
                            continue;
                        }
                        for col in lo.col..=hi.col {
                            let addr = CellAddr::new(col, row);
                            if !nested.is_empty() {
                                if let Some(cell) = self.cells.get(&addr) {
                                    if let Some(body) = cell.input.strip_prefix('=') {
                                        if let Ok(expr) = parse_formula(body) {
                                            if contains_call(&expr, nested) {
                                                continue;
                                            }
                                        }
                                    }
                                }
                            }
                            out.push(self.eval_cell(addr, visiting));
                            if out.len() > 100_000 {
                                return Err("#VALUE!".into());
                            }
                        }
                    }
                }
                None => {
                    out.extend(self.arg_values(arg, visiting)?);
                    if out.len() > 100_000 {
                        return Err("#VALUE!".into());
                    }
                }
            }
        }
        Ok(out)
    }

    /// 3-D range expansion: the rectangle on every sheet from
    /// `first` to `last` in workbook order (either direction),
    /// sheet-major then row-major. Unknown endpoint sheet is
    /// `#REF!`; total expansion capped like other ranges.
    fn arg_values_3d(
        &self,
        first: &str,
        last: &str,
        a: CellAddr,
        b: CellAddr,
        visiting: &mut HashSet<CellAddr>,
    ) -> Result<Vec<CellValue>, String> {
        let order = if self.workbook_order.is_empty() {
            vec![self.name.clone()]
        } else {
            self.workbook_order.clone()
        };
        let pos = |name: &str| {
            order
                .iter()
                .position(|n| n.eq_ignore_ascii_case(name))
                .ok_or_else(|| "#REF!".to_string())
        };
        let (i, j) = (pos(first)?, pos(last)?);
        let (lo_i, hi_i) = (i.min(j), i.max(j));
        let lo = CellAddr::new(a.col.min(b.col), a.row.min(b.row));
        let hi = CellAddr::new(a.col.max(b.col), a.row.max(b.row));
        let mut out = Vec::new();
        for sheet in &order[lo_i..=hi_i] {
            for row in lo.row..=hi.row {
                for col in lo.col..=hi.col {
                    out.push(self.eval_ref(
                        &Some(sheet.clone()),
                        CellAddr::new(col, row),
                        visiting,
                    )?);
                    if out.len() > 100_000 {
                        return Err("#VALUE!".into());
                    }
                }
            }
        }
        Ok(out)
    }

    /// Values of a one-dimensional lookup/return array: a single
    /// row or column range, or a scalar expression as a
    /// one-element array. A two-dimensional range is `#VALUE!`
    /// (there is no spill model to return it into).
    fn lookup_array(
        &self,
        e: &Expr,
        visiting: &mut HashSet<CellAddr>,
    ) -> Result<Vec<CellValue>, String> {
        if is_anchor_expr(e) {
            let grid = self.eval_array(e, visiting)?;
            if grid.height() > 1 && grid.width() > 1 {
                return Err("#VALUE!".into());
            }
            return Ok(grid.flatten());
        }
        match self.resolve_range(e)? {
            Some((sheet, lo, hi)) => {
                let (c0, c1) = (lo.col, hi.col);
                let (r0, r1) = (lo.row, hi.row);
                if c0 != c1 && r0 != r1 {
                    return Err("#VALUE!".into());
                }
                if (c1 - c0).max(r1 - r0) >= 100_000 {
                    return Err("#VALUE!".into());
                }
                let mut out = Vec::new();
                for row in r0..=r1 {
                    for col in c0..=c1 {
                        out.push(self.eval_ref(&sheet, CellAddr::new(col, row), visiting)?);
                    }
                }
                Ok(out)
            }
            None => Ok(vec![self.eval(e, visiting)?]),
        }
    }

    /// Evaluate an expression as a dynamic array (Leap-25):
    /// ranges and spill refs are grids, spill functions
    /// dispatch to `crate::spill`, arithmetic/comparisons and
    /// elementwise functions broadcast, `INDEX` with a 0 (or
    /// single 2-D) index returns a whole row/column, and
    /// `XLOOKUP` returns the whole matched row/column.
    /// Broadcast: a 1-wide axis stretches and a genuine size
    /// mismatch pads `#N/A` (Leap-26), as in Excel.
    fn eval_array(&self, e: &Expr, visiting: &mut HashSet<CellAddr>) -> Result<ArrayGrid, String> {
        match e {
            Expr::Range(..) | Expr::Name(..) | Expr::SpillRef(..) => {
                match self.resolve_range(e)? {
                    Some((sheet, lo, hi)) => {
                        let (rows, cols) = (
                            (hi.row - lo.row + 1) as usize,
                            (hi.col - lo.col + 1) as usize,
                        );
                        if rows.saturating_mul(cols) > spill::MAX_SPILL_CELLS {
                            return Err("#VALUE!".into());
                        }
                        let mut out = Vec::with_capacity(rows);
                        for row in lo.row..=hi.row {
                            let mut line = Vec::with_capacity(cols);
                            for col in lo.col..=hi.col {
                                line.push(self.eval_ref(
                                    &sheet,
                                    CellAddr::new(col, row),
                                    visiting,
                                )?);
                            }
                            out.push(line);
                        }
                        ArrayGrid::new(out)
                    }
                    None => Ok(ArrayGrid::scalar(self.eval(e, visiting)?)),
                }
            }
            Expr::Neg(x) => {
                let grid = self.eval_array(x, visiting)?;
                ArrayGrid::new(
                    grid.rows
                        .iter()
                        .map(|row| {
                            row.iter()
                                .map(|v| match v.as_number() {
                                    Ok(n) => CellValue::Number(-n),
                                    Err(e) => CellValue::Error(e),
                                })
                                .collect()
                        })
                        .collect(),
                )
            }
            Expr::Percent(x) => {
                let grid = self.eval_array(x, visiting)?;
                ArrayGrid::new(
                    grid.rows
                        .iter()
                        .map(|row| {
                            row.iter()
                                .map(|v| match v.as_number() {
                                    Ok(n) => CellValue::Number(n / 100.0),
                                    Err(e) => CellValue::Error(e),
                                })
                                .collect()
                        })
                        .collect(),
                )
            }
            Expr::Bin(a, op, b) => {
                let left = self.eval_array(a, visiting)?;
                let right = self.eval_array(b, visiting)?;
                let (rows, cols) = broadcast_dims(&left, &right)?;
                let mut out = Vec::with_capacity(rows);
                for r in 0..rows {
                    let mut line = Vec::with_capacity(cols);
                    for c in 0..cols {
                        let l = broadcast_get(&left, r, c);
                        let rgt = broadcast_get(&right, r, c);
                        line.push(
                            match self.eval_bin(
                                &literal_expr(&l),
                                *op,
                                &literal_expr(&rgt),
                                visiting,
                            ) {
                                Ok(v) => v,
                                Err(e) => CellValue::Error(e),
                            },
                        );
                    }
                    out.push(line);
                }
                ArrayGrid::new(out)
            }
            Expr::Array(rows) => ArrayGrid::new(rows.clone()),
            Expr::Call(name, args) => self.eval_array_call(name, args, visiting),
            Expr::Invoke(callee, args) => {
                let bound = self.invoke_bound(callee, args, visiting)?;
                bound_to_grid(&bound)
            }
            Expr::Lambda { .. } => Err("#CALC!".into()),
            Expr::OptParam(_) => Err("#VALUE!".into()),
            Expr::Implicit(x) => Ok(ArrayGrid::scalar(self.implicit_intersect(x, visiting)?)),
            Expr::Missing => Ok(ArrayGrid::scalar(CellValue::Empty)),
            _ => Ok(ArrayGrid::scalar(self.eval(e, visiting)?)),
        }
    }

    fn array_arg(
        &self,
        args: &[Expr],
        idx: usize,
        visiting: &mut HashSet<CellAddr>,
    ) -> Result<ArrayGrid, String> {
        match args.get(idx) {
            Some(e) => self.eval_array(e, visiting),
            None => Err("#VALUE!".into()),
        }
    }

    fn scalar_num_arg(
        &self,
        args: &[Expr],
        idx: usize,
        default: f64,
        visiting: &mut HashSet<CellAddr>,
    ) -> Result<f64, String> {
        match args.get(idx) {
            // Omitted (,,) takes the parameter default.
            Some(Expr::Missing) | None => Ok(default),
            Some(e) => self.eval(e, visiting)?.as_number(),
        }
    }

    /// True when argument `idx` is present and not omitted.
    fn arg_present(args: &[Expr], idx: usize) -> bool {
        matches!(args.get(idx), Some(e) if !matches!(e, Expr::Missing))
    }

    fn scalar_bool_arg(
        &self,
        args: &[Expr],
        idx: usize,
        default: bool,
        visiting: &mut HashSet<CellAddr>,
    ) -> Result<bool, String> {
        match args.get(idx) {
            Some(Expr::Missing) | None => Ok(default),
            Some(e) => self.eval(e, visiting)?.truthy(),
        }
    }

    /// Optional integer argument: omitted/`Missing` is
    /// `None` (the GROUPBY/PIVOTBY automatic defaults depend
    /// on the distinction), anything else truncates like the
    /// other scalar options.
    fn opt_int_arg(
        &self,
        args: &[Expr],
        idx: usize,
        visiting: &mut HashSet<CellAddr>,
    ) -> Result<Option<i64>, String> {
        match args.get(idx) {
            Some(Expr::Missing) | None => Ok(None),
            Some(e) => Ok(Some(self.eval(e, visiting)?.as_number()? as i64)),
        }
    }

    /// GROUPBY/PIVOTBY `function` argument: an eta-reduced
    /// aggregator name (`SUM`) or `HSTACK(SUM, AVERAGE)`.
    /// A `LAMBDA(...)`/`VSTACK(...)` form is an honest
    /// `#VALUE!`: LAMBDA aggregators are not wired into
    /// GROUPBY/PIVOTBY yet, and a silent wrong aggregation
    /// would be worse.
    fn agg_funcs_arg(args: &[Expr], idx: usize) -> Result<Vec<crate::groupby::Agg>, String> {
        fn one(e: &Expr) -> Result<crate::groupby::Agg, String> {
            match e {
                Expr::Name(_, name) => {
                    crate::groupby::Agg::from_name(name).ok_or_else(|| "#VALUE!".to_string())
                }
                _ => Err("#VALUE!".into()),
            }
        }
        match args.get(idx) {
            Some(Expr::Call(name, inner)) if name == "HSTACK" => {
                if inner.is_empty() || inner.len() > 32 {
                    return Err("#VALUE!".into());
                }
                inner.iter().map(one).collect()
            }
            Some(e) => Ok(vec![one(e)?]),
            None => Err("#VALUE!".into()),
        }
    }

    /// GROUPBY/PIVOTBY sort argument: a scalar signed index
    /// or a vector (range / array constant) of signed field
    /// indices. Returns (spec, is_vector).
    fn sort_spec_arg(
        &self,
        args: &[Expr],
        idx: usize,
        visiting: &mut HashSet<CellAddr>,
    ) -> Result<(Option<Vec<i64>>, bool), String> {
        match args.get(idx) {
            Some(Expr::Missing) | None => Ok((None, false)),
            Some(e) if contains_array(e) => {
                let grid = self.eval_array(e, visiting)?;
                if grid.height() > 1 && grid.width() > 1 {
                    return Err("#VALUE!".into());
                }
                let mut spec = Vec::new();
                for v in grid.flatten() {
                    spec.push(v.as_number()? as i64);
                }
                Ok((Some(spec), true))
            }
            Some(e) => Ok((
                Some(vec![self.eval(e, visiting)?.as_number()? as i64]),
                false,
            )),
        }
    }

    fn filter_arg(
        &self,
        args: &[Expr],
        idx: usize,
        visiting: &mut HashSet<CellAddr>,
    ) -> Result<Option<ArrayGrid>, String> {
        match args.get(idx) {
            Some(Expr::Missing) | None => Ok(None),
            Some(e) => Ok(Some(self.eval_array(e, visiting)?)),
        }
    }

    /// Materialise an expression as a bound value
    /// (Leap-50): a scalar literal, an array-constant
    /// grid, an `Expr::Lambda`, `Missing`, or an error
    /// literal. A value error is bound, not propagated,
    /// so `LET(x,1/0,IFERROR(x,9))` is 9 and an unused
    /// error binding does not poison the result, as in
    /// Excel; structural errors (bad LET/LAMBDA syntax,
    /// wrong invocation arity, recursion caps) propagate.
    /// Lazy branch forms (IF/IFS/CHOOSE/SWITCH/IFERROR/
    /// IFNA) select a branch first, so a branch returning
    /// a LAMBDA or array keeps that value.
    fn eval_bound(&self, e: &Expr, visiting: &mut HashSet<CellAddr>) -> Result<Expr, String> {
        match e {
            Expr::Lambda { .. } | Expr::Missing => Ok(e.clone()),
            Expr::Invoke(callee, args) => self.invoke_bound(callee, args, visiting),
            Expr::Call(name, args) => match name.as_str() {
                "LAMBDA" => parse_lambda_call(args),
                "LET" => self.eval_let_bound(args, visiting),
                "REDUCE" => self.eval_reduce_bound(args, visiting),
                "IF" => {
                    if args.len() < 2 || args.len() > 3 {
                        return Err("#VALUE!".into());
                    }
                    if self.eval(&args[0], visiting)?.truthy()? {
                        self.eval_bound(&args[1], visiting)
                    } else {
                        match args.get(2) {
                            Some(branch) => self.eval_bound(branch, visiting),
                            None => Ok(Expr::Bool(false)),
                        }
                    }
                }
                "IFERROR" | "IFNA" => {
                    if args.len() != 2 {
                        return Err("#VALUE!".into());
                    }
                    match self.eval_bound(&args[0], visiting)? {
                        Expr::Err(err) if name == "IFERROR" || err == "#N/A" => {
                            self.eval_bound(&args[1], visiting)
                        }
                        bound => Ok(bound),
                    }
                }
                "IFS" => {
                    if args.len() < 2 || args.len() % 2 != 0 || args.len() > 254 {
                        return Err("#VALUE!".into());
                    }
                    for pair in args.chunks(2) {
                        if self.eval(&pair[0], visiting)?.truthy()? {
                            return self.eval_bound(&pair[1], visiting);
                        }
                    }
                    Ok(Expr::Err("#N/A".into()))
                }
                "CHOOSE" => {
                    if args.len() < 2 || args.len() > 255 {
                        return Err("#VALUE!".into());
                    }
                    let idx = self.eval(&args[0], visiting)?.as_number()? as i64;
                    if idx < 1 || idx as usize >= args.len() {
                        return Err("#VALUE!".into());
                    }
                    self.eval_bound(&args[idx as usize], visiting)
                }
                "SWITCH" => {
                    if args.len() < 3 || args.len() > 255 {
                        return Err("#VALUE!".into());
                    }
                    let subject = self.eval(&args[0], visiting)?;
                    if let CellValue::Error(err) = &subject {
                        return Ok(Expr::Err(err.clone()));
                    }
                    let mut i = 1usize;
                    while i + 1 < args.len() {
                        let candidate = self.eval(&args[i], visiting)?;
                        if lookup_eq(&candidate, &subject) {
                            return self.eval_bound(&args[i + 1], visiting);
                        }
                        i += 2;
                    }
                    if i < args.len() {
                        return self.eval_bound(&args[i], visiting);
                    }
                    Ok(Expr::Err("#N/A".into()))
                }
                _ if contains_array(e) || is_anchor_expr(e) => match self.eval_array(e, visiting) {
                    Ok(grid) => Ok(Expr::Array(grid.rows)),
                    Err(err) => Ok(Expr::Err(err)),
                },
                _ => match self.eval(e, visiting) {
                    Ok(value) => Ok(literal_expr(&value)),
                    Err(err) => Ok(Expr::Err(err)),
                },
            },
            _ if contains_array(e) || is_anchor_expr(e) => match self.eval_array(e, visiting) {
                Ok(grid) => Ok(Expr::Array(grid.rows)),
                Err(err) => Ok(Expr::Err(err)),
            },
            _ => match self.eval(e, visiting) {
                Ok(value) => Ok(literal_expr(&value)),
                Err(err) => Ok(Expr::Err(err)),
            },
        }
    }

    /// `LET(name1,value1,..,calculation)` (Leap-50):
    /// sequential bindings (later values and the
    /// calculation see earlier ones; rebinding shadows),
    /// at most 126 pairs as in Excel. A bound LAMBDA may
    /// call itself by its binding name: the self-reference
    /// is rewritten to a fresh marker that invocation
    /// substitutes with the lambda itself.
    fn eval_let_bound(
        &self,
        args: &[Expr],
        visiting: &mut HashSet<CellAddr>,
    ) -> Result<Expr, String> {
        if args.len() < 3 || args.len() % 2 == 0 || args.len() > 253 {
            return Err("#VALUE!".into());
        }
        let mut bindings: BTreeMap<String, Expr> = BTreeMap::new();
        let empty_omitted: BTreeMap<String, bool> = BTreeMap::new();
        for pair in args[..args.len() - 1].chunks(2) {
            let Expr::Name(None, var) = &pair[0] else {
                return Err("#VALUE!".into());
            };
            if !valid_defined_name(var) {
                return Err("#VALUE!".into());
            }
            let value = substitute_expr(&pair[1], &bindings, &empty_omitted);
            let mut bound = self.eval_bound(&value, visiting)?;
            if let Expr::Lambda {
                body, self_markers, ..
            } = &mut bound
            {
                let marker = LAMBDA_MARKER.with(|n| {
                    let next = n.get() + 1;
                    n.set(next);
                    format!("\u{1}SELF{next}")
                });
                let self_binding: BTreeMap<String, Expr> =
                    [(var.to_ascii_uppercase(), Expr::Name(None, marker.clone()))]
                        .into_iter()
                        .collect();
                **body = substitute_expr(body, &self_binding, &empty_omitted);
                self_markers.push(marker);
            }
            bindings.insert(var.to_ascii_uppercase(), bound);
        }
        let body = substitute_expr(&args[args.len() - 1], &bindings, &empty_omitted);
        self.eval_bound(&body, visiting)
    }

    /// Resolve an expression that must be a LAMBDA value
    /// (invocation callee, MAP/BYROW/... lambda argument),
    /// optionally with an exact parameter count. Anything
    /// else — a number, an array, an error, a bare
    /// function/defined name — is `#VALUE!`, never a
    /// guessed callable.
    fn resolve_lambda(
        &self,
        e: &Expr,
        visiting: &mut HashSet<CellAddr>,
        expected_params: Option<usize>,
    ) -> Result<Expr, String> {
        let bound = self.eval_bound(e, visiting)?;
        match &bound {
            Expr::Lambda { params, .. } if expected_params.is_none_or(|n| params.len() == n) => {
                Ok(bound)
            }
            _ => Err("#VALUE!".into()),
        }
    }

    /// Invoke a materialised LAMBDA with pre-materialised
    /// argument values and their omitted verdicts
    /// (Leap-50), under the depth/total-call caps.
    fn call_lambda_bound(
        &self,
        lambda: &Expr,
        arg_bounds: Vec<Expr>,
        omitted_flags: Vec<bool>,
        visiting: &mut HashSet<CellAddr>,
    ) -> Result<Expr, String> {
        let Expr::Lambda {
            params,
            body,
            self_markers,
        } = lambda
        else {
            return Err("#VALUE!".into());
        };
        if arg_bounds.len() != params.len() || omitted_flags.len() != params.len() {
            return Err("#VALUE!".into());
        }
        let bindings: BTreeMap<String, Expr> = params
            .iter()
            .map(|(name, _)| name.to_ascii_uppercase())
            .zip(arg_bounds)
            .collect();
        let omitted: BTreeMap<String, bool> = params
            .iter()
            .map(|(name, _)| name.to_ascii_uppercase())
            .zip(omitted_flags)
            .collect();
        let mut substituted = substitute_expr(body, &bindings, &omitted);
        for marker in self_markers {
            let self_binding: BTreeMap<String, Expr> =
                [(marker.clone(), lambda.clone())].into_iter().collect();
            substituted = substitute_expr(&substituted, &self_binding, &BTreeMap::new());
        }
        let depth = LAMBDA_DEPTH.with(|d| d.get());
        let calls = LAMBDA_CALLS.with(|n| n.get());
        if depth >= MAX_LAMBDA_DEPTH || calls >= MAX_LAMBDA_CALLS {
            return Err("#NUM!".into());
        }
        LAMBDA_DEPTH.with(|d| d.set(depth + 1));
        LAMBDA_CALLS.with(|n| n.set(calls + 1));
        let result = self.eval_bound(&substituted, visiting);
        LAMBDA_DEPTH.with(|d| d.set(depth));
        result
    }

    /// `callee(args..)` where the callee must evaluate to
    /// a LAMBDA (Leap-50): fewer arguments than required
    /// parameters, or more than all parameters, is
    /// `#VALUE!`; an omitted/absent optional argument
    /// binds `Missing` with ISOMITTED true.
    fn invoke_bound(
        &self,
        callee: &Expr,
        args: &[Expr],
        visiting: &mut HashSet<CellAddr>,
    ) -> Result<Expr, String> {
        let lambda = self.resolve_lambda(callee, visiting, None)?;
        let Expr::Lambda { params, .. } = &lambda else {
            return Err("#VALUE!".into());
        };
        let required = params.iter().filter(|(_, optional)| !optional).count();
        if args.len() < required || args.len() > params.len() {
            return Err("#VALUE!".into());
        }
        let mut arg_bounds = Vec::with_capacity(params.len());
        let mut omitted_flags = Vec::with_capacity(params.len());
        for i in 0..params.len() {
            match args.get(i) {
                Some(arg) if !matches!(arg, Expr::Missing) => {
                    arg_bounds.push(self.eval_bound(arg, visiting)?);
                    omitted_flags.push(false);
                }
                _ => {
                    arg_bounds.push(Expr::Missing);
                    omitted_flags.push(true);
                }
            }
        }
        self.call_lambda_bound(&lambda, arg_bounds, omitted_flags, visiting)
    }

    /// `MAP(array1,[array2,..],lambda)` (Leap-50): every
    /// array must share one shape and the lambda takes
    /// one parameter per array; each result is one cell
    /// (an error result is an error cell, not a whole-
    /// formula failure).
    fn eval_map(
        &self,
        args: &[Expr],
        visiting: &mut HashSet<CellAddr>,
    ) -> Result<ArrayGrid, String> {
        if args.len() < 2 {
            return Err("#VALUE!".into());
        }
        let (array_args, lambda_arg) = args.split_at(args.len() - 1);
        let lambda = self.resolve_lambda(&lambda_arg[0], visiting, Some(array_args.len()))?;
        let mut grids = Vec::with_capacity(array_args.len());
        for arg in array_args {
            grids.push(self.eval_array(arg, visiting)?);
        }
        let (rows, cols) = (grids[0].height(), grids[0].width());
        if grids
            .iter()
            .any(|g| g.height() != rows || g.width() != cols)
        {
            return Err("#VALUE!".into());
        }
        let mut out = Vec::with_capacity(rows);
        for r in 0..rows {
            let mut line = Vec::with_capacity(cols);
            for c in 0..cols {
                let arg_bounds: Vec<Expr> =
                    grids.iter().map(|g| literal_expr(&g.rows[r][c])).collect();
                let omitted = vec![false; arg_bounds.len()];
                let bound = self.call_lambda_bound(&lambda, arg_bounds, omitted, visiting)?;
                line.push(bound_to_cell(&bound));
            }
            out.push(line);
        }
        ArrayGrid::new(out)
    }

    /// `BYROW(array,lambda)` / `BYCOL(array,lambda)`
    /// (Leap-50): the lambda receives each row as a 1xN
    /// array (each column as Nx1) and returns one cell;
    /// BYROW spills a column, BYCOL a row.
    fn eval_by_row_col(
        &self,
        by_row: bool,
        args: &[Expr],
        visiting: &mut HashSet<CellAddr>,
    ) -> Result<ArrayGrid, String> {
        if args.len() != 2 {
            return Err("#VALUE!".into());
        }
        let lambda = self.resolve_lambda(&args[1], visiting, Some(1))?;
        let grid = self.eval_array(&args[0], visiting)?;
        let slices: Vec<Vec<Vec<CellValue>>> = if by_row {
            grid.rows.iter().map(|row| vec![row.clone()]).collect()
        } else {
            (0..grid.width())
                .map(|c| grid.rows.iter().map(|row| vec![row[c].clone()]).collect())
                .collect()
        };
        let mut cells = Vec::with_capacity(slices.len());
        for slice in slices {
            let bound =
                self.call_lambda_bound(&lambda, vec![Expr::Array(slice)], vec![false], visiting)?;
            cells.push(bound_to_cell(&bound));
        }
        if by_row {
            ArrayGrid::new(cells.into_iter().map(|v| vec![v]).collect())
        } else {
            ArrayGrid::new(vec![cells])
        }
    }

    /// `MAKEARRAY(rows,cols,lambda)` (Leap-50): the
    /// lambda receives 1-based (row,column); dimensions
    /// truncate toward zero, below 1 or past the spill
    /// cap is `#VALUE!`.
    fn eval_makearray(
        &self,
        args: &[Expr],
        visiting: &mut HashSet<CellAddr>,
    ) -> Result<ArrayGrid, String> {
        if args.len() != 3 {
            return Err("#VALUE!".into());
        }
        let lambda = self.resolve_lambda(&args[2], visiting, Some(2))?;
        let rows = self.eval(&args[0], visiting)?.as_number()?.trunc();
        let cols = self.eval(&args[1], visiting)?.as_number()?.trunc();
        if rows < 1.0
            || cols < 1.0
            || rows > spill::MAX_SPILL_CELLS as f64
            || cols > spill::MAX_SPILL_CELLS as f64
            || rows * cols > spill::MAX_SPILL_CELLS as f64
        {
            return Err("#VALUE!".into());
        }
        let (rows, cols) = (rows as usize, cols as usize);
        let mut out = Vec::with_capacity(rows);
        for r in 0..rows {
            let mut line = Vec::with_capacity(cols);
            for c in 0..cols {
                let bound = self.call_lambda_bound(
                    &lambda,
                    vec![Expr::Num(r as f64 + 1.0), Expr::Num(c as f64 + 1.0)],
                    vec![false, false],
                    visiting,
                )?;
                line.push(bound_to_cell(&bound));
            }
            out.push(line);
        }
        ArrayGrid::new(out)
    }

    /// Shared REDUCE/SCAN argument shape (Leap-50):
    /// `([initial],array,lambda)` with a 2-parameter
    /// lambda; an omitted initial value means the first
    /// array element seeds the accumulator and iteration
    /// starts at the second element.
    fn scan_reduce_parts(
        &self,
        args: &[Expr],
        visiting: &mut HashSet<CellAddr>,
    ) -> Result<(Option<Expr>, ArrayGrid, Expr), String> {
        let (initial, array_arg, lambda_arg) = match args {
            [array, lambda] => (None, array, lambda),
            [initial, array, lambda] if matches!(initial, Expr::Missing) => (None, array, lambda),
            [initial, array, lambda] => (Some(self.eval_bound(initial, visiting)?), array, lambda),
            _ => return Err("#VALUE!".into()),
        };
        let lambda = self.resolve_lambda(lambda_arg, visiting, Some(2))?;
        let grid = self.eval_array(array_arg, visiting)?;
        Ok((initial, grid, lambda))
    }

    /// `REDUCE([initial],array,lambda)` (Leap-50):
    /// row-major fold; the accumulator may be a scalar,
    /// an array, or a LAMBDA, and an error accumulator
    /// is passed through the lambda (IFERROR can
    /// recover) rather than aborting the fold.
    fn eval_reduce_bound(
        &self,
        args: &[Expr],
        visiting: &mut HashSet<CellAddr>,
    ) -> Result<Expr, String> {
        let (initial, grid, lambda) = self.scan_reduce_parts(args, visiting)?;
        let values = grid.flatten();
        let (mut accumulator, start) = match initial {
            Some(bound) => (bound, 0),
            None => (literal_expr(&values[0]), 1),
        };
        for value in &values[start..] {
            accumulator = self.call_lambda_bound(
                &lambda,
                vec![accumulator, literal_expr(value)],
                vec![false, false],
                visiting,
            )?;
        }
        Ok(accumulator)
    }

    /// `SCAN([initial],array,lambda)` (Leap-50): the
    /// running accumulator at every array position, same
    /// shape as the array. An array/LAMBDA accumulator
    /// has no cell to land in and refuses `#VALUE!`
    /// whole; an error accumulator is an error cell and
    /// the scan continues through the lambda.
    fn eval_scan(
        &self,
        args: &[Expr],
        visiting: &mut HashSet<CellAddr>,
    ) -> Result<ArrayGrid, String> {
        let (initial, grid, lambda) = self.scan_reduce_parts(args, visiting)?;
        let (rows, cols) = (grid.height(), grid.width());
        let values = grid.flatten();
        let mut out: Vec<CellValue> = Vec::with_capacity(values.len());
        let (mut accumulator, start) = match initial {
            Some(bound) => (bound, 0),
            None => {
                let seed = literal_expr(&values[0]);
                out.push(bound_to_cell(&seed));
                (seed, 1)
            }
        };
        for value in &values[start..] {
            accumulator = self.call_lambda_bound(
                &lambda,
                vec![accumulator, literal_expr(value)],
                vec![false, false],
                visiting,
            )?;
            if matches!(&accumulator, Expr::Lambda { .. })
                || matches!(&accumulator, Expr::Array(rows) if rows.len() > 1 || rows[0].len() > 1)
            {
                return Err("#VALUE!".into());
            }
            out.push(bound_to_cell(&accumulator));
        }
        ArrayGrid::new(
            out.chunks(cols)
                .map(|chunk| chunk.to_vec())
                .collect::<Vec<_>>()
                .into_iter()
                .take(rows)
                .collect(),
        )
    }

    fn eval_array_call(
        &self,
        name: &str,
        args: &[Expr],
        visiting: &mut HashSet<CellAddr>,
    ) -> Result<ArrayGrid, String> {
        let arity = |min: usize, max: usize| -> Result<(), String> {
            if args.len() < min || args.len() > max {
                Err("#VALUE!".into())
            } else {
                Ok(())
            }
        };
        match name {
            // LET / LAMBDA family (Leap-50).
            "LET" => bound_to_grid(&self.eval_let_bound(args, visiting)?),
            "REDUCE" => bound_to_grid(&self.eval_reduce_bound(args, visiting)?),
            "MAP" => self.eval_map(args, visiting),
            "BYROW" => self.eval_by_row_col(true, args, visiting),
            "BYCOL" => self.eval_by_row_col(false, args, visiting),
            "MAKEARRAY" => self.eval_makearray(args, visiting),
            "SCAN" => self.eval_scan(args, visiting),
            "LAMBDA" => {
                parse_lambda_call(args)?;
                Err("#CALC!".into())
            }
            "ISOMITTED" => Err("#VALUE!".into()),
            "SORT" => {
                arity(1, 4)?;
                let array = self.array_arg(args, 0, visiting)?;
                let index = self.scalar_num_arg(args, 1, 1.0, visiting)? as i64;
                let order = self.scalar_num_arg(args, 2, 1.0, visiting)?;
                if order != 1.0 && order != -1.0 {
                    return Err("#VALUE!".into());
                }
                let by_col = self.scalar_bool_arg(args, 3, false, visiting)?;
                spill::sort(&array, index, order < 0.0, by_col)
            }
            "SORTBY" => {
                if args.len() < 2 {
                    return Err("#VALUE!".into());
                }
                let array = self.array_arg(args, 0, visiting)?;
                let mut keys = Vec::new();
                let mut i = 1;
                while i < args.len() {
                    let by = self.array_arg(args, i, visiting)?;
                    if by.height() > 1 && by.width() > 1 {
                        return Err("#VALUE!".into());
                    }
                    // The next argument is an order only when it
                    // is a scalar 1/-1; an array starts a new key.
                    let mut descending = false;
                    if i + 1 < args.len() && !contains_array(&args[i + 1]) {
                        let order = self.eval(&args[i + 1], visiting)?.as_number()?;
                        if order != 1.0 && order != -1.0 {
                            return Err("#VALUE!".into());
                        }
                        descending = order < 0.0;
                        i += 1;
                    }
                    keys.push((by.flatten(), descending));
                    i += 1;
                }
                spill::sort_by(&array, &keys)
            }
            "UNIQUE" => {
                arity(1, 3)?;
                let array = self.array_arg(args, 0, visiting)?;
                let by_col = self.scalar_bool_arg(args, 1, false, visiting)?;
                let exactly_once = self.scalar_bool_arg(args, 2, false, visiting)?;
                spill::unique(&array, by_col, exactly_once)
            }
            "FILTER" => {
                arity(2, 3)?;
                let array = self.array_arg(args, 0, visiting)?;
                let include = self.array_arg(args, 1, visiting)?;
                let if_empty = match args.get(2) {
                    Some(e) if !matches!(e, Expr::Missing) => Some(self.eval(e, visiting)?),
                    _ => None,
                };
                spill::filter(&array, &include, if_empty)
            }
            "SEQUENCE" => {
                arity(1, 4)?;
                let rows = self.scalar_num_arg(args, 0, 0.0, visiting)? as i64;
                let cols = self.scalar_num_arg(args, 1, 1.0, visiting)? as i64;
                let start = self.scalar_num_arg(args, 2, 1.0, visiting)?;
                let step = self.scalar_num_arg(args, 3, 1.0, visiting)?;
                spill::sequence(rows, cols, start, step)
            }
            "TAKE" | "DROP" => {
                arity(2, 3)?;
                let array = self.array_arg(args, 0, visiting)?;
                let rows = self.scalar_num_arg(args, 1, 0.0, visiting)? as i64;
                let cols = if Self::arg_present(args, 2) {
                    Some(self.scalar_num_arg(args, 2, 0.0, visiting)? as i64)
                } else {
                    None
                };
                if name == "TAKE" {
                    spill::take(&array, rows, cols)
                } else {
                    spill::drop(&array, rows, cols)
                }
            }
            "HSTACK" | "VSTACK" => {
                if args.is_empty() {
                    return Err("#VALUE!".into());
                }
                let mut arrays = Vec::new();
                for arg in args {
                    arrays.push(self.eval_array(arg, visiting)?);
                }
                if name == "HSTACK" {
                    spill::hstack(&arrays)
                } else {
                    spill::vstack(&arrays)
                }
            }
            "TOCOL" | "TOROW" => {
                arity(1, 3)?;
                let array = self.array_arg(args, 0, visiting)?;
                let ignore = self.scalar_num_arg(args, 1, 0.0, visiting)? as i64;
                let by_col = self.scalar_bool_arg(args, 2, false, visiting)?;
                spill::to_vector(&array, ignore, by_col, name == "TOROW")
            }
            "WRAPROWS" | "WRAPCOLS" => {
                arity(2, 3)?;
                let vector = self.array_arg(args, 0, visiting)?;
                if vector.height() > 1 && vector.width() > 1 {
                    return Err("#VALUE!".into());
                }
                let wrap = self.scalar_num_arg(args, 1, 0.0, visiting)? as i64;
                let pad = match args.get(2) {
                    Some(e) if !matches!(e, Expr::Missing) => self.eval(e, visiting)?,
                    _ => CellValue::Error("#N/A".into()),
                };
                if name == "WRAPROWS" {
                    spill::wrap_rows(&vector, wrap, pad)
                } else {
                    spill::wrap_cols(&vector, wrap, pad)
                }
            }
            "EXPAND" => {
                arity(2, 4)?;
                let array = self.array_arg(args, 0, visiting)?;
                let rows = self.scalar_num_arg(args, 1, 0.0, visiting)? as i64;
                let cols = if Self::arg_present(args, 2) {
                    Some(self.scalar_num_arg(args, 2, 0.0, visiting)? as i64)
                } else {
                    None
                };
                let pad = match args.get(3) {
                    Some(e) if !matches!(e, Expr::Missing) => self.eval(e, visiting)?,
                    _ => CellValue::Error("#N/A".into()),
                };
                spill::expand(&array, rows, cols, pad)
            }
            "CHOOSECOLS" | "CHOOSEROWS" => {
                if args.len() < 2 {
                    return Err("#VALUE!".into());
                }
                let array = self.array_arg(args, 0, visiting)?;
                // Picks may be scalars or one array of picks.
                let mut picks = Vec::new();
                for arg in &args[1..] {
                    if contains_array(arg) {
                        for v in self.eval_array(arg, visiting)?.flatten() {
                            picks.push(v.as_number()? as i64);
                        }
                    } else {
                        picks.push(self.eval(arg, visiting)?.as_number()? as i64);
                    }
                }
                if name == "CHOOSECOLS" {
                    spill::choose_cols(&array, &picks)
                } else {
                    spill::choose_rows(&array, &picks)
                }
            }
            "TEXTSPLIT" => {
                arity(1, 6)?;
                let text = self.eval(&args[0], visiting)?.display();
                let delims =
                    |idx: usize, visiting: &mut HashSet<CellAddr>| -> Result<Vec<String>, String> {
                        match args.get(idx) {
                            None | Some(Expr::Missing) => Ok(Vec::new()),
                            Some(e) if contains_array(e) => Ok(self
                                .eval_array(e, visiting)?
                                .flatten()
                                .iter()
                                .map(|v| v.display())
                                .collect()),
                            Some(e) => Ok(vec![self.eval(e, visiting)?.display()]),
                        }
                    };
                let col_delims = delims(1, visiting)?;
                let row_delims = delims(2, visiting)?;
                let ignore_empty = self.scalar_bool_arg(args, 3, false, visiting)?;
                let match_mode = self.scalar_num_arg(args, 4, 0.0, visiting)? as i64;
                if match_mode != 0 && match_mode != 1 {
                    return Err("#VALUE!".into());
                }
                let pad = match args.get(5) {
                    Some(e) if !matches!(e, Expr::Missing) => self.eval(e, visiting)?,
                    _ => CellValue::Error("#N/A".into()),
                };
                spill::text_split(
                    &text,
                    &col_delims,
                    &row_delims,
                    ignore_empty,
                    match_mode == 1,
                    pad,
                )
            }
            "TRANSPOSE" => {
                arity(1, 1)?;
                Ok(self.array_arg(args, 0, visiting)?.transpose())
            }
            "MODE.MULT" => {
                arity(1, 1)?;
                spill::mode_mult(&self.array_arg(args, 0, visiting)?)
            }
            "TREND" | "GROWTH" => {
                arity(1, 4)?;
                let y = self.array_arg(args, 0, visiting)?;
                let x = if Self::arg_present(args, 1) {
                    Some(self.array_arg(args, 1, visiting)?)
                } else {
                    None
                };
                let new_x = if Self::arg_present(args, 2) {
                    Some(self.array_arg(args, 2, visiting)?)
                } else {
                    None
                };
                let const_ = self.scalar_bool_arg(args, 3, true, visiting)?;
                if name == "TREND" {
                    crate::regress::trend(&y, x.as_ref(), new_x.as_ref(), const_)
                } else {
                    crate::regress::growth(&y, x.as_ref(), new_x.as_ref(), const_)
                }
            }
            "LINEST" | "LOGEST" => {
                arity(1, 4)?;
                let y = self.array_arg(args, 0, visiting)?;
                let x = if Self::arg_present(args, 1) {
                    Some(self.array_arg(args, 1, visiting)?)
                } else {
                    None
                };
                let const_ = self.scalar_bool_arg(args, 2, true, visiting)?;
                let stats = self.scalar_bool_arg(args, 3, false, visiting)?;
                if name == "LINEST" {
                    crate::regress::linest(&y, x.as_ref(), const_, stats)
                } else {
                    crate::regress::logest(&y, x.as_ref(), const_, stats)
                }
            }
            "MMULT" => {
                arity(2, 2)?;
                let a = self.array_arg(args, 0, visiting)?;
                let b = self.array_arg(args, 1, visiting)?;
                crate::regress::mmult(&a, &b)
            }
            "MINVERSE" => {
                arity(1, 1)?;
                crate::regress::minverse(&self.array_arg(args, 0, visiting)?)
            }
            "MDETERM" => {
                arity(1, 1)?;
                crate::regress::mdeterm(&self.array_arg(args, 0, visiting)?)
            }
            "MUNIT" => {
                // MUNIT(dimension): the dimension x dimension
                // identity matrix, spilling like MMULT.
                // Dimension truncates; below 1 or past the
                // spill cap is #VALUE!, as in Excel.
                arity(1, 1)?;
                let dimension = self.eval(&args[0], visiting)?.as_number()?.trunc();
                if dimension < 1.0 || dimension * dimension > spill::MAX_SPILL_CELLS as f64 {
                    return Err("#VALUE!".into());
                }
                let dimension = dimension as usize;
                ArrayGrid::new(
                    (0..dimension)
                        .map(|row| {
                            (0..dimension)
                                .map(|col| CellValue::Number(if row == col { 1.0 } else { 0.0 }))
                                .collect()
                        })
                        .collect(),
                )
            }
            "RANDARRAY" => {
                arity(0, 5)?;
                let rows = self.scalar_num_arg(args, 0, 1.0, visiting)? as i64;
                let cols = self.scalar_num_arg(args, 1, 1.0, visiting)? as i64;
                let min = self.scalar_num_arg(args, 2, 0.0, visiting)?;
                let max = self.scalar_num_arg(args, 3, 1.0, visiting)?;
                let integer = self.scalar_bool_arg(args, 4, false, visiting)?;
                spill::rand_array(self.volatile_seed(), rows, cols, min, max, integer)
            }
            // Lazy branch functions returning arrays: only
            // the taken branch evaluates, as an array.
            "CHOOSE" => {
                if args.len() < 2 || args.len() > 255 {
                    return Err("#VALUE!".into());
                }
                let idx = self.eval(&args[0], visiting)?.as_number()? as i64;
                if idx < 1 || idx as usize >= args.len() {
                    return Err("#VALUE!".into());
                }
                self.eval_array(&args[idx as usize], visiting)
            }
            "IF" if args.iter().any(contains_array) && !contains_array(&args[0]) => {
                if args.len() < 2 || args.len() > 3 {
                    return Err("#VALUE!".into());
                }
                // A scalar condition picks a whole branch
                // array; an array condition broadcasts
                // elementwise (the fallback below).
                if self.eval(&args[0], visiting)?.truthy()? {
                    self.eval_array(&args[1], visiting)
                } else {
                    match args.get(2) {
                        Some(e) => self.eval_array(e, visiting),
                        None => Ok(ArrayGrid::scalar(CellValue::Bool(false))),
                    }
                }
            }
            "IFERROR" | "IFNA" if matches!(args.first(), Some(e) if contains_array(e)) => {
                if args.len() != 2 {
                    return Err("#VALUE!".into());
                }
                match self.eval_array(&args[0], visiting) {
                    Ok(grid) => Ok(grid),
                    Err(e) if name == "IFERROR" || e == "#N/A" => {
                        self.eval_array(&args[1], visiting)
                    }
                    Err(e) => Err(e),
                }
            }
            "SWITCH" if args.iter().any(contains_array) => {
                if args.len() < 3 || args.len() > 255 {
                    return Err("#VALUE!".into());
                }
                let subject = self.eval(&args[0], visiting)?;
                if let CellValue::Error(e) = &subject {
                    return Err(e.clone());
                }
                let mut i = 1usize;
                while i + 1 < args.len() {
                    let candidate = self.eval(&args[i], visiting)?;
                    if lookup_eq(&candidate, &subject) {
                        return self.eval_array(&args[i + 1], visiting);
                    }
                    i += 2;
                }
                if i < args.len() {
                    return self.eval_array(&args[i], visiting);
                }
                Err("#N/A".into())
            }
            "IFS" if args.iter().any(contains_array) => {
                if args.len() < 2 || args.len() % 2 != 0 || args.len() > 254 {
                    return Err("#VALUE!".into());
                }
                for pair in args.chunks(2) {
                    if self.eval(&pair[0], visiting)?.truthy()? {
                        return self.eval_array(&pair[1], visiting);
                    }
                }
                Err("#N/A".into())
            }
            "INDEX" => {
                arity(2, 4)?;
                if args.len() == 4 && self.eval(&args[3], visiting)?.as_number()? as i64 != 1 {
                    return Err("#REF!".into());
                }
                let array = self.array_arg(args, 0, visiting)?;
                let first = self.eval(&args[1], visiting)?.as_number()? as i64;
                let (row, col) = match args.get(2) {
                    Some(e) if !matches!(e, Expr::Missing) => {
                        (first, self.eval(e, visiting)?.as_number()? as i64)
                    }
                    _ if array.height() == 1 && array.width() > 1 => (1, first),
                    _ if array.width() == 1 => (first, 1),
                    // One index into a 2-D array: the whole row.
                    _ => (first, 0),
                };
                if row < 0
                    || col < 0
                    || row as usize > array.height()
                    || col as usize > array.width()
                {
                    return Err("#REF!".into());
                }
                match (row, col) {
                    (0, 0) => Ok(array),
                    (0, c) => ArrayGrid::new(
                        array
                            .rows
                            .iter()
                            .map(|r| vec![r[c as usize - 1].clone()])
                            .collect(),
                    ),
                    (r, 0) => ArrayGrid::new(vec![array.rows[r as usize - 1].clone()]),
                    (r, c) => Ok(ArrayGrid::scalar(
                        array.rows[r as usize - 1][c as usize - 1].clone(),
                    )),
                }
            }
            "XLOOKUP" => {
                arity(3, 6)?;
                let lookup = self.eval(&args[0], visiting)?;
                if let CellValue::Error(e) = &lookup {
                    return Err(e.clone());
                }
                let key_grid = self.array_arg(args, 1, visiting)?;
                if key_grid.height() > 1 && key_grid.width() > 1 {
                    return Err("#VALUE!".into());
                }
                let keys = key_grid.flatten();
                let returns = self.array_arg(args, 2, visiting)?;
                let vertical = key_grid.width() == 1;
                let extent = if vertical {
                    returns.height()
                } else {
                    returns.width()
                };
                if keys.len() != extent {
                    return Err("#VALUE!".into());
                }
                let match_mode = self.scalar_num_arg(args, 4, 0.0, visiting)? as i64;
                let search_mode = self.scalar_num_arg(args, 5, 1.0, visiting)? as i64;
                if !matches!(match_mode, -1..=2) || !matches!(search_mode, -2..=-1 | 1..=2) {
                    return Err("#VALUE!".into());
                }
                match lookup_find(&lookup, &keys, match_mode, search_mode) {
                    Some(i) if vertical => ArrayGrid::new(vec![returns.rows[i].clone()]),
                    Some(i) => {
                        ArrayGrid::new(returns.rows.iter().map(|r| vec![r[i].clone()]).collect())
                    }
                    None => match args.get(3) {
                        // if_not_found is lazy and may itself
                        // spill; omitted means #N/A.
                        Some(e) if !matches!(e, Expr::Missing) => self.eval_array(e, visiting),
                        _ => Err("#N/A".into()),
                    },
                }
            }
            "REGEXEXTRACT" => {
                // REGEXEXTRACT(text, pattern, [return_mode],
                // [case_sensitivity]): mode 0 first match
                // (broadcasts over array text/pattern), mode 1
                // every match as a column, mode 2 capture
                // groups of the first match as a row. Modes
                // 1/2 take scalar text/pattern only. No match
                // is #N/A; an invalid pattern or option is
                // #VALUE!.
                arity(2, 4)?;
                let mode = self.scalar_num_arg(args, 2, 0.0, visiting)? as i64;
                let case = self.scalar_num_arg(args, 3, 0.0, visiting)? as i64;
                if !matches!(mode, 0..=2) || !matches!(case, 0 | 1) {
                    return Err("#VALUE!".into());
                }
                if mode == 0 && (contains_array(&args[0]) || contains_array(&args[1])) {
                    let texts = self.eval_array(&args[0], visiting)?;
                    let patterns = self.eval_array(&args[1], visiting)?;
                    let (rows, cols) = broadcast_dims(&texts, &patterns)?;
                    let mut out = Vec::with_capacity(rows);
                    for r in 0..rows {
                        let mut line = Vec::with_capacity(cols);
                        for c in 0..cols {
                            line.push(
                                match regex_extract_scalar(
                                    &broadcast_get(&texts, r, c),
                                    &broadcast_get(&patterns, r, c),
                                    case == 1,
                                ) {
                                    Ok(v) => v,
                                    Err(e) => CellValue::Error(e),
                                },
                            );
                        }
                        out.push(line);
                    }
                    return ArrayGrid::new(out);
                }
                let text_value = self.eval(&args[0], visiting)?;
                if let CellValue::Error(e) = &text_value {
                    return Err(e.clone());
                }
                let pattern_value = self.eval(&args[1], visiting)?;
                if let CellValue::Error(e) = &pattern_value {
                    return Err(e.clone());
                }
                let text = text_value.display();
                let re = crate::regex_funcs::Regex::compile(&pattern_value.display(), case == 1)
                    .map_err(|_| "#VALUE!".to_string())?;
                match mode {
                    0 => Ok(ArrayGrid::scalar(regex_extract_first(&re, &text)?)),
                    1 => {
                        let matches = re.find_all(&text).map_err(|_| "#VALUE!".to_string())?;
                        if matches.is_empty() {
                            return Err("#N/A".into());
                        }
                        if matches.len() > spill::MAX_SPILL_CELLS {
                            return Err("#VALUE!".into());
                        }
                        ArrayGrid::new(
                            matches
                                .iter()
                                .map(|m| {
                                    vec![CellValue::Text(crate::regex_funcs::slice_chars(
                                        &text, m.start, m.end,
                                    ))]
                                })
                                .collect(),
                        )
                    }
                    _ => {
                        if re.group_count == 0 {
                            return Err("#VALUE!".into());
                        }
                        let m = re
                            .find_first(&text)
                            .map_err(|_| "#VALUE!".to_string())?
                            .ok_or_else(|| "#N/A".to_string())?;
                        ArrayGrid::new(vec![m
                            .groups
                            .iter()
                            .map(|g| match g {
                                Some((start, end)) => CellValue::Text(
                                    crate::regex_funcs::slice_chars(&text, *start, *end),
                                ),
                                // A group that did not
                                // participate spills #N/A.
                                None => CellValue::Error("#N/A".into()),
                            })
                            .collect()])
                    }
                }
            }
            "TEXTBEFORE" | "TEXTAFTER" => {
                // Broadcast over the text array (and an array
                // if_not_found); the delimiter argument keeps
                // its list meaning and the scalar options are
                // re-evaluated per element by the scalar path.
                if args.len() < 2 || args.len() > 6 {
                    return Err("#VALUE!".into());
                }
                let texts = self.eval_array(&args[0], visiting)?;
                let fallback = match args.get(5) {
                    Some(e) if contains_array(e) => Some(self.eval_array(e, visiting)?),
                    _ => None,
                };
                let (rows, cols) = match &fallback {
                    Some(grid) => broadcast_dims(&texts, grid)?,
                    None => (texts.height(), texts.width()),
                };
                let mut out = Vec::with_capacity(rows);
                for r in 0..rows {
                    let mut line = Vec::with_capacity(cols);
                    for c in 0..cols {
                        let mut literal_args: Vec<Expr> = args.to_vec();
                        literal_args[0] = literal_expr(&broadcast_get(&texts, r, c));
                        if let Some(grid) = &fallback {
                            literal_args[5] = literal_expr(&broadcast_get(grid, r, c));
                        }
                        line.push(match self.eval_call(name, &literal_args, visiting) {
                            Ok(v) => v,
                            Err(e) => CellValue::Error(e),
                        });
                    }
                    out.push(line);
                }
                ArrayGrid::new(out)
            }
            "GROUPBY" => {
                // GROUPBY(row_fields, values, function,
                // [field_headers], [total_depth], [sort_order],
                // [filter_array], [field_relationship])
                arity(3, 8)?;
                let row_fields = self.array_arg(args, 0, visiting)?;
                let values = self.array_arg(args, 1, visiting)?;
                let funcs = Self::agg_funcs_arg(args, 2)?;
                let (sort_order, sort_is_vector) = self.sort_spec_arg(args, 5, visiting)?;
                let opts = crate::groupby::GroupOptions {
                    field_headers: self.opt_int_arg(args, 3, visiting)?,
                    total_depth: self.opt_int_arg(args, 4, visiting)?,
                    sort_order,
                    sort_is_vector,
                    filter: self.filter_arg(args, 6, visiting)?,
                    field_relationship: self.opt_int_arg(args, 7, visiting)?.unwrap_or(0),
                };
                crate::groupby::groupby(&row_fields, &values, &funcs, &opts)
            }
            "PIVOTBY" => {
                // PIVOTBY(row_fields, col_fields, values,
                // function, [field_headers], [row_total_depth],
                // [row_sort_order], [col_total_depth],
                // [col_sort_order], [filter_array],
                // [relative_to]); col_fields may be omitted.
                arity(4, 11)?;
                let row_fields = self.array_arg(args, 0, visiting)?;
                let col_fields = match args.get(1) {
                    Some(Expr::Missing) | None => None,
                    Some(e) => Some(self.eval_array(e, visiting)?),
                };
                let values = self.array_arg(args, 2, visiting)?;
                let funcs = Self::agg_funcs_arg(args, 3)?;
                let (row_sort_order, row_sort_is_vector) = self.sort_spec_arg(args, 6, visiting)?;
                let (col_sort_order, col_sort_is_vector) = self.sort_spec_arg(args, 8, visiting)?;
                let opts = crate::groupby::PivotOptions {
                    field_headers: self.opt_int_arg(args, 4, visiting)?,
                    row_total_depth: self.opt_int_arg(args, 5, visiting)?,
                    row_sort_order,
                    row_sort_is_vector,
                    col_total_depth: self.opt_int_arg(args, 7, visiting)?,
                    col_sort_order,
                    col_sort_is_vector,
                    filter: self.filter_arg(args, 9, visiting)?,
                    relative_to: self.opt_int_arg(args, 10, visiting)?.unwrap_or(0),
                };
                crate::groupby::pivotby(&row_fields, col_fields.as_ref(), &values, &funcs, &opts)
            }
            _ => {
                // Elementwise scalar functions broadcast over
                // their array arguments: ABS(A1:A3),
                // IF(A1:A3>0,"y","n"), UPPER(B1:B3)...
                if !is_elementwise_function(name) {
                    // A scalar call with no array arguments
                    // (e.g. DATE(2007,11,15) beside a broadcast
                    // range) is a 1x1 grid, as in Excel; a
                    // non-elementwise call over an array still
                    // refuses honestly.
                    if args.iter().any(contains_array) {
                        return Err("#VALUE!".into());
                    }
                    return Ok(ArrayGrid::scalar(self.eval_call(name, args, visiting)?));
                }
                let mut grids = Vec::new();
                for arg in args {
                    grids.push(self.eval_array(arg, visiting)?);
                }
                let (mut rows, mut cols) = (1usize, 1usize);
                for grid in &grids {
                    let probe = ArrayGrid {
                        rows: vec![vec![CellValue::Empty; cols]; rows],
                    };
                    let (r, c) = broadcast_dims(&probe, grid)?;
                    rows = r;
                    cols = c;
                }
                let mut out = Vec::with_capacity(rows);
                for r in 0..rows {
                    let mut line = Vec::with_capacity(cols);
                    for c in 0..cols {
                        let literal_args: Vec<Expr> = grids
                            .iter()
                            .map(|g| literal_expr(&broadcast_get(g, r, c)))
                            .collect();
                        line.push(match self.eval_call(name, &literal_args, visiting) {
                            Ok(v) => v,
                            Err(e) => CellValue::Error(e),
                        });
                    }
                    out.push(line);
                }
                ArrayGrid::new(out)
            }
        }
    }

    fn eval_call(
        &self,
        name: &str,
        args: &[Expr],
        visiting: &mut HashSet<CellAddr>,
    ) -> Result<CellValue, String> {
        // A spill function reaching here is in a context
        // that already refused array evaluation; scalar
        // context proper implicitly intersects in `eval`
        // (Leap-26) before dispatching here.
        if spill::is_spill_function(name) {
            return Err("#VALUE!".into());
        }
        // Lazy / special forms first.
        match name {
            // LET / LAMBDA family (Leap-50): scalar context
            // proper implicit-intersects in `eval` before
            // dispatching here; a direct call gets the 1x1
            // value or an honest refusal.
            "LET" | "REDUCE" => {
                let bound = if name == "LET" {
                    self.eval_let_bound(args, visiting)?
                } else {
                    self.eval_reduce_bound(args, visiting)?
                };
                let grid = bound_to_grid(&bound)?;
                if grid.height() == 1 && grid.width() == 1 {
                    return Ok(grid.rows[0][0].clone());
                }
                return Err("#VALUE!".into());
            }
            "LAMBDA" => {
                parse_lambda_call(args)?;
                return Err("#CALC!".into());
            }
            "ISOMITTED" => return Err("#VALUE!".into()),
            "RAND" => {
                if !(args.is_empty()
                    || matches!(args.first(), Some(Expr::Missing)) && args.len() == 1)
                {
                    return Err("#VALUE!".into());
                }
                return Ok(CellValue::Number(spill::random_unit(self.volatile_seed())));
            }
            "RANDBETWEEN" => {
                if args.len() != 2 {
                    return Err("#VALUE!".into());
                }
                let lo = self.eval(&args[0], visiting)?.as_number()?.ceil();
                let hi = self.eval(&args[1], visiting)?.as_number()?.floor();
                if lo > hi {
                    return Err("#NUM!".into());
                }
                let u = spill::random_unit(self.volatile_seed());
                return Ok(CellValue::Number(
                    (lo + (u * (hi - lo + 1.0)).floor()).min(hi),
                ));
            }
            "IF" => {
                if args.len() < 2 || args.len() > 3 {
                    return Err("#VALUE!".into());
                }
                let cond = self.eval(&args[0], visiting)?.truthy()?;
                if cond {
                    return self.eval(&args[1], visiting);
                }
                return match args.get(2) {
                    Some(e) => self.eval(e, visiting),
                    None => Ok(CellValue::Bool(false)),
                };
            }
            "IFERROR" => {
                if args.len() != 2 {
                    return Err("#VALUE!".into());
                }
                return match self.eval(&args[0], visiting) {
                    Ok(CellValue::Error(_)) | Err(_) => self.eval(&args[1], visiting),
                    other => other,
                };
            }
            "IFNA" => {
                // IFNA(value, value_if_na): lazy fallback only for
                // #N/A; other errors propagate (unlike IFERROR).
                if args.len() != 2 {
                    return Err("#VALUE!".into());
                }
                return match self.eval(&args[0], visiting) {
                    Ok(CellValue::Error(e)) if e == "#N/A" => self.eval(&args[1], visiting),
                    Err(e) if e == "#N/A" => self.eval(&args[1], visiting),
                    other => other,
                };
            }
            "IFS" => {
                // IFS(cond1, value1, [cond2, value2, ...]): first
                // true condition wins; values are lazy, so an
                // error in an untaken branch never surfaces. No
                // true condition is #N/A, as in Excel.
                if args.len() < 2 || args.len() % 2 != 0 || args.len() > 254 {
                    return Err("#VALUE!".into());
                }
                for pair in args.chunks(2) {
                    if self.eval(&pair[0], visiting)?.truthy()? {
                        return self.eval(&pair[1], visiting);
                    }
                }
                return Err("#N/A".into());
            }
            "TEXTJOIN" => {
                // TEXTJOIN(delimiter, ignore_empty, text1, ...):
                // ranges flatten row-major; ignore_empty drops
                // empty cells (and empty strings). Result is
                // capped at Excel's 32767-char cell limit with an
                // honest #VALUE! rather than truncation.
                if args.len() < 3 {
                    return Err("#VALUE!".into());
                }
                let delim = self.eval(&args[0], visiting)?.display();
                let ignore_empty = self.eval(&args[1], visiting)?.truthy()?;
                let mut parts: Vec<String> = Vec::new();
                for a in &args[2..] {
                    for v in self.arg_values(a, visiting)? {
                        if let CellValue::Error(e) = &v {
                            return Err(e.clone());
                        }
                        let t = v.display();
                        if ignore_empty && t.is_empty() {
                            continue;
                        }
                        parts.push(t);
                    }
                }
                let joined = parts.join(&delim);
                if joined.chars().count() > 32_767 {
                    return Err("#VALUE!".into());
                }
                return Ok(CellValue::Text(joined));
            }
            "PERCENTOF" => {
                // PERCENTOF(data_subset, data_all):
                // SUM(subset) / SUM(all), range semantics.
                if args.len() != 2 {
                    return Err("#VALUE!".into());
                }
                let subset = self.arg_values(&args[0], visiting)?;
                let all = self.arg_values(&args[1], visiting)?;
                return match crate::groupby::percent_of(&subset, &all) {
                    CellValue::Error(e) => Err(e),
                    v => Ok(v),
                };
            }
            "TEXTBEFORE" | "TEXTAFTER" => {
                // TEXTBEFORE/TEXTAFTER(text, delimiter,
                // [instance_num], [match_mode], [match_end],
                // [if_not_found]): delimiter may be a scalar,
                // range or array constant (a delimiter list);
                // if_not_found is lazy and may return any
                // type. Empty text returns empty text.
                if args.len() < 2 || args.len() > 6 {
                    return Err("#VALUE!".into());
                }
                let text_value = self.eval(&args[0], visiting)?;
                if let CellValue::Error(e) = &text_value {
                    return Err(e.clone());
                }
                let text = text_value.display();
                let mut delimiters = Vec::new();
                for v in self.arg_values(&args[1], visiting)? {
                    if let CellValue::Error(e) = &v {
                        return Err(e.clone());
                    }
                    delimiters.push(v.display());
                }
                let instance = self.scalar_num_arg(args, 2, 1.0, visiting)? as i64;
                let match_mode = self.scalar_num_arg(args, 3, 0.0, visiting)? as i64;
                let match_end = self.scalar_num_arg(args, 4, 0.0, visiting)? as i64;
                if instance == 0 || !matches!(match_mode, 0 | 1) || !matches!(match_end, 0 | 1) {
                    return Err("#VALUE!".into());
                }
                if text.is_empty() {
                    return Ok(CellValue::Text(String::new()));
                }
                if instance.unsigned_abs() > text.chars().count() as u64 {
                    return Err("#VALUE!".into());
                }
                return match text_before_after(
                    name == "TEXTBEFORE",
                    &text,
                    &delimiters,
                    instance,
                    match_mode == 1,
                    match_end == 1,
                ) {
                    Some(found) => Ok(CellValue::Text(found)),
                    None => match args.get(5) {
                        Some(e) if !matches!(e, Expr::Missing) => self.eval(e, visiting),
                        _ => Err("#N/A".into()),
                    },
                };
            }
            "COMPLEX" | "IMABS" | "IMAGINARY" | "IMARGUMENT" | "IMCONJUGATE" | "IMCOS"
            | "IMCOSH" | "IMCOT" | "IMCSC" | "IMCSCH" | "IMDIV" | "IMEXP" | "IMLN" | "IMLOG10"
            | "IMLOG2" | "IMPOWER" | "IMPRODUCT" | "IMREAL" | "IMSEC" | "IMSECH" | "IMSIN"
            | "IMSINH" | "IMSQRT" | "IMSUB" | "IMSUM" | "IMTAN" => {
                // Complex-number family (chief lane 4,
                // 2026-12-22): Excel `a+bi` text arithmetic in
                // `complex_funcs`; every name broadcasts
                // elementwise over array arguments via the
                // elementwise path. Missing (,,) arguments
                // stay missing so arity refuses honestly
                // instead of coercing to zero.
                let mut values = Vec::with_capacity(args.len());
                for arg in args {
                    if matches!(arg, Expr::Missing) {
                        return Err("#VALUE!".into());
                    }
                    values.push(self.eval(arg, visiting)?);
                }
                return crate::complex_funcs::eval_complex(name, &values);
            }
            "BIN2DEC" | "BIN2HEX" | "BIN2OCT" | "DEC2BIN" | "DEC2HEX" | "DEC2OCT" | "HEX2BIN"
            | "HEX2DEC" | "HEX2OCT" | "OCT2BIN" | "OCT2DEC" | "OCT2HEX" | "CONVERT" => {
                // Engineering base-conversion + CONVERT
                // family (chief lane 4 NEXT, 2026-12-22):
                // fixed-width two's-complement spellings and
                // the Excel unit table in `convert_funcs`;
                // every name broadcasts elementwise over
                // array arguments via the elementwise path.
                // Missing (,,) arguments stay missing so
                // arity refuses honestly instead of
                // coercing to zero.
                let mut values = Vec::with_capacity(args.len());
                for arg in args {
                    if matches!(arg, Expr::Missing) {
                        return Err("#VALUE!".into());
                    }
                    values.push(self.eval(arg, visiting)?);
                }
                return crate::convert_funcs::eval_convert_family(name, &values);
            }
            "ACOT" | "ACOTH" | "COT" | "COTH" | "CSC" | "CSCH" | "SEC" | "SECH" | "BASE"
            | "DECIMAL" | "FLOOR.PRECISE" | "CEILING.PRECISE" | "ISO.CEILING" | "ARABIC"
            | "COMBINA" | "PERMUTATIONA" => {
                // Math & Trig remainder (chief lane 4,
                // 2026-12-23): reciprocal/inverse trig,
                // BASE/DECIMAL, precise rounding, ARABIC,
                // COMBINA/PERMUTATIONA in `math_funcs`;
                // every name broadcasts elementwise over
                // array arguments. Missing (,,) arguments
                // refuse instead of coercing to zero.
                let mut values = Vec::with_capacity(args.len());
                for arg in args {
                    if matches!(arg, Expr::Missing) {
                        return Err("#VALUE!".into());
                    }
                    values.push(self.eval(arg, visiting)?);
                }
                return crate::math_funcs::eval_math(name, &values);
            }
            "SUBTOTAL" | "AGGREGATE" => {
                // SUBTOTAL(function_num, ref1, ...) and
                // AGGREGATE(function_num, options, ref... /
                // array, k) (chief lane 4, 2026-12-23).
                // SUBTOTAL always ignores filter-hidden
                // rows and nested SUBTOTAL cells in its
                // refs (101-111 also ignore manually hidden
                // rows in Excel; this sheet model has no
                // manual row-hide state, so they coincide).
                // AGGREGATE options 0-7 select ignoring
                // nested SUBTOTAL/AGGREGATE cells, hidden
                // rows and errors. Cross-sheet/3-D refs
                // carry values only in the linked snapshot,
                // so hidden/nested exclusion cannot apply
                // there (documented in GAPS.md).
                if name == "SUBTOTAL" {
                    if args.len() < 2 || args.len() > 255 {
                        return Err("#VALUE!".into());
                    }
                    let function = self.eval(&args[0], visiting)?.as_number()?.trunc();
                    let function = if (1.0..=11.0).contains(&function) {
                        function as u32
                    } else if (101.0..=111.0).contains(&function) {
                        function as u32 - 100
                    } else {
                        return Err("#VALUE!".into());
                    };
                    let values =
                        self.aggregate_values(&args[1..], true, &["SUBTOTAL"], visiting)?;
                    return crate::math_funcs::aggregate(function, &values, false, None);
                }
                if args.len() < 3 || args.len() > 255 {
                    return Err("#VALUE!".into());
                }
                let function = self.eval(&args[0], visiting)?.as_number()?.trunc();
                let options = self.eval(&args[1], visiting)?.as_number()?.trunc();
                if !(1.0..=19.0).contains(&function) || !(0.0..=7.0).contains(&options) {
                    return Err("#VALUE!".into());
                }
                let function = function as u32;
                let options = options as u32;
                // Options: 0 nested, 1 hidden+nested,
                // 2 errors+nested, 3 hidden+errors+nested,
                // 4 nothing, 5 hidden, 6 errors,
                // 7 hidden+errors.
                let ignore_nested = options <= 3;
                let ignore_hidden = matches!(options, 1 | 3 | 5 | 7);
                let ignore_errors = matches!(options, 2 | 3 | 6 | 7);
                let nested: &[&str] = if ignore_nested {
                    &["SUBTOTAL", "AGGREGATE"]
                } else {
                    &[]
                };
                if function >= 14 {
                    // LARGE/SMALL/PERCENTILE/QUARTILE forms
                    // take exactly one array plus k.
                    if args.len() != 4 {
                        return Err("#VALUE!".into());
                    }
                    let k = self.eval(&args[3], visiting)?.as_number()?;
                    let values =
                        self.aggregate_values(&args[2..3], ignore_hidden, nested, visiting)?;
                    return crate::math_funcs::aggregate(function, &values, ignore_errors, Some(k));
                }
                let values = self.aggregate_values(&args[2..], ignore_hidden, nested, visiting)?;
                return crate::math_funcs::aggregate(function, &values, ignore_errors, None);
            }
            "REGEXTEST" | "REGEXREPLACE" => {
                // REGEXTEST(text, pattern, [case_sensitivity])
                // and REGEXREPLACE(text, pattern, replacement,
                // [occurrence], [case_sensitivity]). Both
                // broadcast elementwise over array arguments.
                // case_sensitivity 0 = case-sensitive
                // (default), 1 = case-insensitive; anything
                // else, an invalid pattern, or a pattern that
                // exhausts the matching budget is #VALUE!.
                let (min, max, case_idx) = if name == "REGEXTEST" {
                    (2, 3, 2)
                } else {
                    (3, 5, 4)
                };
                if args.len() < min || args.len() > max {
                    return Err("#VALUE!".into());
                }
                let case = self.scalar_num_arg(args, case_idx, 0.0, visiting)? as i64;
                if !matches!(case, 0 | 1) {
                    return Err("#VALUE!".into());
                }
                let text_value = self.eval(&args[0], visiting)?;
                if let CellValue::Error(e) = &text_value {
                    return Err(e.clone());
                }
                let pattern_value = self.eval(&args[1], visiting)?;
                if let CellValue::Error(e) = &pattern_value {
                    return Err(e.clone());
                }
                let text = text_value.display();
                let re = crate::regex_funcs::Regex::compile(&pattern_value.display(), case == 1)
                    .map_err(|_| "#VALUE!".to_string())?;
                if name == "REGEXTEST" {
                    return Ok(CellValue::Bool(
                        re.is_match(&text).map_err(|_| "#VALUE!".to_string())?,
                    ));
                }
                let replacement_value = self.eval(&args[2], visiting)?;
                if let CellValue::Error(e) = &replacement_value {
                    return Err(e.clone());
                }
                let occurrence = self.scalar_num_arg(args, 3, 0.0, visiting)? as i64;
                let replaced = re
                    .replace(&text, &replacement_value.display(), occurrence)
                    .map_err(|_| "#VALUE!".to_string())?;
                if replaced.chars().count() > 32_767 {
                    return Err("#VALUE!".into());
                }
                return Ok(CellValue::Text(replaced));
            }
            "VALUETOTEXT" | "ARRAYTOTEXT" => {
                // VALUETOTEXT(value, [format]) converts one
                // value (broadcasting over arrays via the
                // elementwise path); ARRAYTOTEXT(array,
                // [format]) renders a whole grid into one
                // cell. Format 0 concise, 1 strict, anything
                // else #VALUE!. An error value becomes its
                // code as text; a cycle still propagates.
                if args.is_empty() || args.len() > 2 {
                    return Err("#VALUE!".into());
                }
                let format = self.scalar_num_arg(args, 1, 0.0, visiting)? as i64;
                if !matches!(format, 0 | 1) {
                    return Err("#VALUE!".into());
                }
                if name == "VALUETOTEXT" {
                    let value = match self.eval(&args[0], visiting) {
                        Ok(v) => v,
                        Err(e) if e == "#CYCLE!" => return Err(e),
                        Err(e) => CellValue::Error(e),
                    };
                    return Ok(CellValue::Text(value_to_text(&value, format == 1)));
                }
                let grid = match self.eval_array(&args[0], visiting) {
                    Ok(grid) => grid,
                    Err(e) if e == "#CYCLE!" => return Err(e),
                    Err(e) => ArrayGrid::scalar(CellValue::Error(e)),
                };
                return Ok(CellValue::Text(array_to_text(&grid, format == 1)?));
            }
            "ISBLANK" | "ISNUMBER" | "ISTEXT" | "ISERROR" | "ISNA" | "ISLOGICAL" | "ISERR" => {
                // Information functions never propagate the
                // inspected value's error: ISERROR(1/0) is TRUE
                // and ISNUMBER(1/0) is FALSE, as in Excel.
                if args.len() != 1 {
                    return Err("#VALUE!".into());
                }
                let v = match self.eval(&args[0], visiting) {
                    Ok(v) => v,
                    Err(e) => CellValue::Error(e),
                };
                return Ok(CellValue::Bool(match name {
                    "ISBLANK" => matches!(v, CellValue::Empty),
                    "ISNUMBER" => matches!(v, CellValue::Number(_)),
                    "ISTEXT" => matches!(v, CellValue::Text(_)),
                    "ISERROR" => matches!(v, CellValue::Error(_)),
                    "ISNA" => matches!(v, CellValue::Error(e) if e == "#N/A"),
                    "ISERR" => matches!(v, CellValue::Error(e) if e != "#N/A"),
                    _ => matches!(v, CellValue::Bool(_)),
                }));
            }
            "CHOOSE" => {
                // CHOOSE(index, value1, ...): lazy, only the
                // selected branch evaluates; index truncates.
                if args.len() < 2 || args.len() > 255 {
                    return Err("#VALUE!".into());
                }
                let idx = self.eval(&args[0], visiting)?.as_number()? as i64;
                if idx < 1 || idx as usize >= args.len() {
                    return Err("#VALUE!".into());
                }
                return self.eval(&args[idx as usize], visiting);
            }
            "SWITCH" => {
                // SWITCH(expr, value1, result1, ..., [default]):
                // lazy results; no match and no default is #N/A.
                if args.len() < 3 || args.len() > 255 {
                    return Err("#VALUE!".into());
                }
                let subject = self.eval(&args[0], visiting)?;
                if let CellValue::Error(e) = &subject {
                    return Err(e.clone());
                }
                let mut i = 1usize;
                while i + 1 < args.len() {
                    let candidate = self.eval(&args[i], visiting)?;
                    if lookup_eq(&candidate, &subject) {
                        return self.eval(&args[i + 1], visiting);
                    }
                    i += 2;
                }
                if i < args.len() {
                    return self.eval(&args[i], visiting);
                }
                return Err("#N/A".into());
            }
            "ROW" | "COLUMN" | "ROWS" | "COLUMNS" => {
                // Reference geometry. ROW()/COLUMN() with no
                // argument (or an omitted one) is the host
                // formula cell (Leap-26); ROWS()/COLUMNS()
                // with none is #VALUE!, as in Excel. A scalar
                // is 1x1 for ROWS/COLUMNS and #VALUE! for
                // ROW/COLUMN.
                if args.len() > 1 {
                    return Err("#VALUE!".into());
                }
                let Some(arg) = args.first().filter(|a| !matches!(a, Expr::Missing)) else {
                    return match (name, host_cell()) {
                        ("ROW", Some(host)) => Ok(CellValue::Number(host.row as f64 + 1.0)),
                        ("COLUMN", Some(host)) => Ok(CellValue::Number(host.col as f64 + 1.0)),
                        _ => Err("#VALUE!".into()),
                    };
                };
                let n = match (name, arg, self.resolve_range(arg)?) {
                    ("ROW", Expr::Ref(_, a), _) => a.row as f64 + 1.0,
                    ("COLUMN", Expr::Ref(_, a), _) => a.col as f64 + 1.0,
                    ("ROW", _, Some((_, lo, _))) => lo.row as f64 + 1.0,
                    ("COLUMN", _, Some((_, lo, _))) => lo.col as f64 + 1.0,
                    ("ROWS", _, Some((_, lo, hi))) => (hi.row - lo.row + 1) as f64,
                    ("COLUMNS", _, Some((_, lo, hi))) => (hi.col - lo.col + 1) as f64,
                    ("ROWS", Expr::Array(rows), _) => rows.len() as f64,
                    ("COLUMNS", Expr::Array(rows), _) => rows[0].len() as f64,
                    // Array-returning expression (spill call,
                    // LET/LAMBDA result): its grid geometry.
                    ("ROWS", _, None) if contains_array(arg) => {
                        self.eval_array(arg, visiting)?.height() as f64
                    }
                    ("COLUMNS", _, None) if contains_array(arg) => {
                        self.eval_array(arg, visiting)?.width() as f64
                    }
                    ("ROWS" | "COLUMNS", _, None) => 1.0,
                    _ => return Err("#VALUE!".into()),
                };
                return Ok(CellValue::Number(n));
            }
            "ISREF" => {
                if args.len() != 1 {
                    return Err("#VALUE!".into());
                }
                let is_ref = match &args[0] {
                    Expr::Ref(..) | Expr::Range(..) | Expr::Range3d(..) => true,
                    Expr::Name(sheet, n) => self
                        .lookup_name(sheet.as_deref(), n)
                        .map(|o| o.is_some())
                        .unwrap_or(false),
                    _ => false,
                };
                return Ok(CellValue::Bool(is_ref));
            }
            "ISFORMULA" | "FORMULATEXT" => {
                // Inspect the referenced cell's stored input.
                // FORMULATEXT of a non-formula is #N/A, as in
                // Excel; a defined name resolves to its top-left.
                if args.len() != 1 {
                    return Err("#VALUE!".into());
                }
                // Cross-sheet formula text is not in the linked
                // value snapshot: honest #VALUE! there, not a
                // guess from this sheet's same-address cell.
                let addr = match &args[0] {
                    Expr::Ref(None, a) => Some(*a),
                    Expr::Ref(Some(sheet), a) if sheet.eq_ignore_ascii_case(&self.name) => Some(*a),
                    Expr::Range(None, a, _) => Some(*a),
                    Expr::Name(None, n) => self.named_range(n).map(|r| r.lo),
                    _ => None,
                };
                let Some(addr) = addr else {
                    return Err("#VALUE!".into());
                };
                let formula = self
                    .cells
                    .get(&addr)
                    .filter(|c| c.is_formula())
                    .map(|c| c.input.clone());
                return match (name, formula) {
                    ("ISFORMULA", f) => Ok(CellValue::Bool(f.is_some())),
                    (_, Some(f)) => Ok(CellValue::Text(f)),
                    _ => Err("#N/A".into()),
                };
            }
            "INDEX" => {
                // INDEX(array, row_num[, column_num[, area_num]]),
                // 1-based, as in Excel. With one index a single
                // row or column is indexed along its length; a
                // two-dimensional array with one index (or a 0
                // row/column) asks for a whole row/column, which
                // is an honest #VALUE! here as there is no spill
                // model. Out-of-range indexes are #REF!, indexes
                // truncate toward zero, and only the selected
                // cell is evaluated (errors elsewhere in the
                // array do not propagate). A scalar array is 1x1.
                // Only one area exists, so area_num must be 1.
                if args.len() < 2 || args.len() > 4 {
                    return Err("#VALUE!".into());
                }
                if args.len() == 4 && self.eval(&args[3], visiting)?.as_number()? as i64 != 1 {
                    return Err("#REF!".into());
                }
                if let Expr::Array(grid) = &args[0] {
                    let (rows, cols) = (grid.len() as i64, grid[0].len() as i64);
                    let first = self.eval(&args[1], visiting)?.as_number()? as i64;
                    let (row, col) = match args.get(2) {
                        Some(e) => (first, self.eval(e, visiting)?.as_number()? as i64),
                        None if rows == 1 && cols > 1 => (1, first),
                        None if cols == 1 => (first, 1),
                        None => return Err("#VALUE!".into()),
                    };
                    if row == 0 || col == 0 {
                        return Err("#VALUE!".into());
                    }
                    if row < 0 || row > rows || col < 0 || col > cols {
                        return Err("#REF!".into());
                    }
                    return Ok(grid[row as usize - 1][col as usize - 1].clone());
                }
                let (origin, rows, cols) = match self.resolve_range(&args[0])? {
                    Some((sheet, lo, hi)) => {
                        let (rows, cols) =
                            ((hi.row - lo.row + 1) as i64, (hi.col - lo.col + 1) as i64);
                        if rows as u64 * cols as u64 > 100_000 {
                            return Err("#VALUE!".into());
                        }
                        (Some((sheet, lo)), rows, cols)
                    }
                    None => (None, 1, 1),
                };
                let first = self.eval(&args[1], visiting)?.as_number()? as i64;
                let (row, col) = match args.get(2) {
                    Some(e) => (first, self.eval(e, visiting)?.as_number()? as i64),
                    None if rows == 1 && cols > 1 => (1, first),
                    None if cols == 1 => (first, 1),
                    None => return Err("#VALUE!".into()),
                };
                if row == 0 || col == 0 {
                    return Err("#VALUE!".into());
                }
                if row < 0 || row > rows || col < 0 || col > cols {
                    return Err("#REF!".into());
                }
                return Ok(match origin {
                    Some((sheet, o)) => self.eval_ref(
                        &sheet,
                        CellAddr::new(o.col + col as u32 - 1, o.row + row as u32 - 1),
                        visiting,
                    )?,
                    None => self.eval(&args[0], visiting)?,
                });
            }
            "MATCH" => {
                // MATCH(lookup, array[, match_type]): 1-based
                // position in a one-dimensional array. Type 0 is
                // an exact match (first hit; text lookups support
                // the * ? ~ wildcards, as in Excel). Type 1 (the
                // default) finds the largest value <= lookup and
                // type -1 the smallest value >= lookup, the
                // array being assumed sorted ascending resp.
                // descending; ties keep the last position met.
                // Only same-category keys order against the
                // lookup (as in XLOOKUP), so text never matches
                // a number. No candidate is #N/A. Only the sign
                // of match_type matters (2 and 0.9 act as 1,
                // -2 as -1, as in Excel/LibreOffice, checked
                // headless against LibreOffice). Pair with
                // INDEX for INDEX/MATCH.
                if args.len() < 2 || args.len() > 3 {
                    return Err("#VALUE!".into());
                }
                let lookup = self.eval(&args[0], visiting)?;
                if let CellValue::Error(e) = &lookup {
                    return Err(e.clone());
                }
                let keys = self.lookup_array(&args[1], visiting)?;
                let match_type = match args.get(2) {
                    Some(e) => {
                        let n = self.eval(e, visiting)?.as_number()?;
                        if n > 0.0 {
                            1
                        } else if n < 0.0 {
                            -1
                        } else {
                            0
                        }
                    }
                    None => 1,
                };
                let mut found: Option<usize> = None;
                for (i, key) in keys.iter().enumerate() {
                    let hit = match match_type {
                        0 => match (&lookup, key) {
                            (CellValue::Text(pat), CellValue::Text(text)) if has_wildcard(pat) => {
                                wildcard_match(pat, text)
                            }
                            _ => lookup_eq(key, &lookup),
                        },
                        _ => {
                            let Some(ord) = lookup_cmp(key, &lookup) else {
                                continue;
                            };
                            let eligible = if match_type == 1 {
                                ord != std::cmp::Ordering::Greater
                            } else {
                                ord != std::cmp::Ordering::Less
                            };
                            if !eligible {
                                continue;
                            }
                            // Keep the closest key on the
                            // requested side; an equal key
                            // replaces, so ties end on the last.
                            match found {
                                None => true,
                                Some(prev) => {
                                    let ord_prev = lookup_cmp(key, &keys[prev])
                                        .unwrap_or(std::cmp::Ordering::Equal);
                                    if match_type == 1 {
                                        ord_prev != std::cmp::Ordering::Less
                                    } else {
                                        ord_prev != std::cmp::Ordering::Greater
                                    }
                                }
                            }
                        }
                    };
                    if hit {
                        found = Some(i);
                        if match_type == 0 {
                            break;
                        }
                    }
                }
                return match found {
                    Some(i) => Ok(CellValue::Number(i as f64 + 1.0)),
                    None => Err("#N/A".into()),
                };
            }
            "DSUM" | "DAVERAGE" | "DCOUNT" | "DCOUNTA" | "DMAX" | "DMIN" | "DPRODUCT"
            | "DSTDEV" | "DSTDEVP" | "DVAR" | "DVARP" | "DGET" => {
                // Database family: D*(database, field, criteria).
                // The database's first row is the header row;
                // field is a header label (case-insensitive) or
                // a 1-based column index. The criteria range's
                // first row names database headers (a header
                // repeated is an AND of both conditions, the
                // >=x / <=y idiom); each row below is an OR
                // alternative, conditions in a row are ANDed,
                // and a blank criteria cell is no condition.
                // Plain text criteria match by prefix (Excel's
                // database rule, unlike COUNTIF equality);
                // comparison strings and `=text` exact forms go
                // through the COUNTIF criteria engine. Computed
                // criteria (a criteria header naming no database
                // column) are #VALUE!, not approximated.
                if args.len() != 3 {
                    return Err("#VALUE!".into());
                }
                let database = self.eval_array(&args[0], visiting)?;
                let criteria = self.eval_array(&args[2], visiting)?;
                // Bound the record x criteria-row scan.
                if (database.height() as u64)
                    .saturating_mul(criteria.height() as u64)
                    .saturating_mul(criteria.width() as u64)
                    > 1_000_000
                {
                    return Err("#VALUE!".into());
                }
                let headers: Vec<String> = database.rows[0].iter().map(|v| v.display()).collect();
                let field = match self.eval(&args[1], visiting)? {
                    CellValue::Text(label) => headers
                        .iter()
                        .position(|h| h.trim().eq_ignore_ascii_case(label.trim()))
                        .ok_or_else(|| "#VALUE!".to_string())?,
                    CellValue::Number(n) => {
                        let index = n.trunc();
                        if index < 1.0 || index as usize > database.width() {
                            return Err("#VALUE!".into());
                        }
                        index as usize - 1
                    }
                    CellValue::Error(e) => return Err(e),
                    _ => return Err("#VALUE!".into()),
                };
                // Criteria columns resolved to database columns
                // once; an unknown header refuses the whole
                // call rather than silently matching everything.
                let mut criteria_cols: Vec<usize> = Vec::with_capacity(criteria.width());
                for header in &criteria.rows[0] {
                    if let CellValue::Error(e) = header {
                        return Err(e.clone());
                    }
                    let label = header.display();
                    criteria_cols.push(
                        headers
                            .iter()
                            .position(|h| h.trim().eq_ignore_ascii_case(label.trim()))
                            .ok_or_else(|| "#VALUE!".to_string())?,
                    );
                }
                let mut matched: Vec<&CellValue> = Vec::new();
                for record in &database.rows[1..] {
                    // No condition rows: every record matches.
                    let mut row_matches = criteria.height() == 1;
                    for condition_row in &criteria.rows[1..] {
                        let mut all = true;
                        for (col, criterion) in criteria_cols.iter().zip(condition_row.iter()) {
                            match criterion {
                                CellValue::Empty => {}
                                CellValue::Error(e) => return Err(e.clone()),
                                criterion => {
                                    let value = &record[*col];
                                    if let CellValue::Error(e) = value {
                                        return Err(e.clone());
                                    }
                                    if !database_criteria_matches(value, criterion) {
                                        all = false;
                                        break;
                                    }
                                }
                            }
                        }
                        if all {
                            row_matches = true;
                            break;
                        }
                    }
                    if row_matches {
                        matched.push(&record[field]);
                    }
                }
                if name == "DGET" {
                    return match matched.len() {
                        0 => Err("#VALUE!".into()),
                        1 => Ok(match matched[0] {
                            // A blank field cell reads as 0.
                            CellValue::Empty => CellValue::Number(0.0),
                            value => value.clone(),
                        }),
                        _ => Err("#NUM!".into()),
                    };
                }
                if name == "DCOUNTA" {
                    let count = matched
                        .iter()
                        .filter(|v| !matches!(v, CellValue::Empty))
                        .count();
                    return Ok(CellValue::Number(count as f64));
                }
                let mut numbers: Vec<f64> = Vec::new();
                for value in &matched {
                    match value {
                        CellValue::Number(n) => numbers.push(*n),
                        CellValue::Error(e) => return Err(e.clone()),
                        _ => {}
                    }
                }
                let n = numbers.len() as f64;
                let sum: f64 = numbers.iter().sum();
                let mean = sum / n;
                let variance = |sample: bool| -> Result<f64, String> {
                    let denom = if sample { n - 1.0 } else { n };
                    if denom <= 0.0 {
                        return Err("#DIV/0!".into());
                    }
                    Ok(numbers.iter().map(|x| (x - mean) * (x - mean)).sum::<f64>() / denom)
                };
                let result = match name {
                    "DSUM" => sum,
                    "DCOUNT" => n,
                    "DAVERAGE" => {
                        if numbers.is_empty() {
                            return Err("#DIV/0!".into());
                        }
                        mean
                    }
                    "DMAX" => {
                        if numbers.is_empty() {
                            0.0
                        } else {
                            numbers.iter().copied().fold(f64::MIN, f64::max)
                        }
                    }
                    "DMIN" => {
                        if numbers.is_empty() {
                            0.0
                        } else {
                            numbers.iter().copied().fold(f64::MAX, f64::min)
                        }
                    }
                    "DPRODUCT" => {
                        if numbers.is_empty() {
                            0.0
                        } else {
                            numbers.iter().product()
                        }
                    }
                    "DSTDEV" => variance(true)?.sqrt(),
                    "DSTDEVP" => variance(false)?.sqrt(),
                    "DVAR" => variance(true)?,
                    _ => variance(false)?,
                };
                return if result.is_finite() {
                    Ok(CellValue::Number(result))
                } else {
                    Err("#NUM!".into())
                };
            }
            "COUNTIF" | "SUMIF" | "AVERAGEIF" => {
                // COUNTIF(range, criteria); SUMIF/AVERAGEIF(range,
                // criteria[, sum_range]). Criteria: a value for
                // equality, or a comparison string such as ">5",
                // ">=abc", "<>done".
                if args.len() < 2 || args.len() > 3 {
                    return Err("#VALUE!".into());
                }
                let tested = self.arg_values(&args[0], visiting)?;
                let criteria = self.eval(&args[1], visiting)?;
                if let CellValue::Error(e) = &criteria {
                    return Err(e.clone());
                }
                let summed = if args.len() == 3 {
                    self.arg_values(&args[2], visiting)?
                } else {
                    tested.clone()
                };
                let mut count = 0usize;
                let mut total = 0.0f64;
                for (i, v) in tested.iter().enumerate() {
                    if criteria_matches(v, &criteria) {
                        count += 1;
                        match summed.get(i) {
                            Some(CellValue::Number(n)) => total += n,
                            // An error in a matched cell that is
                            // summed is the result, as in Excel.
                            Some(CellValue::Error(e)) if name != "COUNTIF" => {
                                return Err(e.clone());
                            }
                            _ => {}
                        }
                    }
                }
                return Ok(CellValue::Number(match name {
                    "COUNTIF" => count as f64,
                    "SUMIF" => total,
                    _ => {
                        if count == 0 {
                            return Err("#DIV/0!".into());
                        }
                        total / count as f64
                    }
                }));
            }
            "COUNTIFS" | "SUMIFS" | "AVERAGEIFS" | "MAXIFS" | "MINIFS" => {
                // Multi-criteria conditional aggregates, Excel
                // argument order: COUNTIFS(range, criteria, ...)
                // counts rows meeting every pair; the others take
                // the value range first, SUMIFS(value, range,
                // criteria, ...). Every range must have the same
                // shape (rows x columns) as the first, else
                // #VALUE! as in Excel; at most 127 criteria pairs.
                // Only numeric value cells aggregate (text/logical
                // values are ignored; an error in a matched value
                // cell is the result): AVERAGEIFS divides by the
                // numeric matches and is #DIV/0! when there are
                // none, MAXIFS/MINIFS return 0 then, SUMIFS 0.
                let count_only = name == "COUNTIFS";
                let first_pair = if count_only { 0 } else { 1 };
                if args.len() < first_pair + 2 || (args.len() - first_pair) % 2 != 0 {
                    return Err("#VALUE!".into());
                }
                let pairs = (args.len() - first_pair) / 2;
                if pairs > 127 {
                    return Err("#VALUE!".into());
                }
                let shape = |e: &Expr| -> Result<(u32, u32), String> {
                    if let Expr::Array(rows) = e {
                        return Ok((rows[0].len() as u32, rows.len() as u32));
                    }
                    Ok(match self.resolve_range(e)? {
                        Some((_, lo, hi)) => (hi.col - lo.col + 1, hi.row - lo.row + 1),
                        None => (1, 1),
                    })
                };
                let want = shape(&args[0])?;
                // Bound total expansion across pairs (each range
                // is already capped by arg_values).
                if want.0 as u64 * want.1 as u64 * pairs as u64 > 1_000_000 {
                    return Err("#VALUE!".into());
                }
                let values = if count_only {
                    Vec::new()
                } else {
                    self.arg_values(&args[0], visiting)?
                };
                let mut tested: Vec<Vec<CellValue>> = Vec::with_capacity(pairs);
                let mut criteria: Vec<CellValue> = Vec::with_capacity(pairs);
                for p in 0..pairs {
                    let range = &args[first_pair + p * 2];
                    if shape(range)? != want {
                        return Err("#VALUE!".into());
                    }
                    tested.push(self.arg_values(range, visiting)?);
                    let c = self.eval(&args[first_pair + p * 2 + 1], visiting)?;
                    if let CellValue::Error(e) = &c {
                        return Err(e.clone());
                    }
                    criteria.push(c);
                }
                let rows = tested[0].len();
                let mut count = 0usize;
                let mut numeric = 0usize;
                let mut total = 0.0f64;
                let mut extreme: Option<f64> = None;
                for i in 0..rows {
                    if !tested
                        .iter()
                        .zip(&criteria)
                        .all(|(range, c)| criteria_matches(&range[i], c))
                    {
                        continue;
                    }
                    count += 1;
                    // An error in a matched value cell is the
                    // result, as in Excel; unmatched rows and the
                    // criteria ranges never propagate errors.
                    if let Some(CellValue::Error(e)) = values.get(i) {
                        return Err(e.clone());
                    }
                    if let Some(CellValue::Number(n)) = values.get(i) {
                        numeric += 1;
                        total += n;
                        extreme = Some(match extreme {
                            None => *n,
                            Some(e) if name == "MAXIFS" => e.max(*n),
                            Some(e) => e.min(*n),
                        });
                    }
                }
                return Ok(CellValue::Number(match name {
                    "COUNTIFS" => count as f64,
                    "SUMIFS" => total,
                    "AVERAGEIFS" => {
                        if numeric == 0 {
                            return Err("#DIV/0!".into());
                        }
                        total / numeric as f64
                    }
                    _ => extreme.unwrap_or(0.0),
                }));
            }
            "VLOOKUP" => {
                // VLOOKUP(lookup, range, col_index[, exact]):
                // exact=FALSE/0 for an exact first-column match,
                // otherwise the largest first-column value that is
                // <= lookup (range assumed sorted, as in Excel).
                if args.len() < 3 || args.len() > 4 {
                    return Err("#VALUE!".into());
                }
                let lookup = self.eval(&args[0], visiting)?;
                // An array-constant table (the classic
                // VLOOKUP(x,{0,"a";1,"b"},2,FALSE) banding form)
                // searches its first column the same way.
                if let Expr::Array(grid) = &args[1] {
                    let col_idx = self.eval(&args[2], visiting)?.as_number()? as i64;
                    if col_idx < 1 || col_idx as usize > grid[0].len() {
                        return Err("#REF!".into());
                    }
                    let exact = match args.get(3) {
                        Some(e) => !self.eval(e, visiting)?.truthy()?,
                        None => false,
                    };
                    let mut best: Option<usize> = None;
                    for (r, row) in grid.iter().enumerate() {
                        if exact {
                            if lookup_eq(&row[0], &lookup) {
                                best = Some(r);
                                break;
                            }
                        } else if compare(&row[0], &lookup)
                            .map(|o| o != std::cmp::Ordering::Greater)
                            .unwrap_or(false)
                        {
                            best = Some(r);
                        }
                    }
                    let Some(r) = best else {
                        return Err("#N/A".into());
                    };
                    return Ok(grid[r][col_idx as usize - 1].clone());
                }
                let Some((sheet, lo, hi)) = self.resolve_range(&args[1])? else {
                    return Err("#VALUE!".into());
                };
                let (c0, c1) = (lo.col, hi.col);
                let (r0, r1) = (lo.row, hi.row);
                let col_idx = self.eval(&args[2], visiting)?.as_number()? as i64;
                if col_idx < 1 || c0 + (col_idx as u32) - 1 > c1 {
                    return Err("#REF!".into());
                }
                let exact = match args.get(3) {
                    Some(e) => !self.eval(e, visiting)?.truthy()?,
                    None => false,
                };
                let mut best: Option<u32> = None;
                for row in r0..=r1 {
                    let key = self.eval_ref(&sheet, CellAddr::new(c0, row), visiting)?;
                    if exact {
                        if lookup_eq(&key, &lookup) {
                            best = Some(row);
                            break;
                        }
                    } else if compare(&key, &lookup)
                        .map(|o| o != std::cmp::Ordering::Greater)
                        .unwrap_or(false)
                    {
                        best = Some(row);
                    }
                }
                let Some(row) = best else {
                    return Err("#N/A".into());
                };
                return Ok(self.eval_ref(
                    &sheet,
                    CellAddr::new(c0 + col_idx as u32 - 1, row),
                    visiting,
                )?);
            }
            "HLOOKUP" => {
                // HLOOKUP(lookup, range, row_index[, exact]): the
                // transpose of VLOOKUP — exact=FALSE/0 matches the
                // first row exactly, otherwise the largest
                // first-row value <= lookup (row assumed sorted).
                if args.len() < 3 || args.len() > 4 {
                    return Err("#VALUE!".into());
                }
                let lookup = self.eval(&args[0], visiting)?;
                if let CellValue::Error(e) = &lookup {
                    return Err(e.clone());
                }
                if let Expr::Array(grid) = &args[1] {
                    let row_idx = self.eval(&args[2], visiting)?.as_number()? as i64;
                    if row_idx < 1 || row_idx as usize > grid.len() {
                        return Err("#REF!".into());
                    }
                    let exact = match args.get(3) {
                        Some(e) => !self.eval(e, visiting)?.truthy()?,
                        None => false,
                    };
                    let mut best: Option<usize> = None;
                    for (c, key) in grid[0].iter().enumerate() {
                        if exact {
                            if lookup_eq(key, &lookup) {
                                best = Some(c);
                                break;
                            }
                        } else if compare(key, &lookup)
                            .map(|o| o != std::cmp::Ordering::Greater)
                            .unwrap_or(false)
                        {
                            best = Some(c);
                        }
                    }
                    let Some(c) = best else {
                        return Err("#N/A".into());
                    };
                    return Ok(grid[row_idx as usize - 1][c].clone());
                }
                let Some((sheet, lo, hi)) = self.resolve_range(&args[1])? else {
                    return Err("#VALUE!".into());
                };
                let (c0, c1) = (lo.col, hi.col);
                let (r0, r1) = (lo.row, hi.row);
                let row_idx = self.eval(&args[2], visiting)?.as_number()? as i64;
                if row_idx < 1 || r0 + (row_idx as u32) - 1 > r1 {
                    return Err("#REF!".into());
                }
                let exact = match args.get(3) {
                    Some(e) => !self.eval(e, visiting)?.truthy()?,
                    None => false,
                };
                let mut best: Option<u32> = None;
                for col in c0..=c1 {
                    let key = self.eval_ref(&sheet, CellAddr::new(col, r0), visiting)?;
                    if exact {
                        if lookup_eq(&key, &lookup) {
                            best = Some(col);
                            break;
                        }
                    } else if compare(&key, &lookup)
                        .map(|o| o != std::cmp::Ordering::Greater)
                        .unwrap_or(false)
                    {
                        best = Some(col);
                    }
                }
                let Some(col) = best else {
                    return Err("#N/A".into());
                };
                return Ok(self.eval_ref(
                    &sheet,
                    CellAddr::new(col, r0 + row_idx as u32 - 1),
                    visiting,
                )?);
            }
            "XMATCH" => {
                // XMATCH(lookup, lookup_array[, match_mode[,
                // search_mode]]): 1-based relative position, the
                // MATCH successor pairing with INDEX. Same
                // match/search modes as XLOOKUP (0 exact
                // default, -1 next smaller, 1 next larger, 2
                // wildcard; search 1/-1/2/-2), same
                // same-category and tie rules via lookup_find.
                // No candidate is #N/A; invalid modes #VALUE!.
                if args.len() < 2 || args.len() > 4 {
                    return Err("#VALUE!".into());
                }
                let lookup = self.eval(&args[0], visiting)?;
                if let CellValue::Error(e) = &lookup {
                    return Err(e.clone());
                }
                let keys = self.lookup_array(&args[1], visiting)?;
                let mut mode = |idx: usize, default: i64| -> Result<i64, String> {
                    match args.get(idx) {
                        Some(e) => Ok(self.eval(e, visiting)?.as_number()? as i64),
                        None => Ok(default),
                    }
                };
                let match_mode = mode(2, 0)?;
                let search_mode = mode(3, 1)?;
                if !matches!(match_mode, -1..=2) || !matches!(search_mode, -2..=-1 | 1..=2) {
                    return Err("#VALUE!".into());
                }
                return match lookup_find(&lookup, &keys, match_mode, search_mode) {
                    Some(i) => Ok(CellValue::Number(i as f64 + 1.0)),
                    None => Err("#N/A".into()),
                };
            }
            "XLOOKUP" => {
                // XLOOKUP(lookup, lookup_array, return_array
                //   [, if_not_found [, match_mode [, search_mode]]])
                // match_mode: 0 exact (default), -1 exact or next
                // smaller, 1 exact or next larger, 2 wildcard
                // (* ? and ~ escapes, text only). search_mode:
                // 1 first-to-last (default), -1 last-to-first,
                // 2 / -2 binary ascending/descending — evaluated
                // with the same result on sorted data, since the
                // scan below is linear. if_not_found is lazy.
                // Arrays must be one-dimensional and the same
                // length; a multi-column/row return (Excel spill)
                // is an honest #VALUE!, as there is no spill model.
                if args.len() < 3 || args.len() > 6 {
                    return Err("#VALUE!".into());
                }
                let lookup = self.eval(&args[0], visiting)?;
                if let CellValue::Error(e) = &lookup {
                    return Err(e.clone());
                }
                let keys = self.lookup_array(&args[1], visiting)?;
                let returns = self.lookup_array(&args[2], visiting)?;
                if keys.len() != returns.len() {
                    return Err("#VALUE!".into());
                }
                let mut mode = |idx: usize, default: i64| -> Result<i64, String> {
                    match args.get(idx) {
                        Some(e) => Ok(self.eval(e, visiting)?.as_number()? as i64),
                        None => Ok(default),
                    }
                };
                let match_mode = mode(4, 0)?;
                let search_mode = mode(5, 1)?;
                if !matches!(match_mode, -1..=2) || !matches!(search_mode, -2..=-1 | 1..=2) {
                    return Err("#VALUE!".into());
                }
                let found = lookup_find(&lookup, &keys, match_mode, search_mode);
                return match found {
                    Some(i) => Ok(returns[i].clone()),
                    None => match args.get(3) {
                        Some(e) => self.eval(e, visiting),
                        None => Err("#N/A".into()),
                    },
                };
            }
            "SUMPRODUCT" => {
                // SUMPRODUCT(array1, array2, ...): elementwise
                // products summed. Arrays must have identical
                // length (row-major flattening, so a 2x3 and a
                // 3x2 of the same cell count still pair up, as
                // in Excel); non-numeric entries count as 0,
                // errors propagate. One array is a plain sum of
                // its numeric entries.
                if args.is_empty() || args.len() > 255 {
                    return Err("#VALUE!".into());
                }
                let mut arrays: Vec<Vec<CellValue>> = Vec::new();
                for a in args {
                    arrays.push(self.arg_values(a, visiting)?);
                }
                let len = arrays[0].len();
                if arrays.iter().any(|a| a.len() != len) {
                    return Err("#VALUE!".into());
                }
                let mut total = 0.0f64;
                for i in 0..len {
                    let mut product = 1.0f64;
                    for a in &arrays {
                        match &a[i] {
                            CellValue::Number(n) => product *= n,
                            CellValue::Error(e) => return Err(e.clone()),
                            _ => product = 0.0,
                        }
                    }
                    total += product;
                }
                if !total.is_finite() {
                    return Err("#NUM!".into());
                }
                return Ok(CellValue::Number(total));
            }
            "RANK" | "RANK.EQ" | "RANK.AVG" => {
                // RANK.EQ(number, ref[, order]): order 0/omitted
                // ranks largest first, nonzero smallest first.
                // Ties share the top rank (RANK.AVG averages the
                // tied ranks). A number absent from ref ranks as
                // if inserted, as in Excel. RANK is the legacy
                // spelling of RANK.EQ.
                if args.len() < 2 || args.len() > 3 {
                    return Err("#VALUE!".into());
                }
                let number = self.eval(&args[0], visiting)?.as_number()?;
                let order = match args.get(2) {
                    Some(e) => self.eval(e, visiting)?.as_number()?,
                    None => 0.0,
                };
                let mut better = 0usize;
                let mut ties = 0usize;
                for v in self.arg_values(&args[1], visiting)? {
                    match v {
                        CellValue::Number(n) => {
                            if n == number {
                                ties += 1;
                            } else if (order == 0.0 && n > number) || (order != 0.0 && n < number) {
                                better += 1;
                            }
                        }
                        CellValue::Error(e) => return Err(e),
                        _ => {}
                    }
                }
                let rank = if name == "RANK.AVG" && ties > 1 {
                    better as f64 + (ties as f64 + 1.0) / 2.0
                } else {
                    better as f64 + 1.0
                };
                return Ok(CellValue::Number(rank));
            }
            "CORREL" | "COVAR" | "COVARIANCE.P" | "COVARIANCE.S" | "SLOPE" | "INTERCEPT"
            | "RSQ" | "STEYX" | "FORECAST" | "FORECAST.LINEAR" => {
                // Leap-6 paired-data statistics / linear
                // regression. CORREL/COVAR*/RSQ/STEYX take
                // (known_y, known_x) [CORREL/COVAR symmetric];
                // SLOPE/INTERCEPT the same; FORECAST*(x,
                // known_y, known_x). Pairs where either side is
                // text/bool/empty are ignored (errors propagate),
                // as in Excel. Length mismatch is #N/A except
                // SLOPE/INTERCEPT, which Excel reports as
                // #DIV/0!; zero x-variance is #DIV/0! wherever
                // the statistic divides by it.
                let forecast = name.starts_with("FORECAST");
                if args.len() != if forecast { 3 } else { 2 } {
                    return Err("#VALUE!".into());
                }
                let x0 = if forecast {
                    Some(self.eval(&args[0], visiting)?.as_number()?)
                } else {
                    None
                };
                let (y_arg, x_arg) = if forecast {
                    (&args[1], &args[2])
                } else {
                    (&args[0], &args[1])
                };
                let ys_raw = self.arg_values(y_arg, visiting)?;
                let xs_raw = self.arg_values(x_arg, visiting)?;
                if ys_raw.len() != xs_raw.len() {
                    return Err(if matches!(name, "SLOPE" | "INTERCEPT") {
                        "#DIV/0!"
                    } else {
                        "#N/A"
                    }
                    .into());
                }
                let mut pairs: Vec<(f64, f64)> = Vec::new();
                for (yv, xv) in ys_raw.iter().zip(&xs_raw) {
                    match (yv, xv) {
                        (CellValue::Number(y), CellValue::Number(x)) => pairs.push((*y, *x)),
                        (CellValue::Error(e), _) | (_, CellValue::Error(e)) => {
                            return Err(e.clone())
                        }
                        _ => {}
                    }
                }
                let n = pairs.len() as f64;
                if pairs.is_empty() {
                    return Err(if matches!(name, "RSQ" | "STEYX") || forecast {
                        "#N/A"
                    } else {
                        "#DIV/0!"
                    }
                    .into());
                }
                let mean_y = pairs.iter().map(|p| p.0).sum::<f64>() / n;
                let mean_x = pairs.iter().map(|p| p.1).sum::<f64>() / n;
                let sxy: f64 = pairs.iter().map(|p| (p.1 - mean_x) * (p.0 - mean_y)).sum();
                let sxx: f64 = pairs.iter().map(|p| (p.1 - mean_x).powi(2)).sum();
                let syy: f64 = pairs.iter().map(|p| (p.0 - mean_y).powi(2)).sum();
                let v = match name {
                    "COVAR" | "COVARIANCE.P" => sxy / n,
                    "COVARIANCE.S" => {
                        if pairs.len() < 2 {
                            return Err("#DIV/0!".into());
                        }
                        sxy / (n - 1.0)
                    }
                    "CORREL" => {
                        if sxx == 0.0 || syy == 0.0 {
                            return Err("#DIV/0!".into());
                        }
                        sxy / (sxx * syy).sqrt()
                    }
                    "RSQ" => {
                        if sxx == 0.0 || syy == 0.0 {
                            return Err("#DIV/0!".into());
                        }
                        (sxy * sxy) / (sxx * syy)
                    }
                    "SLOPE" => {
                        if sxx == 0.0 {
                            return Err("#DIV/0!".into());
                        }
                        sxy / sxx
                    }
                    "INTERCEPT" => {
                        if sxx == 0.0 {
                            return Err("#DIV/0!".into());
                        }
                        mean_y - (sxy / sxx) * mean_x
                    }
                    "STEYX" => {
                        if pairs.len() <= 2 || sxx == 0.0 {
                            return Err("#DIV/0!".into());
                        }
                        // Residual variance of y on x:
                        // (syy - sxy^2/sxx) / (n-2); clamp the
                        // tiny negative a perfect fit can leave.
                        ((syy - sxy * sxy / sxx).max(0.0) / (n - 2.0)).sqrt()
                    }
                    _ => {
                        // FORECAST / FORECAST.LINEAR
                        if sxx == 0.0 {
                            return Err("#DIV/0!".into());
                        }
                        mean_y + (sxy / sxx) * (x0.unwrap() - mean_x)
                    }
                };
                if !v.is_finite() {
                    return Err("#NUM!".into());
                }
                return Ok(CellValue::Number(v));
            }
            "SUMX2MY2" | "SUMX2PY2" | "SUMXMY2" => {
                // SUMX2MY2(x,y)=SUM(x^2-y^2), SUMX2PY2(x,y)=
                // SUM(x^2+y^2), SUMXMY2(x,y)=SUM((x-y)^2) over
                // paired positions. Unequal lengths are #N/A;
                // a pair with a non-numeric side is skipped
                // (text/logical/empty ignored, as in Excel);
                // errors propagate.
                if args.len() != 2 {
                    return Err("#VALUE!".into());
                }
                let xs = self.arg_values(&args[0], visiting)?;
                let ys = self.arg_values(&args[1], visiting)?;
                if xs.len() != ys.len() {
                    return Err("#N/A".into());
                }
                let mut total = 0.0f64;
                for (x, y) in xs.iter().zip(&ys) {
                    for v in [x, y] {
                        if let CellValue::Error(e) = v {
                            return Err(e.clone());
                        }
                    }
                    let (CellValue::Number(x), CellValue::Number(y)) = (x, y) else {
                        continue;
                    };
                    total += match name {
                        "SUMX2MY2" => x * x - y * y,
                        "SUMX2PY2" => x * x + y * y,
                        _ => (x - y) * (x - y),
                    };
                }
                return if total.is_finite() {
                    Ok(CellValue::Number(total))
                } else {
                    Err("#NUM!".into())
                };
            }
            "SERIESSUM" => {
                // SERIESSUM(x, n, m, coefficients):
                // a0*x^n + a1*x^(n+m) + a2*x^(n+2m) + ...
                // Non-numeric coefficients are skipped without
                // advancing the exponent step for later ones?
                // No: Excel ignores text/logical/empty in the
                // array entirely, so the kept coefficients are
                // consecutive terms. Bounded term count.
                if args.len() != 4 {
                    return Err("#VALUE!".into());
                }
                let x = self.eval(&args[0], visiting)?.as_number()?;
                let n = self.eval(&args[1], visiting)?.as_number()?;
                let m = self.eval(&args[2], visiting)?.as_number()?;
                let mut total = 0.0f64;
                let mut terms = 0usize;
                for v in self.arg_values(&args[3], visiting)? {
                    match v {
                        CellValue::Number(a) => {
                            terms += 1;
                            if terms > 10_000 {
                                return Err("#VALUE!".into());
                            }
                            total += a * x.powf(n + m * (terms - 1) as f64);
                        }
                        CellValue::Error(e) => return Err(e),
                        _ => {}
                    }
                }
                return if total.is_finite() {
                    Ok(CellValue::Number(total))
                } else {
                    Err("#NUM!".into())
                };
            }
            "MIRR" => {
                // MIRR(values, finance_rate, reinvest_rate):
                // negative flows discounted at the finance
                // rate, positive flows compounded at the
                // reinvest rate to the final period. Needs at
                // least one of each sign, else #DIV/0!.
                if args.len() != 3 {
                    return Err("#VALUE!".into());
                }
                let finance = self.eval(&args[1], visiting)?.as_number()?;
                let reinvest = self.eval(&args[2], visiting)?.as_number()?;
                if finance <= -1.0 || reinvest <= -1.0 {
                    return Err("#NUM!".into());
                }
                let mut flows: Vec<f64> = Vec::new();
                for v in self.arg_values(&args[0], visiting)? {
                    match v {
                        CellValue::Number(n) => flows.push(n),
                        CellValue::Error(e) => return Err(e),
                        _ => {}
                    }
                }
                let last = flows.len().saturating_sub(1);
                let (mut pv_neg, mut fv_pos) = (0.0f64, 0.0f64);
                for (i, flow) in flows.iter().enumerate() {
                    if *flow < 0.0 {
                        pv_neg += flow / (1.0 + finance).powi(i as i32);
                    } else if *flow > 0.0 {
                        fv_pos += flow * (1.0 + reinvest).powi((last - i) as i32);
                    }
                }
                if pv_neg == 0.0 || fv_pos == 0.0 || last == 0 {
                    return Err("#DIV/0!".into());
                }
                let rate = (fv_pos / -pv_neg).powf(1.0 / last as f64) - 1.0;
                return if rate.is_finite() {
                    Ok(CellValue::Number(rate))
                } else {
                    Err("#NUM!".into())
                };
            }
            "ASC" | "DBCS" | "JIS" | "BAHTTEXT" | "NUMBERVALUE" | "ISEVEN" | "ISODD" => {
                // Text/information completion (chief lane 4,
                // 2026-12-23): width conversion, BAHTTEXT,
                // NUMBERVALUE, ISEVEN/ISODD in
                // `text_info_funcs`; broadcasts elementwise.
                // A missing (,,) argument reads as empty
                // (NUMBERVALUE separators take defaults).
                let mut values = Vec::with_capacity(args.len());
                for arg in args {
                    if matches!(arg, Expr::Missing) {
                        values.push(CellValue::Empty);
                    } else {
                        values.push(self.eval(arg, visiting)?);
                    }
                }
                return crate::text_info_funcs::eval_text_info(name, &values);
            }
            "ERROR.TYPE" => {
                // Like the IS* family, the inspected error
                // is data, never propagated.
                if args.len() != 1 {
                    return Err("#VALUE!".into());
                }
                let v = match self.eval(&args[0], visiting) {
                    Ok(v) => v,
                    Err(e) => CellValue::Error(e),
                };
                return crate::text_info_funcs::error_type(&v);
            }
            "PHONETIC" => {
                // No phonetic-guide (furigana) storage exists
                // in the sheet model, so the cell text itself
                // is returned (Excel's behaviour when no
                // phonetic information was entered; backlog
                // to verify). Non-text is #VALUE!.
                if args.len() != 1 {
                    return Err("#VALUE!".into());
                }
                return match self.eval(&args[0], visiting)? {
                    CellValue::Text(s) => Ok(CellValue::Text(s)),
                    CellValue::Empty => Ok(CellValue::Text(String::new())),
                    CellValue::Error(e) => Err(e),
                    _ => Err("#VALUE!".into()),
                };
            }
            "INFO" => {
                // Environment facts from the sheet model
                // only: no startup directory or scroll
                // origin is stored (directory is empty,
                // origin is $A:$A$1), recalculation is
                // always automatic, release is this crate's
                // version (not an Excel version claim), and
                // system/osversion name the real host.
                // The removed memavail/memused/totmem
                // keywords are #N/A, as in modern Excel;
                // an unknown keyword is #VALUE!.
                if args.len() != 1 {
                    return Err("#VALUE!".into());
                }
                let keyword = self.eval(&args[0], visiting)?.display().to_ascii_lowercase();
                let order_len = if self.workbook_order.is_empty() {
                    1
                } else {
                    self.workbook_order.len()
                };
                return Ok(match keyword.as_str() {
                    "directory" => CellValue::Text(String::new()),
                    "numfile" => CellValue::Number(order_len as f64),
                    "origin" => CellValue::Text("$A:$A$1".into()),
                    "osversion" => CellValue::Text(format!(
                        "{} {}",
                        std::env::consts::OS,
                        std::env::consts::ARCH
                    )),
                    "recalc" => CellValue::Text("Automatic".into()),
                    "release" => CellValue::Text(env!("CARGO_PKG_VERSION").into()),
                    "system" => CellValue::Text(
                        match std::env::consts::OS {
                            "windows" => "pcdos",
                            "macos" => "mac",
                            other => other,
                        }
                        .into(),
                    ),
                    "memavail" | "memused" | "totmem" => {
                        return Err("#N/A".into());
                    }
                    _ => return Err("#VALUE!".into()),
                });
            }
            "SHEET" | "SHEETS" => {
                // SHEET([value]): 1-based tab position of a
                // sheet name / reference / this sheet when
                // omitted; an unknown name is #N/A.
                // SHEETS([reference]): tab count, or the
                // span of a 3-D reference. Tab order comes
                // from workbook recalc; before any recalc
                // only this sheet is known.
                if args.len() > 1 {
                    return Err("#VALUE!".into());
                }
                let order: Vec<String> = if self.workbook_order.is_empty() {
                    vec![self.name.clone()]
                } else {
                    self.workbook_order.clone()
                };
                let position = |sheet: &str| {
                    order
                        .iter()
                        .position(|s| s.eq_ignore_ascii_case(sheet))
                        .map(|i| i as f64 + 1.0)
                };
                let Some(arg) = args.first().filter(|a| !matches!(a, Expr::Missing)) else {
                    return Ok(CellValue::Number(if name == "SHEETS" {
                        order.len() as f64
                    } else {
                        position(&self.name).unwrap_or(1.0)
                    }));
                };
                if name == "SHEETS" {
                    return match arg {
                        Expr::Range3d(first, last, ..) => {
                            match (position(first), position(last)) {
                                (Some(a), Some(b)) => {
                                    Ok(CellValue::Number((a - b).abs() + 1.0))
                                }
                                _ => Err("#REF!".into()),
                            }
                        }
                        Expr::Ref(..)
                        | Expr::Range(..)
                        | Expr::Name(..)
                        | Expr::SpillRef(..) => Ok(CellValue::Number(1.0)),
                        _ => Err("#VALUE!".into()),
                    };
                }
                let sheet = match arg {
                    Expr::Ref(sheet, _)
                    | Expr::Range(sheet, ..)
                    | Expr::Name(sheet, _)
                    | Expr::SpillRef(sheet, _) => {
                        sheet.clone().unwrap_or_else(|| self.name.clone())
                    }
                    Expr::Range3d(first, ..) => first.clone(),
                    Expr::Str(s) => s.clone(),
                    _ => return Err("#VALUE!".into()),
                };
                return match position(&sheet) {
                    Some(n) => Ok(CellValue::Number(n)),
                    None => Err("#N/A".into()),
                };
            }
            "CELL" => {
                // CELL(info_type[, reference]): formatting /
                // position facts about the reference's
                // top-left cell (the host formula cell when
                // omitted), from the sheet model: address,
                // col, row, contents, type (b/l/v), format
                // code for the five NumFmt kinds, width in
                // approximate character units (pixel width
                // / 12, rounded), filename empty (no saved
                // path in the model, as Excel shows for an
                // unsaved workbook), and color/parentheses/
                // prefix/protect at their model values (no
                // colour-negative format, parenthesis
                // format, label prefix or lock state
                // exists). A cross-sheet reference answers
                // address/col/row/contents/type/filename;
                // format/width there are #VALUE! (the linked
                // snapshot carries values only). An unknown
                // info_type is #VALUE!.
                if args.is_empty() || args.len() > 2 {
                    return Err("#VALUE!".into());
                }
                let info = self.eval(&args[0], visiting)?.display().to_ascii_lowercase();
                if !matches!(
                    info.as_str(),
                    "address"
                        | "col"
                        | "color"
                        | "contents"
                        | "filename"
                        | "format"
                        | "parentheses"
                        | "prefix"
                        | "protect"
                        | "row"
                        | "type"
                        | "width"
                ) {
                    return Err("#VALUE!".into());
                }
                let (qualifier, addr) = match args.get(1) {
                    None | Some(Expr::Missing) => {
                        (None, host_cell().unwrap_or(self.selected))
                    }
                    Some(Expr::Ref(sheet, a)) => (sheet.clone(), *a),
                    Some(Expr::Range(sheet, a, _)) => (sheet.clone(), *a),
                    Some(Expr::SpillRef(sheet, a)) => (sheet.clone(), *a),
                    Some(Expr::Range3d(first, _, a, _)) => (Some(first.clone()), *a),
                    Some(Expr::Name(sheet, n)) => {
                        let named = self.lookup_name(sheet.as_deref(), n)?;
                        match named {
                            Some(named) => (sheet.clone(), named.lo),
                            None => return Err("#NAME?".into()),
                        }
                    }
                    Some(_) => return Err("#VALUE!".into()),
                };
                let cross = qualifier
                    .as_deref()
                    .is_some_and(|s| !s.eq_ignore_ascii_case(&self.name));
                return Ok(match info.as_str() {
                    "address" => CellValue::Text(match &qualifier {
                        Some(sheet) if cross => {
                            format!("'{}'!${}${}", sheet.replace('\'', "''"), CellAddr::col_letters(addr.col), addr.row + 1)
                        }
                        _ => format!("${}${}", CellAddr::col_letters(addr.col), addr.row + 1),
                    }),
                    "col" => CellValue::Number(addr.col as f64 + 1.0),
                    "row" => CellValue::Number(addr.row as f64 + 1.0),
                    "color" | "parentheses" | "protect" => CellValue::Number(0.0),
                    "prefix" | "filename" => CellValue::Text(String::new()),
                    "contents" => self.eval_ref(&qualifier, addr, visiting)?,
                    "type" => CellValue::Text(
                        match self.eval_ref(&qualifier, addr, visiting)? {
                            CellValue::Empty => "b",
                            CellValue::Text(_) => "l",
                            _ => "v",
                        }
                        .into(),
                    ),
                    "format" => {
                        if cross {
                            return Err("#VALUE!".into());
                        }
                        let fmt = self
                            .cells
                            .get(&addr)
                            .map(|c| c.format.num_fmt)
                            .unwrap_or(NumFmt::General);
                        CellValue::Text(
                            match fmt {
                                NumFmt::General => "G",
                                NumFmt::Fixed2 => "F2",
                                NumFmt::Percent => "P1",
                                NumFmt::Currency => "C2",
                                NumFmt::Thousands => ",0",
                            }
                            .into(),
                        )
                    }
                    "width" => {
                        if cross {
                            return Err("#VALUE!".into());
                        }
                        CellValue::Number(
                            (f64::from(self.col_width(addr.col)) / 12.0)
                                .round()
                                .max(1.0),
                        )
                    }
                    _ => unreachable!(),
                });
            }
            "BESSELI" | "BESSELJ" | "BESSELK" | "BESSELY" | "BITAND" | "BITOR" | "BITXOR"
            | "BITLSHIFT" | "BITRSHIFT" => {
                // Engineering completion (chief lane 4,
                // 2026-12-23): Bessel + bitwise families in
                // `eng_funcs`; broadcasts elementwise.
                // Missing (,,) arguments stay missing so
                // arity refuses honestly.
                let mut values = Vec::with_capacity(args.len());
                for arg in args {
                    if matches!(arg, Expr::Missing) {
                        return Err("#VALUE!".into());
                    }
                    values.push(self.eval(arg, visiting)?);
                }
                return crate::eng_funcs::eval_eng_family(name, &values);
            }
            "DAYS360" | "YEARFRAC" | "COUPDAYBS" | "COUPDAYS" | "COUPDAYSNC" | "COUPNCD"
            | "COUPNUM" | "COUPPCD" | "ACCRINT" | "ACCRINTM" | "PRICE" | "PRICEDISC"
            | "PRICEMAT" | "YIELD" | "YIELDDISC" | "YIELDMAT" | "DURATION" | "MDURATION"
            | "DISC" | "INTRATE" | "RECEIVED" | "TBILLEQ" | "TBILLPRICE" | "TBILLYIELD"
            | "ODDFPRICE" | "ODDFYIELD" | "ODDLPRICE" | "ODDLYIELD" | "AMORLINC" | "AMORDEGRC" => {
                // Securities/bond family (chief lane 4,
                // 2026-12-22): day-count bases, coupon
                // schedules, accrued interest, price/yield/
                // duration, discount and T-bill formulas in
                // `bond_funcs`; every name broadcasts
                // elementwise over array arguments via the
                // elementwise path. Missing (,,) arguments
                // stay missing so arity refuses honestly
                // instead of coercing to zero.
                let mut values = Vec::with_capacity(args.len());
                for arg in args {
                    if matches!(arg, Expr::Missing) {
                        return Err("#VALUE!".into());
                    }
                    values.push(self.eval(arg, visiting)?);
                }
                return crate::bond_funcs::eval_bond_family(name, &values);
            }
            "T.TEST" | "TTEST" | "F.TEST" | "FTEST" | "CHISQ.TEST" | "CHITEST" | "Z.TEST"
            | "ZTEST" => {
                // Hypothesis-test family (chief lane 4,
                // 2026-12-23): array arguments plus scalar
                // tails/type (T.TEST) or x[, sigma] (Z.TEST),
                // evaluated in `dist_funcs::eval_test_family`.
                // CHISQ.TEST also passes grid dimensions,
                // which fix its degrees of freedom. Missing
                // (,,) arguments refuse #VALUE! instead of
                // coercing to zero. These are aggregate (not
                // elementwise) functions: an array argument
                // is the sample, never a broadcast axis.
                let (arrays, scalars_from) = match name {
                    "T.TEST" | "TTEST" => (2usize, 2usize),
                    "Z.TEST" | "ZTEST" => (1, 1),
                    _ => (2, 2),
                };
                let scalar_count = match name {
                    "T.TEST" | "TTEST" => 2usize,
                    "Z.TEST" | "ZTEST" => 2,
                    _ => 0,
                };
                if args.len() < arrays
                    || args.len() > arrays + scalar_count
                    || (matches!(name, "T.TEST" | "TTEST") && args.len() != 4)
                    || (matches!(name, "F.TEST" | "FTEST" | "CHISQ.TEST" | "CHITEST")
                        && args.len() != 2)
                {
                    return Err("#VALUE!".into());
                }
                if args.iter().any(|a| matches!(a, Expr::Missing)) {
                    return Err("#VALUE!".into());
                }
                let mut dims = None;
                let first = if matches!(name, "CHISQ.TEST" | "CHITEST") {
                    let g1 = self.eval_array(&args[0], visiting)?;
                    let g2 = self.eval_array(&args[1], visiting)?;
                    dims = Some(((g1.height(), g1.width()), (g2.height(), g2.width())));
                    let second = g2.flatten();
                    let first = g1.flatten();
                    return crate::dist_funcs::eval_test_family(
                        name,
                        &first,
                        Some(&second),
                        dims,
                        &[],
                    );
                } else {
                    self.arg_values(&args[0], visiting)?
                };
                let second = if arrays == 2 {
                    Some(self.arg_values(&args[1], visiting)?)
                } else {
                    None
                };
                let mut scalars = Vec::new();
                for arg in &args[scalars_from..] {
                    scalars.push(self.eval(arg, visiting)?);
                }
                return crate::dist_funcs::eval_test_family(
                    name,
                    &first,
                    second.as_deref(),
                    dims,
                    &scalars,
                );
            }
            "NORM.DIST" | "NORM.S.DIST" | "NORM.INV" | "NORM.S.INV" | "LOGNORM.DIST" | "LOGNORM.INV" | "EXPON.DIST" | "WEIBULL.DIST" | "BINOM.DIST" | "BINOM.INV" | "BINOM.DIST.RANGE" | "POISSON.DIST" | "HYPGEOM.DIST" | "NEGBINOM.DIST" | "GAMMA.DIST" | "GAMMA.INV" | "GAMMALN.PRECISE" | "BETA.DIST" | "BETA.INV" | "CHISQ.DIST" | "CHISQ.DIST.RT" | "CHISQ.INV" | "CHISQ.INV.RT" | "F.DIST" | "F.DIST.RT" | "F.INV" | "F.INV.RT" | "T.DIST" | "T.DIST.2T" | "T.DIST.RT" | "T.INV" | "T.INV.2T" | "CONFIDENCE.NORM" | "CONFIDENCE.T" | "ERF.PRECISE" | "ERFC.PRECISE" | "NORMDIST" | "NORMSDIST" | "NORMINV" | "NORMSINV" | "LOGNORMDIST" | "EXPONDIST" | "WEIBULL" | "BINOMDIST" | "CRITBINOM" | "POISSON" | "HYPGEOMDIST" | "NEGBINOMDIST" | "GAMMADIST" | "GAMMAINV" | "GAMMALN" | "BETADIST" | "BETAINV" | "CHIDIST" | "CHIINV" | "FDIST" | "FINV" | "TDIST" | "TINV" | "CONFIDENCE" | "ERF" | "ERFC" => {
                // Probability-distribution family (chief
                // lane 4, 2026-12-22 23:11 EST): modern
                // dotted names plus legacy compatibility
                // names in `dist_funcs`; every name
                // broadcasts elementwise over array
                // arguments via the elementwise path.
                // Missing (,,) arguments stay missing so
                // arity refuses honestly instead of
                // coercing to zero.
                let mut values = Vec::with_capacity(args.len());
                for arg in args {
                    if matches!(arg, Expr::Missing) {
                        return Err("#VALUE!".into());
                    }
                    values.push(self.eval(arg, visiting)?);
                }
                return crate::dist_funcs::eval_dist_family(name, &values);
            }
            "XNPV" | "XIRR" => {
                // XNPV(rate, values, dates) discounts each flow
                // by (date - first date)/365; XIRR(values,
                // dates[, guess]) solves XNPV = 0. Dates are
                // Excel serial numbers (imported date cells are
                // ISO text in this model, so a text date is an
                // honest #VALUE!, not a guessed parse). A date
                // before the first date is #NUM!, as in Excel.
                let (rate_arg, values_arg, dates_arg, guess) = if name == "XNPV" {
                    if args.len() != 3 {
                        return Err("#VALUE!".into());
                    }
                    (Some(&args[0]), &args[1], &args[2], 0.1)
                } else {
                    if args.len() < 2 || args.len() > 3 {
                        return Err("#VALUE!".into());
                    }
                    let guess = match args.get(2) {
                        Some(e) => self.eval(e, visiting)?.as_number()?,
                        None => 0.1,
                    };
                    (None, &args[0], &args[1], guess)
                };
                let values = self.arg_values(values_arg, visiting)?;
                let dates = self.arg_values(dates_arg, visiting)?;
                if values.len() != dates.len() || values.is_empty() {
                    return Err("#VALUE!".into());
                }
                let mut flows: Vec<(f64, f64)> = Vec::with_capacity(values.len());
                for (value, date) in values.iter().zip(&dates) {
                    for v in [value, date] {
                        if let CellValue::Error(e) = v {
                            return Err(e.clone());
                        }
                    }
                    let (CellValue::Number(amount), CellValue::Number(serial)) = (value, date)
                    else {
                        return Err("#VALUE!".into());
                    };
                    flows.push((*amount, *serial));
                }
                let first = flows[0].1;
                if flows.iter().any(|(_, d)| *d < first) {
                    return Err("#NUM!".into());
                }
                let xnpv = |r: f64| {
                    flows
                        .iter()
                        .map(|(amount, d)| amount / (1.0 + r).powf((d - first) / 365.0))
                        .sum::<f64>()
                };
                if let Some(rate_expr) = rate_arg {
                    let rate = self.eval(rate_expr, visiting)?.as_number()?;
                    if rate <= -1.0 {
                        return Err("#NUM!".into());
                    }
                    let total = xnpv(rate);
                    return if total.is_finite() {
                        Ok(CellValue::Number(total))
                    } else {
                        Err("#NUM!".into())
                    };
                }
                if guess <= -1.0
                    || !flows.iter().any(|(a, _)| *a > 0.0)
                    || !flows.iter().any(|(a, _)| *a < 0.0)
                {
                    return Err("#NUM!".into());
                }
                // Newton from the guess, then a bracket scan
                // (same discipline as IRR: never invent a rate).
                let mut found = None;
                let mut rate = guess;
                for _ in 0..100 {
                    let y = xnpv(rate);
                    if y.abs() < 1e-10 {
                        found = Some(rate);
                        break;
                    }
                    let h = 1e-6 * (1.0 + rate.abs());
                    let d = (xnpv(rate + h) - xnpv(rate - h)) / (2.0 * h);
                    if d == 0.0 || !d.is_finite() {
                        break;
                    }
                    let next = rate - y / d;
                    if !next.is_finite() || next <= -1.0 {
                        break;
                    }
                    if (next - rate).abs() < 1e-12 {
                        if xnpv(next).abs() < 1e-7 {
                            found = Some(next);
                        }
                        break;
                    }
                    rate = next;
                }
                if found.is_none() {
                    let ladder = [
                        -0.9999, -0.9, -0.5, -0.1, 0.0, 0.1, 0.5, 1.0, 2.0, 5.0, 10.0,
                    ];
                    for pair in ladder.windows(2) {
                        let (mut lo, mut hi) = (pair[0], pair[1]);
                        let flo = xnpv(lo);
                        if flo == 0.0 {
                            found = Some(lo);
                            break;
                        }
                        if flo.signum() == xnpv(hi).signum() {
                            continue;
                        }
                        for _ in 0..200 {
                            let mid = (lo + hi) / 2.0;
                            if xnpv(mid).signum() == flo.signum() {
                                lo = mid;
                            } else {
                                hi = mid;
                            }
                        }
                        found = Some((lo + hi) / 2.0);
                        break;
                    }
                }
                return match found {
                    Some(r) if r.is_finite() => Ok(CellValue::Number(r)),
                    _ => Err("#NUM!".into()),
                };
            }
            _ => {}
        }
        let mut values: Vec<CellValue> = Vec::new();
        for a in args {
            values.extend(self.arg_values(a, visiting)?);
        }
        let nums = |values: &[CellValue]| -> Result<Vec<f64>, String> {
            let mut out = Vec::new();
            for v in values {
                match v {
                    CellValue::Number(n) => out.push(*n),
                    CellValue::Error(e) => return Err(e.clone()),
                    _ => {}
                }
            }
            Ok(out)
        };
        // Like nums, but Bool coerces to 1/0 instead of
        // being dropped (Excel numeric-argument coercion;
        // dropping would shift positional arguments).
        let nums_coerce_bool = |values: &[CellValue]| -> Result<Vec<f64>, String> {
            let mut out = Vec::new();
            for v in values {
                match v {
                    CellValue::Number(n) => out.push(*n),
                    CellValue::Bool(b) => out.push(if *b { 1.0 } else { 0.0 }),
                    CellValue::Error(e) => return Err(e.clone()),
                    _ => {}
                }
            }
            Ok(out)
        };
        let one_num = |values: &[CellValue]| -> Result<f64, String> {
            values.first().ok_or("#VALUE!".to_string())?.as_number()
        };
        let text_of = |v: &CellValue| -> Result<String, String> {
            match v {
                CellValue::Error(e) => Err(e.clone()),
                other => Ok(other.display()),
            }
        };
        // Date-serial coercion for EDATE/EOMONTH/DATEDIF:
        // Excel accepts date text there, not just serials.
        let serial_of = |v: &CellValue| -> Result<f64, String> {
            match v {
                CellValue::Text(t) => parse_datevalue(t)
                    .map(|s| s as f64)
                    .or_else(|| t.trim().parse::<f64>().ok().filter(|n| n.is_finite()))
                    .ok_or_else(|| "#VALUE!".to_string()),
                other => other.as_number(),
            }
        };
        match name {
            "SUM" => Ok(CellValue::Number(nums(&values)?.iter().sum())),
            "AVERAGE" | "AVG" => {
                let ns = nums(&values)?;
                if ns.is_empty() {
                    Err("#DIV/0!".into())
                } else {
                    Ok(CellValue::Number(ns.iter().sum::<f64>() / ns.len() as f64))
                }
            }
            "MIN" => nums(&values)?
                .into_iter()
                .reduce(f64::min)
                .map(CellValue::Number)
                .ok_or("#VALUE!".into()),
            "MAX" => nums(&values)?
                .into_iter()
                .reduce(f64::max)
                .map(CellValue::Number)
                .ok_or("#VALUE!".into()),
            "COUNT" => Ok(CellValue::Number(nums(&values)?.len() as f64)),
            "COUNTA" => Ok(CellValue::Number(
                values.iter().filter(|v| **v != CellValue::Empty).count() as f64,
            )),
            "PRODUCT" => Ok(CellValue::Number(nums(&values)?.iter().product())),
            "ABS" => Ok(CellValue::Number(one_num(&values)?.abs())),
            "SQRT" => {
                let n = one_num(&values)?;
                if n < 0.0 {
                    Err("#NUM!".into())
                } else {
                    Ok(CellValue::Number(n.sqrt()))
                }
            }
            "ROUND" => {
                let n = one_num(&values)?;
                let places = values
                    .get(1)
                    .map(|v| v.as_number())
                    .transpose()?
                    .unwrap_or(0.0) as i32;
                let f = 10f64.powi(places);
                Ok(CellValue::Number((n * f).round() / f))
            }
            "POWER" => {
                let base = one_num(&values)?;
                let exp = values.get(1).ok_or("#VALUE!".to_string())?.as_number()?;
                Ok(CellValue::Number(base.powf(exp)))
            }
            "MOD" => {
                let a = one_num(&values)?;
                let b = values.get(1).ok_or("#VALUE!".to_string())?.as_number()?;
                if b == 0.0 {
                    Err("#DIV/0!".into())
                } else {
                    // Excel MOD takes the divisor's sign
                    // (MOD(-3,2)=1); Rust `%` takes the
                    // dividend's, so adjust.
                    let r = a % b;
                    Ok(CellValue::Number(if r != 0.0 && (r < 0.0) != (b < 0.0) {
                        r + b
                    } else {
                        r
                    }))
                }
            }
            "AND" => {
                let mut all = true;
                for v in &values {
                    all &= v.truthy()?;
                }
                Ok(CellValue::Bool(all))
            }
            "OR" => {
                let mut any = false;
                for v in &values {
                    any |= v.truthy()?;
                }
                Ok(CellValue::Bool(any))
            }
            "NOT" => Ok(CellValue::Bool(
                !values.first().ok_or("#VALUE!".to_string())?.truthy()?,
            )),
            "LEN" => Ok(CellValue::Number(
                text_of(values.first().ok_or("#VALUE!".to_string())?)?
                    .chars()
                    .count() as f64,
            )),
            "UPPER" => Ok(CellValue::Text(
                text_of(values.first().ok_or("#VALUE!".to_string())?)?.to_uppercase(),
            )),
            "LOWER" => Ok(CellValue::Text(
                text_of(values.first().ok_or("#VALUE!".to_string())?)?.to_lowercase(),
            )),
            "TRIM" => {
                // Excel TRIM removes only the ASCII space
                // character (32): leading/trailing runs go and
                // internal runs collapse to one space. Tabs and
                // non-breaking spaces survive.
                let s = text_of(values.first().ok_or("#VALUE!".to_string())?)?;
                Ok(CellValue::Text(
                    s.split(' ')
                        .filter(|w| !w.is_empty())
                        .collect::<Vec<_>>()
                        .join(" "),
                ))
            }
            "CONCAT" => {
                let mut s = String::new();
                for v in &values {
                    s.push_str(&text_of(v)?);
                }
                Ok(CellValue::Text(s))
            }
            "LEFT" | "RIGHT" => {
                // Counts truncate; a negative count is #VALUE!
                // in Excel, not a clamp to empty.
                let s = text_of(values.first().ok_or("#VALUE!".to_string())?)?;
                let n = values
                    .get(1)
                    .map(|v| v.as_number())
                    .transpose()?
                    .unwrap_or(1.0)
                    .trunc();
                if n < 0.0 {
                    return Err("#VALUE!".into());
                }
                let n = n as usize;
                let chars: Vec<char> = s.chars().collect();
                let picked: String = if name == "LEFT" {
                    chars.iter().take(n).collect()
                } else {
                    chars.iter().skip(chars.len().saturating_sub(n)).collect()
                };
                Ok(CellValue::Text(picked))
            }
            "MID" => {
                // Start and count truncate; start below 1 or a
                // negative count is #VALUE! in Excel.
                let s = text_of(values.first().ok_or("#VALUE!".to_string())?)?;
                let start = values
                    .get(1)
                    .ok_or("#VALUE!".to_string())?
                    .as_number()?
                    .trunc();
                let n = values
                    .get(2)
                    .ok_or("#VALUE!".to_string())?
                    .as_number()?
                    .trunc();
                if start < 1.0 || n < 0.0 {
                    return Err("#VALUE!".into());
                }
                Ok(CellValue::Text(
                    s.chars()
                        .skip(start as usize - 1)
                        .take(n as usize)
                        .collect(),
                ))
            }
            "MEDIAN" => {
                let mut ns = nums(&values)?;
                if ns.is_empty() {
                    return Err("#NUM!".into());
                }
                ns.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                let mid = ns.len() / 2;
                Ok(CellValue::Number(if ns.len() % 2 == 1 {
                    ns[mid]
                } else {
                    (ns[mid - 1] + ns[mid]) / 2.0
                }))
            }
            "STDEV" | "STDEVP" | "VAR" | "VARP" | "STDEV.S" | "STDEV.P" | "VAR.S" | "VAR.P" => {
                // STDEV/VAR and the 2010 .S spellings are sample
                // (n-1); STDEVP/VARP and .P are population.
                let ns = nums(&values)?;
                let population = matches!(name, "STDEVP" | "VARP" | "STDEV.P" | "VAR.P");
                if ns.is_empty() || (!population && ns.len() < 2) {
                    return Err("#DIV/0!".into());
                }
                let mean = ns.iter().sum::<f64>() / ns.len() as f64;
                let denom = if population {
                    ns.len() as f64
                } else {
                    (ns.len() - 1) as f64
                };
                let var = ns.iter().map(|n| (n - mean) * (n - mean)).sum::<f64>() / denom;
                Ok(CellValue::Number(if name.starts_with("STDEV") {
                    var.sqrt()
                } else {
                    var
                }))
            }
            "LARGE" | "SMALL" => {
                // LARGE(range, k) / SMALL(range, k), 1-based. The
                // flattened values include k as the last argument.
                if values.len() < 2 {
                    return Err("#VALUE!".into());
                }
                let k = values.last().unwrap().as_number()? as i64;
                let mut ns = nums(&values[..values.len() - 1])?;
                if k < 1 || k as usize > ns.len() {
                    return Err("#NUM!".into());
                }
                ns.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                if name == "LARGE" {
                    ns.reverse();
                }
                Ok(CellValue::Number(ns[k as usize - 1]))
            }
            // ---- Leap-5 statistics family ----
            // Numeric entries only (text/empty/bool in ranges
            // are ignored, errors propagate), matching the
            // MEDIAN/STDEV arms above.
            "SUMSQ" => {
                let total: f64 = nums(&values)?.iter().map(|n| n * n).sum();
                if !total.is_finite() {
                    Err("#NUM!".into())
                } else {
                    Ok(CellValue::Number(total))
                }
            }
            "GEOMEAN" | "HARMEAN" => {
                // Both refuse non-positive entries with #NUM!,
                // as in Excel. GEOMEAN sums logs so large inputs
                // do not overflow the product.
                let ns = nums(&values)?;
                if ns.is_empty() || ns.iter().any(|n| *n <= 0.0) {
                    return Err("#NUM!".into());
                }
                let v = if name == "GEOMEAN" {
                    (ns.iter().map(|n| n.ln()).sum::<f64>() / ns.len() as f64).exp()
                } else {
                    ns.len() as f64 / ns.iter().map(|n| 1.0 / n).sum::<f64>()
                };
                if !v.is_finite() {
                    Err("#NUM!".into())
                } else {
                    Ok(CellValue::Number(v))
                }
            }
            "MODE" | "MODE.SNGL" => {
                // Most frequent value; ties resolve to the tied
                // value encountered first. No repeat is #N/A.
                let ns = nums(&values)?;
                let mut best: Option<(f64, usize)> = None;
                for (i, n) in ns.iter().enumerate() {
                    if ns[..i].contains(n) {
                        continue;
                    }
                    let count = ns.iter().filter(|m| *m == n).count();
                    if best.is_none_or(|(_, c)| count > c) {
                        best = Some((*n, count));
                    }
                }
                match best {
                    Some((v, c)) if c > 1 => Ok(CellValue::Number(v)),
                    _ => Err("#N/A".into()),
                }
            }
            "AVEDEV" | "DEVSQ" => {
                let ns = nums(&values)?;
                if ns.is_empty() {
                    return Err("#NUM!".into());
                }
                let mean = ns.iter().sum::<f64>() / ns.len() as f64;
                let v = if name == "AVEDEV" {
                    ns.iter().map(|n| (n - mean).abs()).sum::<f64>() / ns.len() as f64
                } else {
                    ns.iter().map(|n| (n - mean) * (n - mean)).sum()
                };
                if !v.is_finite() {
                    Err("#NUM!".into())
                } else {
                    Ok(CellValue::Number(v))
                }
            }
            "SKEW" | "KURT" => {
                // Sample skewness / excess kurtosis (Excel
                // definitions). SKEW needs n>=3, KURT n>=4, and
                // both refuse zero spread with #DIV/0!.
                let ns = nums(&values)?;
                let n = ns.len() as f64;
                if (name == "SKEW" && ns.len() < 3) || (name == "KURT" && ns.len() < 4) {
                    return Err("#DIV/0!".into());
                }
                let mean = ns.iter().sum::<f64>() / n;
                let m2: f64 = ns.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / n;
                if m2 == 0.0 {
                    return Err("#DIV/0!".into());
                }
                let s = (m2 * n / (n - 1.0)).sqrt(); // sample stdev
                let v = if name == "SKEW" {
                    let m3: f64 = ns.iter().map(|v| ((v - mean) / s).powi(3)).sum();
                    n / ((n - 1.0) * (n - 2.0)) * m3
                } else {
                    let m4: f64 = ns.iter().map(|v| ((v - mean) / s).powi(4)).sum();
                    n * (n + 1.0) / ((n - 1.0) * (n - 2.0) * (n - 3.0)) * m4
                        - 3.0 * (n - 1.0).powi(2) / ((n - 2.0) * (n - 3.0))
                };
                if !v.is_finite() {
                    Err("#NUM!".into())
                } else {
                    Ok(CellValue::Number(v))
                }
            }
            "TRIMMEAN" => {
                // TRIMMEAN(array, percent): mean after excluding
                // percent/2 from each tail; the excluded count
                // rounds down to a multiple of two, as in Excel.
                // The scalar is the last flattened value (the
                // LARGE/SMALL pattern).
                if values.len() < 2 {
                    return Err("#VALUE!".into());
                }
                let percent = values.last().unwrap().as_number()?;
                if !(0.0..=1.0).contains(&percent) {
                    return Err("#NUM!".into());
                }
                let mut ns = nums(&values[..values.len() - 1])?;
                if ns.is_empty() {
                    return Err("#NUM!".into());
                }
                ns.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                let excluded = ((ns.len() as f64 * percent).floor() as usize) & !1;
                let kept = &ns[excluded / 2..ns.len() - excluded / 2];
                if kept.is_empty() {
                    return Err("#NUM!".into());
                }
                Ok(CellValue::Number(
                    kept.iter().sum::<f64>() / kept.len() as f64,
                ))
            }
            "PERCENTILE" | "PERCENTILE.INC" | "PERCENTILE.EXC" | "QUARTILE" | "QUARTILE.INC"
            | "QUARTILE.EXC" => {
                // PERCENTILE(array, k) / QUARTILE(array, quart):
                // the scalar is the last flattened value (the
                // LARGE/SMALL pattern). INC interpolates over
                // rank k*(n-1) with k in 0..=1 (quart 0..=4);
                // EXC over rank k*(n+1) with k in (0,1) (quart
                // 1..=3), refusing ranks outside the data.
                if values.len() < 2 {
                    return Err("#VALUE!".into());
                }
                let scalar = values.last().unwrap().as_number()?;
                let mut ns = nums(&values[..values.len() - 1])?;
                if ns.is_empty() {
                    return Err("#NUM!".into());
                }
                let exc = name.ends_with(".EXC");
                let k = if name.starts_with("QUARTILE") {
                    let q = scalar.trunc();
                    let (lo, hi) = if exc { (1.0, 3.0) } else { (0.0, 4.0) };
                    if !(lo..=hi).contains(&q) {
                        return Err("#NUM!".into());
                    }
                    q / 4.0
                } else {
                    scalar
                };
                ns.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                let n = ns.len() as f64;
                let rank = if exc {
                    if !(0.0 < k && k < 1.0) {
                        return Err("#NUM!".into());
                    }
                    k * (n + 1.0) - 1.0
                } else {
                    if !(0.0..=1.0).contains(&k) {
                        return Err("#NUM!".into());
                    }
                    k * (n - 1.0)
                };
                if rank < 0.0 || rank > n - 1.0 {
                    return Err("#NUM!".into());
                }
                let lo = rank.floor() as usize;
                let hi = rank.ceil() as usize;
                let frac = rank - lo as f64;
                Ok(CellValue::Number(ns[lo] + (ns[hi] - ns[lo]) * frac))
            }

            // ---- Leap-7 financial family ----
            // Excel sign convention throughout: money paid out is
            // negative, money received positive. `type` is 0
            // (end of period, default) or 1 (beginning); any
            // non-zero value counts as 1, as in Excel. These are
            // pre-2007 names: bare in .xlsx and plain OpenFormula
            // in .ods, so no _xlfn./COM.MICROSOFT. spelling.
            "FV" | "PV" | "PMT" | "NPER" | "RATE" => {
                // FV(rate,nper,pmt[,pv[,type]])
                // PV(rate,nper,pmt[,fv[,type]])
                // PMT(rate,nper,pv[,fv[,type]])
                // NPER(rate,pmt,pv[,fv[,type]])
                // RATE(nper,pmt,pv[,fv[,type[,guess]]])
                let ns = nums(&values)?;
                let need = if name == "RATE" { 3 } else { 3 };
                if ns.len() < need || ns.len() > if name == "RATE" { 6 } else { 5 } {
                    return Err("#VALUE!".into());
                }
                let arg = |i: usize| ns.get(i).copied().unwrap_or(0.0);
                let finite = |v: f64| {
                    if v.is_finite() {
                        Ok(CellValue::Number(v))
                    } else {
                        Err("#NUM!".into())
                    }
                };
                match name {
                    "FV" | "PV" | "PMT" => {
                        let (rate, nper) = (ns[0], ns[1]);
                        if rate <= -1.0 {
                            return Err("#NUM!".into());
                        }
                        let due = if arg(4) != 0.0 { 1.0 + rate } else { 1.0 };
                        let growth = (1.0 + rate).powf(nper);
                        let annuity = if rate == 0.0 {
                            nper
                        } else {
                            (growth - 1.0) / rate * due
                        };
                        finite(match name {
                            // fv = -(pv*growth + pmt*annuity)
                            "FV" => -(arg(3) * growth + ns[2] * annuity),
                            // pv = -(fv + pmt*annuity) / growth
                            "PV" => -(arg(3) + ns[2] * annuity) / growth,
                            // pmt = -(pv*growth + fv) / annuity
                            _ => {
                                if annuity == 0.0 {
                                    return Err("#DIV/0!".into());
                                }
                                -(ns[2] * growth + arg(3)) / annuity
                            }
                        })
                    }
                    "NPER" => {
                        let (rate, pmt, pv, fv) = (ns[0], ns[1], ns[2], arg(3));
                        if rate <= -1.0 {
                            return Err("#NUM!".into());
                        }
                        if rate == 0.0 {
                            if pmt == 0.0 {
                                return Err("#DIV/0!".into());
                            }
                            return finite(-(pv + fv) / pmt);
                        }
                        let due = if arg(4) != 0.0 { 1.0 + rate } else { 1.0 };
                        let num = pmt * due / rate - fv;
                        let den = pv + pmt * due / rate;
                        if den == 0.0 || num / den <= 0.0 {
                            return Err("#NUM!".into());
                        }
                        finite((num / den).ln() / (1.0 + rate).ln())
                    }
                    _ => {
                        // RATE: Newton iteration on
                        // fv + pv*(1+r)^n + pmt*(1+r*type)*((1+r)^n-1)/r = 0
                        // from the guess (default 10%), bounded;
                        // non-convergence is #NUM!, as in Excel.
                        let (nper, pmt, pv, fv) = (ns[0], ns[1], ns[2], arg(3));
                        let ty = if arg(4) != 0.0 { 1.0 } else { 0.0 };
                        let mut rate = if ns.len() > 5 { ns[5] } else { 0.1 };
                        if nper <= 0.0 {
                            return Err("#NUM!".into());
                        }
                        let f = |r: f64| {
                            if r == 0.0 {
                                fv + pv + pmt * nper
                            } else {
                                let g = (1.0 + r).powf(nper);
                                fv + pv * g + pmt * (1.0 + r * ty) * (g - 1.0) / r
                            }
                        };
                        let scale = pv.abs() + fv.abs() + (pmt * nper).abs() + 1.0;
                        let mut converged = false;
                        for _ in 0..100 {
                            let y = f(rate);
                            if y.abs() <= 1e-9 * scale {
                                converged = true;
                                break;
                            }
                            let h = 1e-6 * (1.0 + rate.abs());
                            let d = (f(rate + h) - f(rate - h)) / (2.0 * h);
                            if d == 0.0 || !d.is_finite() {
                                break;
                            }
                            let next = rate - y / d;
                            if !next.is_finite() || next <= -1.0 {
                                break;
                            }
                            if (next - rate).abs() < 1e-12 {
                                rate = next;
                                converged = f(rate).abs() <= 1e-7 * scale;
                                break;
                            }
                            rate = next;
                        }
                        if converged {
                            finite(rate)
                        } else {
                            Err("#NUM!".into())
                        }
                    }
                }
            }
            "NPV" => {
                // NPV(rate, value1, ...): each value discounted
                // one more period (first value is end of period
                // 1, as in Excel). Text/empty in ranges ignored.
                let ns = nums(&values)?;
                if ns.len() < 2 {
                    return Err("#VALUE!".into());
                }
                if ns[0] <= -1.0 {
                    return Err("#NUM!".into());
                }
                let total: f64 = ns[1..]
                    .iter()
                    .enumerate()
                    .map(|(i, v)| v / (1.0 + ns[0]).powi(i as i32 + 1))
                    .sum();
                if total.is_finite() {
                    Ok(CellValue::Number(total))
                } else {
                    Err("#NUM!".into())
                }
            }
            "IRR" => {
                // IRR(values): rate where NPV including period 0
                // is zero. Needs at least one positive and one
                // negative cash flow, else #NUM!. Newton from
                // 10% with a bisection fallback over (-0.9999, 10]
                // so a bad guess cannot invent a rate; the
                // optional Excel guess argument is not supported
                // (flattened values cannot tell it from a final
                // cash flow) — documented in GAPS.md.
                let ns = nums(&values)?;
                if ns.len() < 2 || !ns.iter().any(|v| *v > 0.0) || !ns.iter().any(|v| *v < 0.0) {
                    return Err("#NUM!".into());
                }
                let npv = |r: f64| {
                    ns.iter()
                        .enumerate()
                        .map(|(i, v)| v / (1.0 + r).powi(i as i32))
                        .sum::<f64>()
                };
                let mut rate = 0.1f64;
                let mut found = None;
                for _ in 0..100 {
                    let y = npv(rate);
                    if y.abs() < 1e-10 {
                        found = Some(rate);
                        break;
                    }
                    let h = 1e-6 * (1.0 + rate.abs());
                    let d = (npv(rate + h) - npv(rate - h)) / (2.0 * h);
                    if d == 0.0 || !d.is_finite() {
                        break;
                    }
                    let next = rate - y / d;
                    if !next.is_finite() || next <= -1.0 {
                        break;
                    }
                    if (next - rate).abs() < 1e-12 {
                        if npv(next).abs() < 1e-7 {
                            found = Some(next);
                        }
                        break;
                    }
                    rate = next;
                }
                if found.is_none() {
                    // Bisection needs a sign change; scan a fixed
                    // ladder for the first bracket.
                    let ladder = [
                        -0.9999, -0.9, -0.5, -0.1, 0.0, 0.1, 0.5, 1.0, 2.0, 5.0, 10.0,
                    ];
                    for pair in ladder.windows(2) {
                        let (mut lo, mut hi) = (pair[0], pair[1]);
                        let (flo, fhi) = (npv(lo), npv(hi));
                        if flo == 0.0 {
                            found = Some(lo);
                            break;
                        }
                        if flo.signum() == fhi.signum() {
                            continue;
                        }
                        for _ in 0..200 {
                            let mid = (lo + hi) / 2.0;
                            if npv(mid).signum() == flo.signum() {
                                lo = mid;
                            } else {
                                hi = mid;
                            }
                        }
                        found = Some((lo + hi) / 2.0);
                        break;
                    }
                }
                match found {
                    Some(r) if r.is_finite() => Ok(CellValue::Number(r)),
                    _ => Err("#NUM!".into()),
                }
            }
            "ROUNDUP" | "ROUNDDOWN" | "TRUNC" => {
                // Away from / toward zero at `places` digits
                // (negative places round left of the point).
                let n = one_num(&values)?;
                let places = values
                    .get(1)
                    .map(|v| v.as_number())
                    .transpose()?
                    .unwrap_or(0.0) as i32;
                let f = 10f64.powi(places.clamp(-300, 300));
                let scaled = n * f;
                let r = if name == "ROUNDUP" {
                    scaled.abs().ceil().copysign(scaled)
                } else {
                    scaled.trunc()
                };
                Ok(CellValue::Number(r / f))
            }
            "INT" => Ok(CellValue::Number(one_num(&values)?.floor())),
            "SIGN" => {
                let n = one_num(&values)?;
                Ok(CellValue::Number(if n > 0.0 {
                    1.0
                } else if n < 0.0 {
                    -1.0
                } else {
                    0.0
                }))
            }
            "CEILING" | "FLOOR" => {
                // CEILING/FLOOR(number[, significance]): round to
                // a multiple of significance (default 1). A zero
                // significance is 0; mismatched signs are #NUM!,
                // as in Excel.
                let n = one_num(&values)?;
                let sig = values
                    .get(1)
                    .map(|v| v.as_number())
                    .transpose()?
                    .unwrap_or(1.0);
                if sig == 0.0 {
                    Ok(CellValue::Number(0.0))
                } else if (n > 0.0) != (sig > 0.0) && n != 0.0 {
                    Err("#NUM!".into())
                } else {
                    let q = n / sig;
                    let r = if name == "CEILING" {
                        q.ceil()
                    } else {
                        q.floor()
                    };
                    Ok(CellValue::Number(r * sig))
                }
            }
            "GCD" | "LCM" => {
                // Integer arguments truncate toward zero; a
                // negative argument is #NUM!. GCD of no positive
                // argument is 0, LCM with any zero is 0.
                let mut acc: i128 = if name == "GCD" { 0 } else { 1 };
                let mut any = false;
                for v in &values {
                    if let CellValue::Error(e) = v {
                        return Err(e.clone());
                    }
                    let n = match v {
                        CellValue::Number(n) => *n,
                        _ => continue,
                    };
                    any = true;
                    if n < 0.0 {
                        return Err("#NUM!".into());
                    }
                    let n = n.trunc() as i128;
                    if name == "GCD" {
                        acc = gcd_i128(acc, n);
                    } else if n == 0 || acc == 0 {
                        acc = 0;
                    } else {
                        acc = acc / gcd_i128(acc, n) * n;
                        if acc > (1i128 << 53) {
                            return Err("#NUM!".into());
                        }
                    }
                }
                if !any {
                    return Err("#VALUE!".into());
                }
                Ok(CellValue::Number(acc as f64))
            }
            // ---- combinatorics / engineering (pre-2007 names) ----
            "FACT" | "FACTDOUBLE" => {
                // Truncates toward zero; negative is #NUM!;
                // overflow past f64 is #NUM!, never infinity.
                let n = one_num(&values)?.trunc();
                if n < 0.0 {
                    return Err("#NUM!".into());
                }
                let step = if name == "FACT" { 1.0 } else { 2.0 };
                let mut total = 1.0f64;
                let mut k = n;
                while k > 1.0 {
                    total *= k;
                    if !total.is_finite() {
                        return Err("#NUM!".into());
                    }
                    k -= step;
                }
                Ok(CellValue::Number(total))
            }
            "COMBIN" | "PERMUT" => {
                // COMBIN(n,k) / PERMUT(n,k), both truncating;
                // k > n or a negative argument is #NUM!.
                // Multiplicative form with the smaller side, so
                // COMBIN(100,98) never forms 100! first.
                let ns = nums(&values)?;
                if ns.len() != 2 {
                    return Err("#VALUE!".into());
                }
                let (n, k) = (ns[0].trunc(), ns[1].trunc());
                if n < 0.0 || k < 0.0 || k > n {
                    return Err("#NUM!".into());
                }
                let mut total = 1.0f64;
                if name == "PERMUT" {
                    let mut i = 0.0;
                    while i < k {
                        total *= n - i;
                        if !total.is_finite() {
                            return Err("#NUM!".into());
                        }
                        i += 1.0;
                    }
                } else {
                    let k = k.min(n - k);
                    let mut i = 1.0;
                    while i <= k {
                        total = total * (n - k + i) / i;
                        if !total.is_finite() {
                            return Err("#NUM!".into());
                        }
                        i += 1.0;
                    }
                }
                Ok(CellValue::Number(total))
            }
            "MULTINOMIAL" => {
                // (sum n_i)! / prod(n_i!), accumulated as a
                // product of binomials so no factorial is ever
                // formed. Negative (truncated) counts #NUM!.
                let ns = nums(&values)?;
                if ns.is_empty() || ns.len() > 10_000 {
                    return Err("#VALUE!".into());
                }
                let mut total = 1.0f64;
                let mut running = 0.0f64;
                for n in ns {
                    let n = n.trunc();
                    if n < 0.0 {
                        return Err("#NUM!".into());
                    }
                    // total *= COMBIN(running + n, n)
                    let k = n.min(running);
                    let mut i = 1.0;
                    while i <= k {
                        total = total * (running + n - k + i) / i;
                        if !total.is_finite() {
                            return Err("#NUM!".into());
                        }
                        i += 1.0;
                    }
                    running += n;
                }
                Ok(CellValue::Number(total))
            }
            "FISHER" | "FISHERINV" => {
                // Fisher z-transform and its inverse:
                // FISHER(x) = atanh(x), |x| >= 1 is #NUM!;
                // FISHERINV(y) = tanh(y).
                let n = one_num(&values)?;
                if name == "FISHER" {
                    if n.abs() >= 1.0 {
                        Err("#NUM!".into())
                    } else {
                        Ok(CellValue::Number(n.atanh()))
                    }
                } else {
                    Ok(CellValue::Number(n.tanh()))
                }
            }
            "ROMAN" => {
                // ROMAN(number[, form]): 0..=3999 (truncated),
                // outside is #VALUE! as in Excel. Form 0 is the
                // classic subtractive style; forms 1-4 allow
                // progressively wider subtractive pairs
                // (499 -> CDXCIX / LDVLIV / XDIX / VDIV / ID,
                // the documented Excel examples), chosen
                // greedily by denomination value.
                let ns = nums(&values)?;
                if ns.is_empty() || ns.len() > 2 {
                    return Err("#VALUE!".into());
                }
                let n = ns[0].trunc();
                let form = ns.get(1).map(|f| f.trunc()).unwrap_or(0.0);
                if !(0.0..=3999.0).contains(&n) || !(0.0..=4.0).contains(&form) {
                    return Err("#VALUE!".into());
                }
                const SYMBOLS: [(i64, char); 7] = [
                    (1000, 'M'),
                    (500, 'D'),
                    (100, 'C'),
                    (50, 'L'),
                    (10, 'X'),
                    (5, 'V'),
                    (1, 'I'),
                ];
                let max_ratio = [10i64, 10, 50, 100, 1000][form as usize];
                let mut denominations: Vec<(i64, String)> =
                    SYMBOLS.iter().map(|(v, c)| (*v, c.to_string())).collect();
                for (sub_value, sub_char) in SYMBOLS {
                    // Classic form subtracts only powers of ten.
                    if form == 0.0 && !matches!(sub_value, 1 | 10 | 100) {
                        continue;
                    }
                    for (big_value, big_char) in SYMBOLS {
                        if big_value > sub_value
                            && big_value / sub_value <= max_ratio
                            && big_value % sub_value == 0
                        {
                            denominations
                                .push((big_value - sub_value, format!("{sub_char}{big_char}")));
                        }
                    }
                }
                denominations.sort_by(|a, b| b.0.cmp(&a.0));
                denominations.dedup_by(|a, b| a.0 == b.0);
                let mut rest = n as i64;
                let mut out = String::new();
                for (value, text) in &denominations {
                    while rest >= *value {
                        out.push_str(text);
                        rest -= value;
                    }
                }
                Ok(CellValue::Text(out))
            }
            "DELTA" | "GESTEP" => {
                // DELTA(a[,b]): 1 when a == b (b defaults 0).
                // GESTEP(a[,step]): 1 when a >= step.
                let ns = nums(&values)?;
                if ns.is_empty() || ns.len() > 2 {
                    return Err("#VALUE!".into());
                }
                let other = ns.get(1).copied().unwrap_or(0.0);
                let hit = if name == "DELTA" {
                    ns[0] == other
                } else {
                    ns[0] >= other
                };
                Ok(CellValue::Number(if hit { 1.0 } else { 0.0 }))
            }
            // ---- depreciation + loan split (pre-2007 names) ----
            "SLN" | "SYD" | "DDB" | "DB" | "VDB" => {
                // SLN(cost,salvage,life) straight line;
                // SYD(cost,salvage,life,per) sum-of-years;
                // DDB(cost,salvage,life,period[,factor])
                // declining balance; DB(cost,salvage,life,
                // period[,month]) fixed declining balance with
                // the rate rounded to 3 decimals, as Excel;
                // VDB(cost,salvage,life,start,end[,factor[,
                // no_switch]]) variable declining balance,
                // switching to straight line when that is
                // larger unless no_switch. Periods/life
                // truncate where Excel truncates; iteration is
                // capped so a hostile period cannot hang recalc.
                // Bool args coerce (VDB no_switch=TRUE);
                // nums() would silently drop them.
                let ns = nums_coerce_bool(&values)?;
                let finite = |v: f64| {
                    if v.is_finite() {
                        Ok(CellValue::Number(v))
                    } else {
                        Err("#NUM!".to_string())
                    }
                };
                match name {
                    "SLN" => {
                        if ns.len() != 3 {
                            return Err("#VALUE!".into());
                        }
                        if ns[2] == 0.0 {
                            return Err("#DIV/0!".into());
                        }
                        finite((ns[0] - ns[1]) / ns[2])
                    }
                    "SYD" => {
                        if ns.len() != 4 {
                            return Err("#VALUE!".into());
                        }
                        let (life, per) = (ns[2].trunc(), ns[3].trunc());
                        if life <= 0.0 || per < 1.0 || per > life {
                            return Err("#NUM!".into());
                        }
                        finite((ns[0] - ns[1]) * (life - per + 1.0) * 2.0 / (life * (life + 1.0)))
                    }
                    "DDB" => {
                        if ns.len() < 4 || ns.len() > 5 {
                            return Err("#VALUE!".into());
                        }
                        let (cost, salvage, life, period) = (ns[0], ns[1], ns[2], ns[3].trunc());
                        let factor = ns.get(4).copied().unwrap_or(2.0);
                        if cost < 0.0 || life <= 0.0 || period < 1.0 || factor <= 0.0 {
                            return Err("#NUM!".into());
                        }
                        if period > 1_000_000.0 {
                            return Err("#NUM!".into());
                        }
                        let mut book = cost;
                        let mut amount = 0.0;
                        for p in 1..=period as u64 {
                            amount = (book * factor / life).min((book - salvage).max(0.0));
                            book -= amount;
                            if book <= salvage && p < period as u64 {
                                // Salvage reached early: the
                                // requested later period is 0.
                                amount = 0.0;
                                break;
                            }
                        }
                        finite(amount)
                    }
                    "DB" => {
                        if ns.len() < 4 || ns.len() > 5 {
                            return Err("#VALUE!".into());
                        }
                        let (cost, salvage, life, period) =
                            (ns[0], ns[1], ns[2].trunc(), ns[3].trunc());
                        let month = ns.get(4).map(|m| m.trunc()).unwrap_or(12.0);
                        if cost <= 0.0
                            || salvage < 0.0
                            || life <= 0.0
                            || period < 1.0
                            || !(1.0..=12.0).contains(&month)
                        {
                            return Err("#NUM!".into());
                        }
                        if period > life + 1.0 {
                            return Err("#NUM!".into());
                        }
                        // Excel rounds the rate to 3 decimals.
                        let rate =
                            ((1.0 - (salvage / cost).powf(1.0 / life)) * 1000.0).round() / 1000.0;
                        let mut accumulated = 0.0;
                        let mut amount = 0.0;
                        for p in 1..=period as u64 {
                            amount = if p == 1 {
                                cost * rate * month / 12.0
                            } else if (p as f64) <= life {
                                (cost - accumulated) * rate
                            } else {
                                (cost - accumulated) * rate * (12.0 - month) / 12.0
                            };
                            accumulated += amount;
                        }
                        finite(amount)
                    }
                    _ => {
                        // VDB
                        if ns.len() < 5 || ns.len() > 7 {
                            return Err("#VALUE!".into());
                        }
                        let (cost, salvage, life, start, end) = (ns[0], ns[1], ns[2], ns[3], ns[4]);
                        let factor = ns.get(5).copied().unwrap_or(2.0);
                        let no_switch = ns.get(6).map(|v| *v != 0.0).unwrap_or(false);
                        if cost < 0.0
                            || life <= 0.0
                            || start < 0.0
                            || end < start
                            || factor <= 0.0
                            || end > 1_000_000.0
                        {
                            return Err("#NUM!".into());
                        }
                        // Depreciation accumulated over [0, t],
                        // prorating a fractional final period;
                        // VDB is the difference of two such.
                        let accumulated = |t: f64| -> f64 {
                            let mut book = cost;
                            let mut total = 0.0;
                            let mut period = 1.0f64;
                            while period <= t.ceil() && period <= life.ceil() {
                                let frac = (t - (period - 1.0)).clamp(0.0, 1.0);
                                if frac <= 0.0 {
                                    break;
                                }
                                let declining = book * factor / life;
                                let straight = if period <= life {
                                    (book - salvage).max(0.0) / (life - period + 1.0)
                                } else {
                                    0.0
                                };
                                let full = if no_switch {
                                    declining
                                } else {
                                    declining.max(straight)
                                };
                                let amount = (full * frac).min((book - salvage).max(0.0));
                                book -= amount;
                                total += amount;
                                if book <= salvage {
                                    break;
                                }
                                period += 1.0;
                            }
                            total
                        };
                        finite(accumulated(end) - accumulated(start))
                    }
                }
            }
            "IPMT" | "PPMT" | "CUMIPMT" | "CUMPRINC" => {
                // IPMT/PPMT(rate, per, nper, pv[, fv[, type]])
                // split one payment; CUMIPMT/CUMPRINC(rate,
                // nper, pv, start, end, type) sum the split
                // over a period range. Same sign/type
                // conventions as PMT. Bool type coerces.
                let ns = nums_coerce_bool(&values)?;
                let cumulative = name.starts_with("CUM");
                if ns.len() < if cumulative { 6 } else { 4 }
                    || ns.len() > if cumulative { 6 } else { 6 }
                {
                    return Err("#VALUE!".into());
                }
                let (rate, nper, pv) = if cumulative {
                    (ns[0], ns[1].trunc(), ns[2])
                } else {
                    (ns[0], ns[2].trunc(), ns[3])
                };
                if rate <= -1.0 || nper < 1.0 || nper > 1_000_000.0 {
                    return Err("#NUM!".into());
                }
                if cumulative && (rate <= 0.0 || pv <= 0.0) {
                    return Err("#NUM!".into());
                }
                let (fv, ty) = if cumulative {
                    (0.0, ns[5])
                } else {
                    (
                        ns.get(4).copied().unwrap_or(0.0),
                        ns.get(5).copied().unwrap_or(0.0),
                    )
                };
                let due = ty != 0.0;
                let growth = (1.0 + rate).powf(nper);
                let annuity = if rate == 0.0 {
                    nper
                } else {
                    (growth - 1.0) / rate * if due { 1.0 + rate } else { 1.0 }
                };
                if annuity == 0.0 {
                    return Err("#DIV/0!".into());
                }
                let pmt = -(pv * growth + fv) / annuity;
                // Balance after k payments (k from 0).
                let balance = |k: f64| -> f64 {
                    if rate == 0.0 {
                        pv + pmt * k
                    } else if due {
                        // Payments at the start of periods
                        // 1..=k; balance just after the k-th.
                        if k == 0.0 {
                            pv
                        } else {
                            pv * (1.0 + rate).powf(k - 1.0)
                                + pmt * ((1.0 + rate).powf(k) - 1.0) / rate
                        }
                    } else {
                        pv * (1.0 + rate).powf(k) + pmt * ((1.0 + rate).powf(k) - 1.0) / rate
                    }
                };
                let interest = |per: f64| -> f64 {
                    if rate == 0.0 || (due && per == 1.0) {
                        0.0
                    } else {
                        -balance(per - 1.0) * rate
                    }
                };
                let (start, end) = if cumulative {
                    (ns[3].trunc(), ns[4].trunc())
                } else {
                    (ns[1].trunc(), ns[1].trunc())
                };
                if start < 1.0 || end < start || end > nper {
                    return Err("#NUM!".into());
                }
                let mut total = 0.0;
                let mut per = start;
                while per <= end {
                    let ipmt = interest(per);
                    total += if name == "IPMT" || name == "CUMIPMT" {
                        ipmt
                    } else {
                        pmt - ipmt
                    };
                    per += 1.0;
                }
                if total.is_finite() {
                    Ok(CellValue::Number(total))
                } else {
                    Err("#NUM!".into())
                }
            }
            "EFFECT" | "NOMINAL" => {
                // EFFECT(nominal, npery) effective annual rate;
                // NOMINAL(effect, npery) its inverse. npery
                // truncates; non-positive inputs are #NUM!.
                let ns = nums(&values)?;
                if ns.len() != 2 {
                    return Err("#VALUE!".into());
                }
                let npery = ns[1].trunc();
                if ns[0] <= 0.0 || npery < 1.0 {
                    return Err("#NUM!".into());
                }
                let v = if name == "EFFECT" {
                    (1.0 + ns[0] / npery).powf(npery) - 1.0
                } else {
                    npery * ((1.0 + ns[0]).powf(1.0 / npery) - 1.0)
                };
                if v.is_finite() {
                    Ok(CellValue::Number(v))
                } else {
                    Err("#NUM!".into())
                }
            }
            "DOLLARDE" | "DOLLARFR" => {
                // Fractional-dollar conversions: DOLLARDE(1.02,
                // 16) = 1.125 (2/16), DOLLARFR(1.125, 16) =
                // 1.02. The fraction's digit count sets the
                // decimal scale, as in Excel.
                let ns = nums(&values)?;
                if ns.len() != 2 {
                    return Err("#VALUE!".into());
                }
                let fraction = ns[1].trunc();
                if fraction == 0.0 {
                    return Err("#DIV/0!".into());
                }
                if fraction < 0.0 {
                    return Err("#NUM!".into());
                }
                let digits = format!("{}", fraction as i64).len() as i32;
                let scale = 10f64.powi(digits);
                let whole = ns[0].trunc();
                let part = ns[0] - whole;
                let v = if name == "DOLLARDE" {
                    whole + part * scale / fraction
                } else {
                    whole + part * fraction / scale
                };
                if v.is_finite() {
                    Ok(CellValue::Number(v))
                } else {
                    Err("#NUM!".into())
                }
            }
            "COUNTBLANK" => Ok(CellValue::Number(
                values
                    .iter()
                    .filter(|v| matches!(v, CellValue::Empty) || v.display().is_empty())
                    .count() as f64,
            )),
            "PROPER" => {
                let s = text_of(values.first().ok_or("#VALUE!".to_string())?)?;
                let mut out = String::with_capacity(s.len());
                let mut word_start = true;
                for c in s.chars() {
                    if c.is_alphabetic() {
                        if word_start {
                            out.extend(c.to_uppercase());
                        } else {
                            out.extend(c.to_lowercase());
                        }
                        word_start = false;
                    } else {
                        out.push(c);
                        word_start = true;
                    }
                }
                Ok(CellValue::Text(out))
            }
            "SUBSTITUTE" => {
                // SUBSTITUTE(text, old, new[, instance]): empty
                // old leaves text unchanged; instance picks one
                // occurrence (1-based), absent instance replaces
                // all. Result capped like TEXTJOIN.
                let s = text_of(values.first().ok_or("#VALUE!".to_string())?)?;
                let old = text_of(values.get(1).ok_or("#VALUE!".to_string())?)?;
                let new = text_of(values.get(2).ok_or("#VALUE!".to_string())?)?;
                if old.is_empty() {
                    return Ok(CellValue::Text(s));
                }
                // Cap before building: a hostile substitution
                // (20k matches x a 32k replacement) must refuse
                // by name, not allocate the expansion first.
                let occurrences = s.matches(&old).count() as i64;
                let delta = new.chars().count() as i64 - old.chars().count() as i64;
                let replaced = match values.get(3) {
                    None => occurrences,
                    Some(v) => {
                        let inst = v.as_number()? as i64;
                        if inst >= 1 && inst <= occurrences {
                            1
                        } else {
                            0
                        }
                    }
                };
                if s.chars().count() as i64 + replaced * delta > 32_767 {
                    return Err("#VALUE!".into());
                }
                let out = match values.get(3) {
                    None => s.replace(&old, &new),
                    Some(v) => {
                        let inst = v.as_number()? as i64;
                        if inst < 1 {
                            return Err("#VALUE!".into());
                        }
                        let mut seen = 0i64;
                        let mut out = String::new();
                        let mut rest = s.as_str();
                        while let Some(pos) = rest.find(&old) {
                            seen += 1;
                            out.push_str(&rest[..pos]);
                            out.push_str(if seen == inst { &new } else { &old });
                            rest = &rest[pos + old.len()..];
                            if seen == inst {
                                break;
                            }
                        }
                        out.push_str(rest);
                        out
                    }
                };
                if out.chars().count() > 32_767 {
                    return Err("#VALUE!".into());
                }
                Ok(CellValue::Text(out))
            }
            "REPLACE" => {
                // REPLACE(old, start, num_chars, new): 1-based
                // scalar indexing like MID; start/count
                // truncate, start below 1 or a negative count
                // is #VALUE!, a start past the end appends.
                if values.len() < 4 {
                    return Err("#VALUE!".into());
                }
                let s = text_of(&values[0])?;
                let start = values[1].as_number()?.trunc();
                let n = values[2].as_number()?.trunc();
                let new = text_of(&values[3])?;
                if start < 1.0 || n < 0.0 {
                    return Err("#VALUE!".into());
                }
                let chars: Vec<char> = s.chars().collect();
                let from = (start as usize - 1).min(chars.len());
                let to = from.saturating_add(n as usize).min(chars.len());
                let out_len = chars.len() - (to - from) + new.chars().count();
                if out_len > 32_767 {
                    return Err("#VALUE!".into());
                }
                let mut out: String = chars[..from].iter().collect();
                out.push_str(&new);
                out.extend(&chars[to..]);
                Ok(CellValue::Text(out))
            }
            "REPT" => {
                let s = text_of(values.first().ok_or("#VALUE!".to_string())?)?;
                let n = values.get(1).ok_or("#VALUE!".to_string())?.as_number()?;
                if n < 0.0 {
                    return Err("#VALUE!".into());
                }
                let n = n.trunc() as usize;
                if s.chars().count().saturating_mul(n) > 32_767 {
                    return Err("#VALUE!".into());
                }
                Ok(CellValue::Text(s.repeat(n)))
            }
            "EXACT" => {
                let a = text_of(values.first().ok_or("#VALUE!".to_string())?)?;
                let b = text_of(values.get(1).ok_or("#VALUE!".to_string())?)?;
                Ok(CellValue::Bool(a == b))
            }
            "FIND" | "SEARCH" => {
                // FIND is case-sensitive and literal; SEARCH is
                // case-insensitive and honours * ? wildcards
                // (~ escapes). Optional start position is
                // 1-based in characters. Not found is #VALUE!.
                let needle = text_of(values.first().ok_or("#VALUE!".to_string())?)?;
                let hay = text_of(values.get(1).ok_or("#VALUE!".to_string())?)?;
                let start = values
                    .get(2)
                    .map(|v| v.as_number())
                    .transpose()?
                    .unwrap_or(1.0)
                    .trunc();
                let hay_chars: Vec<char> = hay.chars().collect();
                // Excel: start below 1, or past the end of the
                // text, is #VALUE! (an empty text still allows
                // start 1, so SEARCH("*","") is 1).
                if start < 1.0 || start as usize > hay_chars.len().max(1) {
                    return Err("#VALUE!".into());
                }
                let from = start as usize - 1;
                if needle.is_empty() {
                    return Ok(CellValue::Number(start));
                }
                let found = if name == "FIND" {
                    let tail: String = hay_chars[from..].iter().collect();
                    tail.find(&needle)
                        .map(|byte| from + tail[..byte].chars().count())
                } else {
                    (from..=hay_chars.len()).find(|&i| {
                        let tail: String = hay_chars[i..].iter().collect();
                        wildcard_prefix_match(&needle, &tail)
                    })
                };
                match found {
                    Some(i) => Ok(CellValue::Number(i as f64 + 1.0)),
                    None => Err("#VALUE!".into()),
                }
            }
            "CHAR" => {
                let n = one_num(&values)?.trunc();
                if !(1.0..=255.0).contains(&n) {
                    return Err("#VALUE!".into());
                }
                // Excel CHAR is the ANSI set; 128..=255 map to
                // Latin-1 code points here (documented limit).
                match char::from_u32(n as u32) {
                    Some(c) => Ok(CellValue::Text(c.to_string())),
                    None => Err("#VALUE!".into()),
                }
            }
            "CODE" => {
                let s = text_of(values.first().ok_or("#VALUE!".to_string())?)?;
                match s.chars().next() {
                    Some(c) => Ok(CellValue::Number(c as u32 as f64)),
                    None => Err("#VALUE!".into()),
                }
            }
            "UNICHAR" => {
                // UNICHAR(number): Unicode scalar value;
                // surrogates and out-of-range are #VALUE!.
                let n = one_num(&values)?.trunc();
                if !(1.0..=1_114_111.0).contains(&n) {
                    return Err("#VALUE!".into());
                }
                match char::from_u32(n as u32) {
                    Some(c) => Ok(CellValue::Text(c.to_string())),
                    None => Err("#VALUE!".into()),
                }
            }
            "UNICODE" => {
                let s = text_of(values.first().ok_or("#VALUE!".to_string())?)?;
                match s.chars().next() {
                    Some(c) => Ok(CellValue::Number(c as u32 as f64)),
                    None => Err("#VALUE!".into()),
                }
            }
            "VALUE" => {
                // VALUE(text): Excel recognises number,
                // currency ($), percent, accounting
                // parentheses, date and time text; anything
                // else is #VALUE!. A boolean argument is
                // #VALUE! too, not 1.
                let first = values.first().ok_or("#VALUE!".to_string())?;
                if matches!(first, CellValue::Bool(_)) {
                    return Err("#VALUE!".into());
                }
                let s = text_of(first)?;
                let raw = s.trim();
                if let Some(serial) = parse_datevalue(raw) {
                    // A date with a time part keeps both.
                    let frac = raw
                        .match_indices(' ')
                        .find_map(|(i, _)| parse_timevalue(&raw[i + 1..]))
                        .unwrap_or(0.0);
                    return Ok(CellValue::Number(serial as f64 + frac));
                }
                if let Some(frac) = parse_timevalue(raw) {
                    return Ok(CellValue::Number(frac));
                }
                let t = raw.replace(',', "");
                let (t, neg) = if t.starts_with('(') && t.ends_with(')') && t.len() > 2 {
                    (t[1..t.len() - 1].trim().to_string(), true)
                } else {
                    (t, false)
                };
                let (t, pct) = match t.strip_suffix('%') {
                    Some(u) => (u.trim().to_string(), true),
                    None => (t, false),
                };
                // Currency: -$1,234 / $-1,234 / $1,234.
                let (t, neg) = {
                    let t = t.trim();
                    let (t, sign_neg) = match t.strip_prefix('-') {
                        Some(u) => (u.trim(), true),
                        None => (t.strip_prefix('+').unwrap_or(t).trim(), false),
                    };
                    let t = t.strip_prefix('$').unwrap_or(t).trim();
                    let (t, inner_neg) = match t.strip_prefix('-') {
                        Some(u) => (u.trim(), true),
                        None => (t, false),
                    };
                    (t.to_string(), neg || sign_neg || inner_neg)
                };
                match t.parse::<f64>() {
                    Ok(n) if n.is_finite() => Ok(CellValue::Number(
                        (if neg { -n.abs() } else { n }) / if pct { 100.0 } else { 1.0 },
                    )),
                    _ => Err("#VALUE!".into()),
                }
            }
            "DATE" => {
                // DATE(year, month, day) -> Excel 1900-system
                // serial, with Excel overflow normalisation
                // (month 13 rolls the year, day 0 is the last
                // day of the previous month, years 0..=1899 add
                // 1900). Includes the fictitious 1900-02-29 at
                // serial 60 so files round-trip.
                if values.len() < 3 {
                    return Err("#VALUE!".into());
                }
                let y = values[0].as_number()?.trunc() as i64;
                let m = values[1].as_number()?.trunc() as i64;
                let d = values[2].as_number()?.trunc() as i64;
                match excel_date_serial(y, m, d) {
                    Some(serial) => Ok(CellValue::Number(serial as f64)),
                    None => Err("#NUM!".into()),
                }
            }
            "YEAR" | "MONTH" | "DAY" | "WEEKDAY" => {
                let serial = one_num(&values)?;
                if !serial.is_finite() || serial < 0.0 {
                    return Err("#NUM!".into());
                }
                let (y, m, d) = excel_serial_ymd(serial.floor() as i64);
                Ok(CellValue::Number(match name {
                    "YEAR" => y as f64,
                    "MONTH" => m as f64,
                    "DAY" => d as f64,
                    _ => {
                        // WEEKDAY(serial[, type]): type 1 (default)
                        // Sunday=1..Saturday=7; type 2 Monday=1..
                        // Sunday=7; type 3 Monday=0..Sunday=6.
                        let ty = values
                            .get(1)
                            .map(|v| v.as_number())
                            .transpose()?
                            .unwrap_or(1.0)
                            .trunc() as i64;
                        // Excel weekday is serial arithmetic:
                        // (serial-1)%7+1 with Sunday=1. Dates
                        // before 1900-03-01 are off by one in
                        // Excel itself (the fictitious leap day);
                        // matching Excel keeps files consistent.
                        let dow_sun1 = ((serial.floor() as i64 - 1) % 7) + 1;
                        match ty {
                            1 => dow_sun1 as f64,
                            2 => ((dow_sun1 + 5) % 7 + 1) as f64,
                            3 => ((dow_sun1 + 5) % 7) as f64,
                            _ => return Err("#NUM!".into()),
                        }
                    }
                }))
            }

            // ---- Leap-4 date/time/workday family ----
            // All on Excel 1900 serials (see DATE above). Time
            // fractions are preserved where Excel preserves them
            // (EDATE/EOMONTH/WORKDAY); NOW/TODAY are deliberately
            // absent: the model has no clock, and a fake one
            // would be worse than #NAME?.
            "TIME" => {
                if values.len() < 3 {
                    return Err("#VALUE!".into());
                }
                let h = values[0].as_number()?.trunc();
                let m = values[1].as_number()?.trunc();
                let sec = values[2].as_number()?.trunc();
                let total = h * 3600.0 + m * 60.0 + sec;
                if !total.is_finite() || total < 0.0 {
                    return Err("#NUM!".into());
                }
                Ok(CellValue::Number((total % 86_400.0) / 86_400.0))
            }
            "HOUR" | "MINUTE" | "SECOND" => {
                let serial = one_num(&values)?;
                if !serial.is_finite() || serial < 0.0 {
                    return Err("#NUM!".into());
                }
                // Round to the nearest second first so binary
                // fractions like 0.9999999 do not read 59:59.
                let secs = ((serial.fract() * 86_400.0).round() as i64) % 86_400;
                Ok(CellValue::Number(match name {
                    "HOUR" => (secs / 3600) as f64,
                    "MINUTE" => ((secs % 3600) / 60) as f64,
                    _ => (secs % 60) as f64,
                }))
            }
            "EDATE" | "EOMONTH" => {
                if values.len() < 2 {
                    return Err("#VALUE!".into());
                }
                let start = serial_of(&values[0])?;
                let months = values[1].as_number()?.trunc() as i64;
                match add_months_serial(start, months, name == "EOMONTH") {
                    Some(serial) => Ok(CellValue::Number(serial)),
                    None => Err("#NUM!".into()),
                }
            }
            "DAYS" => {
                if values.len() < 2 {
                    return Err("#VALUE!".into());
                }
                let end = values[0].as_number()?;
                let start = values[1].as_number()?;
                Ok(CellValue::Number(end.trunc() - start.trunc()))
            }
            "NETWORKDAYS" | "NETWORKDAYS.INTL" => {
                if values.len() < 2 {
                    return Err("#VALUE!".into());
                }
                let start = values[0].as_number()?.floor() as i64;
                let end = values[1].as_number()?.floor() as i64;
                let (weekend, holidays) = if name.ends_with("INTL") {
                    let spec = values.get(2).cloned().unwrap_or(CellValue::Number(1.0));
                    (
                        weekend_mask(&spec)?,
                        holiday_serials(&values[3.min(values.len())..])?,
                    )
                } else {
                    (
                        weekend_mask(&CellValue::Number(1.0))?,
                        holiday_serials(&values[2..])?,
                    )
                };
                match networkdays(start, end, weekend, &holidays) {
                    Some(n) => Ok(CellValue::Number(n as f64)),
                    None => Err("#NUM!".into()),
                }
            }
            "WORKDAY" | "WORKDAY.INTL" => {
                if values.len() < 2 {
                    return Err("#VALUE!".into());
                }
                let start = values[0].as_number()?;
                let days = values[1].as_number()?.trunc() as i64;
                let (weekend, holidays) = if name.ends_with("INTL") {
                    let spec = values.get(2).cloned().unwrap_or(CellValue::Number(1.0));
                    (
                        weekend_mask(&spec)?,
                        holiday_serials(&values[3.min(values.len())..])?,
                    )
                } else {
                    (
                        weekend_mask(&CellValue::Number(1.0))?,
                        holiday_serials(&values[2..])?,
                    )
                };
                match workday(start, days, weekend, &holidays) {
                    Some(serial) => Ok(CellValue::Number(serial)),
                    None => Err("#NUM!".into()),
                }
            }
            "WEEKNUM" => {
                let serial = one_num(&values)?;
                let ty = values
                    .get(1)
                    .map(|v| v.as_number())
                    .transpose()?
                    .unwrap_or(1.0)
                    .trunc() as i64;
                match weeknum(serial, ty) {
                    Some(n) => Ok(CellValue::Number(n as f64)),
                    None => Err("#NUM!".into()),
                }
            }
            "ISOWEEKNUM" => {
                let serial = one_num(&values)?;
                match weeknum(serial, 21) {
                    Some(n) => Ok(CellValue::Number(n as f64)),
                    None => Err("#NUM!".into()),
                }
            }
            "DATEDIF" => {
                if values.len() < 3 {
                    return Err("#VALUE!".into());
                }
                let start = serial_of(&values[0])?;
                let end = serial_of(&values[1])?;
                let unit = text_of(&values[2])?.to_ascii_uppercase();
                match datedif(start, end, &unit) {
                    Some(n) => Ok(CellValue::Number(n as f64)),
                    None => Err("#NUM!".into()),
                }
            }
            "DATEVALUE" => {
                let text = text_of(values.first().ok_or("#VALUE!".to_string())?)?;
                match parse_datevalue(&text) {
                    Some(serial) => Ok(CellValue::Number(serial as f64)),
                    None => Err("#VALUE!".into()),
                }
            }
            "TIMEVALUE" => {
                let text = text_of(values.first().ok_or("#VALUE!".to_string())?)?;
                match parse_timevalue(&text) {
                    Some(frac) => Ok(CellValue::Number(frac)),
                    None => Err("#VALUE!".into()),
                }
            }
            // --- Math / trig family (Leap: BOS refill) ---
            // Domain errors are #NUM! and non-finite results
            // are #NUM!, never an infinity leaking into a cell.
            "SIN" | "COS" | "TAN" | "ASIN" | "ACOS" | "ATAN" | "SINH" | "COSH" | "TANH"
            | "ASINH" | "ACOSH" | "ATANH" | "EXP" | "LN" | "LOG10" | "SQRTPI" | "DEGREES"
            | "RADIANS" | "EVEN" | "ODD" => {
                if values.len() != 1 {
                    return Err("#VALUE!".into());
                }
                let n = one_num(&values)?;
                let domain_ok = match name {
                    "ASIN" | "ACOS" => (-1.0..=1.0).contains(&n),
                    "ACOSH" => n >= 1.0,
                    "ATANH" => n > -1.0 && n < 1.0,
                    "LN" | "LOG10" => n > 0.0,
                    "SQRTPI" => n >= 0.0,
                    _ => true,
                };
                if !domain_ok {
                    return Err("#NUM!".into());
                }
                let r = match name {
                    "SIN" => n.sin(),
                    "COS" => n.cos(),
                    "TAN" => n.tan(),
                    "ASIN" => n.asin(),
                    "ACOS" => n.acos(),
                    "ATAN" => n.atan(),
                    "SINH" => n.sinh(),
                    "COSH" => n.cosh(),
                    "TANH" => n.tanh(),
                    "ASINH" => n.asinh(),
                    "ACOSH" => n.acosh(),
                    "ATANH" => n.atanh(),
                    "EXP" => n.exp(),
                    "LN" => n.ln(),
                    "LOG10" => n.log10(),
                    "SQRTPI" => (n * std::f64::consts::PI).sqrt(),
                    "DEGREES" => n * 180.0 / std::f64::consts::PI,
                    "RADIANS" => n * std::f64::consts::PI / 180.0,
                    // EVEN/ODD round away from zero to the next
                    // even/odd integer; EVEN(0)=0, ODD(0)=1.
                    "EVEN" => {
                        let a = n.abs().ceil();
                        let a = if (a as i64) % 2 == 0 { a } else { a + 1.0 };
                        if n < 0.0 {
                            -a
                        } else {
                            a
                        }
                    }
                    _ => {
                        let a = n.abs().ceil();
                        let a = if (a as i64) % 2 == 1 { a } else { a + 1.0 };
                        if n < 0.0 {
                            -a
                        } else {
                            a
                        }
                    }
                };
                if r.is_finite() {
                    Ok(CellValue::Number(r))
                } else {
                    Err("#NUM!".into())
                }
            }
            "ATAN2" => {
                // Excel ATAN2(x_num, y_num) — note the order.
                if values.len() != 2 {
                    return Err("#VALUE!".into());
                }
                let x = values[0].as_number()?;
                let y = values[1].as_number()?;
                if x == 0.0 && y == 0.0 {
                    Err("#DIV/0!".into())
                } else {
                    Ok(CellValue::Number(y.atan2(x)))
                }
            }
            "LOG" => {
                if values.is_empty() || values.len() > 2 {
                    return Err("#VALUE!".into());
                }
                let n = one_num(&values)?;
                let base = match values.get(1) {
                    Some(v) => v.as_number()?,
                    None => 10.0,
                };
                if n <= 0.0 || base <= 0.0 || base == 1.0 {
                    Err("#NUM!".into())
                } else {
                    Ok(CellValue::Number(n.log(base)))
                }
            }
            "MROUND" => {
                if values.len() != 2 {
                    return Err("#VALUE!".into());
                }
                let n = values[0].as_number()?;
                let m = values[1].as_number()?;
                if m == 0.0 {
                    Ok(CellValue::Number(0.0))
                } else if (n < 0.0) != (m < 0.0) && n != 0.0 {
                    Err("#NUM!".into())
                } else {
                    Ok(CellValue::Number((n / m).round() * m))
                }
            }
            "QUOTIENT" => {
                if values.len() != 2 {
                    return Err("#VALUE!".into());
                }
                let a = values[0].as_number()?;
                let b = values[1].as_number()?;
                if b == 0.0 {
                    Err("#DIV/0!".into())
                } else {
                    Ok(CellValue::Number((a / b).trunc()))
                }
            }
            "CEILING.MATH" | "FLOOR.MATH" => {
                // (number[, significance[, mode]]): significance
                // defaults to 1 and its sign is ignored; mode
                // only flips negative-number direction.
                if values.is_empty() || values.len() > 3 {
                    return Err("#VALUE!".into());
                }
                let n = one_num(&values)?;
                let sig = match values.get(1) {
                    Some(v) => v.as_number()?.abs(),
                    None => 1.0,
                };
                let mode = match values.get(2) {
                    Some(v) => v.as_number()? != 0.0,
                    None => false,
                };
                if sig == 0.0 {
                    return Ok(CellValue::Number(0.0));
                }
                let q = n / sig;
                let r = if name == "CEILING.MATH" {
                    if n < 0.0 && mode {
                        q.floor()
                    } else {
                        q.ceil()
                    }
                } else if n < 0.0 && mode {
                    q.ceil()
                } else {
                    q.floor()
                };
                Ok(CellValue::Number(r * sig))
            }
            "XOR" => {
                if values.is_empty() {
                    return Err("#VALUE!".into());
                }
                let mut acc = false;
                for v in &values {
                    acc ^= v.truthy()?;
                }
                Ok(CellValue::Bool(acc))
            }
            "TRUE" => {
                if values.is_empty() {
                    Ok(CellValue::Bool(true))
                } else {
                    Err("#VALUE!".into())
                }
            }
            "FALSE" => {
                if values.is_empty() {
                    Ok(CellValue::Bool(false))
                } else {
                    Err("#VALUE!".into())
                }
            }
            "NA" => {
                if values.is_empty() {
                    Err("#N/A".into())
                } else {
                    Err("#VALUE!".into())
                }
            }
            // --- Text / information family ---
            "CONCATENATE" => {
                if values.is_empty() || values.len() > 255 {
                    return Err("#VALUE!".into());
                }
                let mut s = String::new();
                for v in &values {
                    s.push_str(&text_of(v)?);
                    if s.chars().count() > 32_767 {
                        return Err("#VALUE!".into());
                    }
                }
                Ok(CellValue::Text(s))
            }
            "TEXT" => {
                // TEXT(value, format): documented subset in
                // `text_format_value` (numeric sections,
                // percent/currency/thousands, ISO-style date
                // and time codes, quoted literals). An
                // unrecognised format is returned as-is for
                // text values and #VALUE! for numbers rather
                // than a silently wrong rendering.
                if values.len() != 2 {
                    return Err("#VALUE!".into());
                }
                let fmt = text_of(&values[1])?;
                match &values[0] {
                    CellValue::Error(e) => Err(e.clone()),
                    CellValue::Text(s) => Ok(CellValue::Text(s.clone())),
                    CellValue::Bool(b) => {
                        Ok(CellValue::Text(if *b { "TRUE" } else { "FALSE" }.into()))
                    }
                    v => {
                        let n = v.as_number()?;
                        match text_format_value(n, &fmt) {
                            Some(s) => Ok(CellValue::Text(s)),
                            None => Err("#VALUE!".into()),
                        }
                    }
                }
            }
            "FIXED" => {
                // FIXED(number[, decimals[, no_commas]])
                if values.is_empty() || values.len() > 3 {
                    return Err("#VALUE!".into());
                }
                let n = one_num(&values)?;
                let decimals = match values.get(1) {
                    Some(v) => v.as_number()? as i32,
                    None => 2,
                };
                if !(-30..=30).contains(&decimals) {
                    return Err("#VALUE!".into());
                }
                let no_commas = match values.get(2) {
                    Some(v) => v.truthy()?,
                    None => false,
                };
                let f = 10f64.powi(decimals);
                let rounded = (n * f).round() / f;
                Ok(CellValue::Text(fixed_text(rounded, decimals, !no_commas)))
            }
            "DOLLAR" => {
                if values.is_empty() || values.len() > 2 {
                    return Err("#VALUE!".into());
                }
                let n = one_num(&values)?;
                let decimals = match values.get(1) {
                    Some(v) => v.as_number()? as i32,
                    None => 2,
                };
                if !(-30..=30).contains(&decimals) {
                    return Err("#VALUE!".into());
                }
                let f = 10f64.powi(decimals);
                let rounded = (n * f).round() / f;
                let body = fixed_text(rounded.abs(), decimals, true);
                Ok(CellValue::Text(if rounded < 0.0 {
                    format!("(${body})")
                } else {
                    format!("${body}")
                }))
            }
            "T" => {
                if values.len() != 1 {
                    return Err("#VALUE!".into());
                }
                match &values[0] {
                    CellValue::Text(s) => Ok(CellValue::Text(s.clone())),
                    CellValue::Error(e) => Err(e.clone()),
                    _ => Ok(CellValue::Text(String::new())),
                }
            }
            "N" => {
                if values.len() != 1 {
                    return Err("#VALUE!".into());
                }
                match &values[0] {
                    CellValue::Number(n) => Ok(CellValue::Number(*n)),
                    CellValue::Bool(b) => Ok(CellValue::Number(if *b { 1.0 } else { 0.0 })),
                    CellValue::Error(e) => Err(e.clone()),
                    _ => Ok(CellValue::Number(0.0)),
                }
            }
            "TYPE" => {
                // 1 number, 2 text, 4 logical, 16 error,
                // 64 array (no array values here). Empty is 1
                // in Excel (it reads as 0 in numeric context).
                if values.len() != 1 {
                    return Err("#VALUE!".into());
                }
                Ok(CellValue::Number(match &values[0] {
                    CellValue::Number(_) | CellValue::Empty => 1.0,
                    CellValue::Text(_) => 2.0,
                    CellValue::Bool(_) => 4.0,
                    CellValue::Error(_) => 16.0,
                }))
            }
            "ISNONTEXT" => {
                if values.len() != 1 {
                    return Err("#VALUE!".into());
                }
                Ok(CellValue::Bool(!matches!(values[0], CellValue::Text(_))))
            }
            "CLEAN" => {
                if values.len() != 1 {
                    return Err("#VALUE!".into());
                }
                let s = text_of(&values[0])?;
                Ok(CellValue::Text(
                    s.chars().filter(|c| !c.is_control()).collect(),
                ))
            }
            "ADDRESS" => {
                // ADDRESS(row, col[, abs_num[, a1[, sheet]]]):
                // abs 1 $A$1, 2 A$1, 3 $A1, 4 A1. R1C1 form
                // (a1=FALSE) is supported; sheet name is
                // quoted when it needs it.
                if values.len() < 2 || values.len() > 5 {
                    return Err("#VALUE!".into());
                }
                let row = values[0].as_number()? as i64;
                let col = values[1].as_number()? as i64;
                if row < 1 || col < 1 || row > 1_048_576 || col > 16_384 {
                    return Err("#VALUE!".into());
                }
                let abs = match values.get(2) {
                    Some(v) => v.as_number()? as i64,
                    None => 1,
                };
                if !(1..=4).contains(&abs) {
                    return Err("#VALUE!".into());
                }
                let a1 = match values.get(3) {
                    Some(v) => v.truthy()?,
                    None => true,
                };
                let mut out = String::new();
                if let Some(v) = values.get(4) {
                    let sheet = text_of(v)?;
                    if sheet.is_empty() {
                        return Err("#VALUE!".into());
                    }
                    if sheet.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                        out.push_str(&sheet);
                    } else {
                        out.push('\'');
                        out.push_str(&sheet.replace('\'', "''"));
                        out.push('\'');
                    }
                    out.push('!');
                }
                if a1 {
                    if abs == 1 || abs == 3 {
                        out.push('$');
                    }
                    out.push_str(&CellAddr::col_letters(col as u32 - 1));
                    if abs == 1 || abs == 2 {
                        out.push('$');
                    }
                    out.push_str(&row.to_string());
                } else if abs == 1 {
                    out.push_str(&format!("R{row}C{col}"));
                } else {
                    // Bracket-relative R1C1 forms are relative
                    // to a host cell this evaluator does not
                    // carry: honest #VALUE!, not a guess.
                    return Err("#VALUE!".into());
                }
                Ok(CellValue::Text(out))
            }
            "PI" => Ok(CellValue::Number(std::f64::consts::PI)),
            _ => Err("#NAME?".into()),
        }
    }

    /// Formula dependency names for a cell (formula-bar / audit).
    pub fn precedents(&self, addr: CellAddr) -> Vec<String> {
        let Some(cell) = self.cells.get(&addr) else {
            return Vec::new();
        };
        if !cell.is_formula() {
            return Vec::new();
        }
        match parse_formula(&cell.input[1..]) {
            Ok(expr) => {
                let mut out = Vec::new();
                dependencies(&expr, &self.names, &mut out);
                out.sort();
                out.dedup();
                out.iter().map(|a| a.name()).collect()
            }
            Err(_) => Vec::new(),
        }
    }

    // ---------- IO ----------
    pub fn to_csv(&self) -> String {
        let Some((max_col, max_row)) = self.used_range() else {
            return String::new();
        };
        let mut out = String::new();
        for row in 0..=max_row {
            let mut fields = Vec::new();
            for col in 0..=max_col {
                let v = self.display(CellAddr::new(col, row));
                fields.push(csv_field(&v));
            }
            out.push_str(&fields.join(","));
            out.push('\n');
        }
        out
    }
    pub fn from_csv(name: impl Into<String>, csv: &str) -> Self {
        let mut sheet = Self::new(name);
        for (r, row) in parse_csv(csv).into_iter().enumerate() {
            for (c, field) in row.into_iter().enumerate() {
                if !field.is_empty() {
                    sheet.cells.insert(
                        CellAddr::new(c as u32, r as u32),
                        Cell {
                            input: field,
                            format: CellFormat::default(),
                        },
                    );
                }
            }
        }
        sheet.recalc();
        sheet.dirty = false;
        sheet
    }
    pub fn to_own_format(&self) -> String {
        let mut out = format!("CRABSHEET 2\nname|{}\n", esc(&self.name));
        for (addr, cell) in &self.cells {
            let f = cell.format;
            out.push_str(&format!(
                "cell|{}|{}|{}|{}|{}|{}|{}|{}\n",
                addr.col,
                addr.row,
                f.bold as u8,
                f.italic as u8,
                f.fill.map(|c| format!("{c:06x}")).unwrap_or_default(),
                f.ink.map(|c| format!("{c:06x}")).unwrap_or_default(),
                f.align_right as u8,
                f.num_fmt.name(),
            ));
            out.push_str(&format!("input|{}\n", esc(&cell.input)));
        }
        for (col, w) in &self.col_widths {
            out.push_str(&format!("colw|{col}|{w:.0}\n"));
        }
        for (a, b) in &self.merges {
            out.push_str(&format!("merge|{}|{}|{}|{}\n", a.col, a.row, b.col, b.row));
        }
        if self.freeze != (0, 0) {
            out.push_str(&format!("freeze|{}|{}\n", self.freeze.0, self.freeze.1));
        }
        if let Some(f) = &self.filter {
            out.push_str(&format!(
                "filter|{}|{}|{}|{}\n",
                f.lo.col, f.lo.row, f.hi.col, f.hi.row
            ));
            for (col, column) in &f.criteria {
                out.push_str(&format!(
                    "filtercol|{col}|{}\n",
                    column.include_blanks as u8
                ));
                for v in &column.allowed {
                    out.push_str(&format!("filterval|{}\n", esc(v)));
                }
                // Emit the join flag whenever it is not the
                // reader default, even with no custom criteria
                // yet, so the column round-trips exactly.
                if column.is_custom() || !column.custom_and {
                    out.push_str(&format!("filtercustom|{}\n", column.custom_and as u8));
                    for c in &column.custom {
                        out.push_str(&format!("filtercrit|{}|{}\n", c.op.token(), esc(&c.value)));
                    }
                }
                if let Some(top) = &column.top {
                    out.push_str(&format!(
                        "filtertop|{}|{}|{}\n",
                        top.count, top.percent as u8, top.bottom as u8
                    ));
                }
                if let Some(colour) = &column.colour {
                    out.push_str(&format!(
                        "filtercolour|{}|{}\n",
                        colour
                            .colour
                            .map(|c| format!("{:06x}", c & 0xFF_FFFF))
                            .unwrap_or_else(|| "none".into()),
                        colour.font as u8
                    ));
                }
                if let Some(dynamic) = &column.dynamic {
                    out.push_str(&format!(
                        "filterdynamic|{}|{}|{}|{}\n",
                        dynamic.kind.token(),
                        dynamic
                            .reference_serial
                            .map(|r| r.to_string())
                            .unwrap_or_default(),
                        dynamic.val.map(|v| v.to_string()).unwrap_or_default(),
                        dynamic.max_val.map(|v| v.to_string()).unwrap_or_default()
                    ));
                }
            }
        }
        for named in self.names.values() {
            out.push_str(&format!(
                "defined|{}|{}|{}|{}|{}\n",
                esc(&named.name),
                named.lo.col,
                named.lo.row,
                named.hi.col,
                named.hi.row
            ));
        }
        for rule in &self.cf_rules {
            let opt_colour = |c: Option<u32>| {
                c.map(|c| format!("{:06x}", c & 0xFF_FFFF))
                    .unwrap_or_default()
            };
            let opt_bool = |b: Option<bool>| match b {
                Some(true) => "1",
                Some(false) => "0",
                None => "",
            };
            let mut line = format!(
                "cf|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                rule.lo.col,
                rule.lo.row,
                rule.hi.col,
                rule.hi.row,
                rule.stop_if_true as u8,
                opt_colour(rule.style.fill),
                opt_colour(rule.style.ink),
                opt_bool(rule.style.bold),
                opt_bool(rule.style.italic),
            );
            match &rule.kind {
                CfKind::CellIs { op, value, value2 } => {
                    line.push_str(&format!(
                        "|cellis|{}|{}|{}",
                        op.token(),
                        esc(value),
                        esc(value2.as_deref().unwrap_or_default())
                    ));
                }
                CfKind::Text { op, text } => {
                    line.push_str(&format!("|text|{}|{}", op.token(), esc(text)));
                }
                CfKind::Duplicate { unique } => {
                    line.push_str(&format!("|duplicate|{}", *unique as u8));
                }
                CfKind::Top {
                    count,
                    percent,
                    bottom,
                } => {
                    line.push_str(&format!(
                        "|top|{count}|{}|{}",
                        *percent as u8, *bottom as u8
                    ));
                }
                CfKind::AboveAverage { below, equal } => {
                    line.push_str(&format!("|average|{}|{}", *below as u8, *equal as u8));
                }
                CfKind::Formula(expr) => {
                    line.push_str(&format!("|formula|{}", esc(expr)));
                }
                CfKind::ColorScale { stops } => {
                    line.push_str("|scale");
                    for (threshold, colour) in stops {
                        line.push_str(&format!(
                            "|{}|{:06x}",
                            esc(&threshold.encode()),
                            colour & 0xFF_FFFF
                        ));
                    }
                }
                CfKind::DataBar {
                    min,
                    max,
                    colour,
                    show_value,
                } => {
                    line.push_str(&format!(
                        "|bar|{}|{}|{:06x}|{}",
                        esc(&min.encode()),
                        esc(&max.encode()),
                        colour & 0xFF_FFFF,
                        *show_value as u8
                    ));
                }
                CfKind::IconSet {
                    set,
                    thresholds,
                    reverse,
                    show_value,
                } => {
                    line.push_str(&format!(
                        "|icons|{}|{}|{}",
                        esc(set),
                        *reverse as u8,
                        *show_value as u8
                    ));
                    for threshold in thresholds {
                        line.push_str(&format!("|{}", esc(&threshold.encode())));
                    }
                }
                CfKind::TimePeriod {
                    period,
                    reference_serial,
                } => {
                    line.push_str(&format!(
                        "|time|{}|{}",
                        esc(period),
                        reference_serial.map(|r| r.to_string()).unwrap_or_default()
                    ));
                }
            }
            out.push_str(&line);
            out.push('\n');
        }
        for rule in &self.dv_rules {
            let mut line = format!(
                "dv|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                rule.lo.col,
                rule.lo.row,
                rule.hi.col,
                rule.hi.row,
                rule.allow_blank as u8,
                rule.show_dropdown as u8,
                rule.error_style.token(),
                rule.show_error as u8,
                rule.show_prompt as u8,
                esc(&rule.error_title),
                esc(&rule.error_message),
                esc(&rule.prompt_title),
                esc(&rule.prompt_message),
            );
            let cmp = |line: &mut String, name: &str, op: CfOp, f1: &str, f2: &Option<String>| {
                line.push_str(&format!(
                    "|{name}|{}|{}|{}",
                    op.token(),
                    esc(f1),
                    esc(f2.as_deref().unwrap_or_default())
                ));
            };
            match &rule.kind {
                DvKind::Whole {
                    op,
                    formula1,
                    formula2,
                } => cmp(&mut line, "whole", *op, formula1, formula2),
                DvKind::Decimal {
                    op,
                    formula1,
                    formula2,
                } => cmp(&mut line, "decimal", *op, formula1, formula2),
                DvKind::Date {
                    op,
                    formula1,
                    formula2,
                } => cmp(&mut line, "date", *op, formula1, formula2),
                DvKind::Time {
                    op,
                    formula1,
                    formula2,
                } => cmp(&mut line, "time", *op, formula1, formula2),
                DvKind::TextLength {
                    op,
                    formula1,
                    formula2,
                } => cmp(&mut line, "textLength", *op, formula1, formula2),
                DvKind::List { items } => {
                    line.push_str("|list");
                    for item in items {
                        line.push_str(&format!("|{}", esc(item)));
                    }
                }
                DvKind::ListRange { lo, hi } => {
                    line.push_str(&format!(
                        "|listrange|{}|{}|{}|{}",
                        lo.col, lo.row, hi.col, hi.row
                    ));
                }
                DvKind::Custom { formula } => {
                    line.push_str(&format!("|custom|{}", esc(formula)));
                }
            }
            out.push_str(&line);
            out.push('\n');
        }
        own_seal(out)
    }
    /// Strict `CRABSHEET 2` reader (legacy unsealed
    /// `CRABSHEET 1` still read): the grammar is exactly what
    /// [`Sheet::to_own_format`] emits. An unknown or blank
    /// record, wrong field count, non-canonical or
    /// out-of-range number, bad boolean/colour/token,
    /// duplicate name/cell/column-width/merge/defined-name/
    /// freeze/filter/filter-column, orphan input or filter
    /// record, a cell not immediately followed by its input,
    /// or a rule the model refuses (range/cap/shape) is
    /// refused whole — never defaulted to A1, dropped, or
    /// spliced into a different sheet than the file spells.
    /// (The previous reader silently defaulted bad addresses
    /// to 0, ignored unknown records, overwrote duplicate
    /// cells, accepted `NaN` column widths, and let a
    /// filter top/colour/dynamic record replace the whole
    /// column, losing its allowed values and custom criteria.)
    pub fn from_own_format(s: &str) -> Result<Self, String> {
        fn bad(what: &str) -> String {
            format!("malformed CRABSHEET sheet: {what}")
        }
        if s.len() > 64 * 1024 * 1024 {
            return Err(bad("sheet file is too large"));
        }
        if s.contains('\r') {
            return Err(bad("raw carriage return"));
        }
        let (s, _sealed) =
            own_unseal(s, "CRABSHEET 1", "CRABSHEET 2").map_err(|e| e.replace("file", "sheet"))?;
        // Canonical unsigned field bounded by `max`.
        let count = |v: &str, max: usize| own_count(v, max);
        // Excel grid bounds: columns A..XFD, rows 1..1048576
        // (stored zero-based), as freeze/import already use.
        let addr = |c: &str, r: &str| -> Option<CellAddr> {
            Some(CellAddr::new(
                count(c, 16_383)? as u32,
                count(r, 1_048_575)? as u32,
            ))
        };
        let flag = |v: &str| own_flag(v);
        let opt_flag = |v: &str| -> Option<Option<bool>> {
            match v {
                "" => Some(None),
                _ => own_flag(v).map(Some),
            }
        };
        // Canonical signed decimal (writer emits i64 Display).
        let canon_i64 = |v: &str| -> Option<i64> {
            let digits = v.strip_prefix('-').unwrap_or(v);
            own_count(digits, usize::MAX)?;
            if v == "-0" {
                return None;
            }
            v.parse().ok()
        };
        let mut lines = s.lines();
        lines.next(); // header, validated by own_unseal
        let mut sheet = Self::new("Sheet1");
        let mut seen_name = false;
        let mut pending: Option<CellAddr> = None;
        let mut pending_filter_col: Option<u32> = None;
        let mut seen_freeze = false;
        let mut seen_filter = false;
        for line in lines {
            if !own_line_ok(line) {
                return Err(bad("bad escape or raw control character"));
            }
            let f = split_fields(line);
            let record = f.first().map(|v| v.as_str()).unwrap_or("");
            if record != "input" && pending.is_some() {
                return Err(bad("cell record not followed by its input"));
            }
            match record {
                "name" => {
                    if seen_name || f.len() != 2 {
                        return Err(bad("name must be the single first record"));
                    }
                    seen_name = true;
                    sheet.name = f[1].clone();
                }
                "cell" => {
                    if !seen_name || f.len() != 9 {
                        return Err(bad("cell record"));
                    }
                    if sheet.cells.len() >= 1_000_000 {
                        return Err(bad("too many cells"));
                    }
                    let at = addr(&f[1], &f[2]).ok_or_else(|| bad("cell address"))?;
                    if sheet.cells.contains_key(&at) {
                        return Err(bad("duplicate cell record"));
                    }
                    let format = CellFormat {
                        bold: flag(&f[3]).ok_or_else(|| bad("cell bold flag"))?,
                        italic: flag(&f[4]).ok_or_else(|| bad("cell italic flag"))?,
                        fill: own_color(&f[5]).ok_or_else(|| bad("cell fill not RRGGBB"))?,
                        ink: own_color(&f[6]).ok_or_else(|| bad("cell ink not RRGGBB"))?,
                        align_right: flag(&f[7]).ok_or_else(|| bad("cell align flag"))?,
                        num_fmt: match f[8].as_str() {
                            "General" => NumFmt::General,
                            "0.00" => NumFmt::Fixed2,
                            "Percent" => NumFmt::Percent,
                            "Currency" => NumFmt::Currency,
                            "#,##0" => NumFmt::Thousands,
                            _ => return Err(bad("unknown number format")),
                        },
                    };
                    sheet.cells.insert(
                        at,
                        Cell {
                            input: String::new(),
                            format,
                        },
                    );
                    pending = Some(at);
                }
                "input" => {
                    if f.len() != 2 {
                        return Err(bad("input record"));
                    }
                    let Some(at) = pending.take() else {
                        return Err(bad("input without a cell"));
                    };
                    if let Some(cell) = sheet.cells.get_mut(&at) {
                        cell.input = f[1].clone();
                    }
                }
                "colw" => {
                    if !seen_name || f.len() != 3 {
                        return Err(bad("colw record"));
                    }
                    let col = count(&f[1], 16_383).ok_or_else(|| bad("colw column"))? as u32;
                    // Writer emits `{w:.0}`; refuse NaN/inf,
                    // negatives and absurd widths outright.
                    let width = own_decimal(&f[2], 0.0, 100_000.0)
                        .ok_or_else(|| bad("colw width not a plain decimal in range"))?
                        as f32;
                    if sheet.col_widths.insert(col, width).is_some() {
                        return Err(bad("duplicate colw record"));
                    }
                }
                "merge" => {
                    if !seen_name || f.len() != 5 {
                        return Err(bad("merge record"));
                    }
                    let a = addr(&f[1], &f[2]).ok_or_else(|| bad("merge address"))?;
                    let b = addr(&f[3], &f[4]).ok_or_else(|| bad("merge address"))?;
                    // Writer emits normalized lo..=hi only.
                    if a.col > b.col || a.row > b.row || !sheet.add_merge(a, b) {
                        return Err(bad("merge is single-cell, unnormalized or overlapping"));
                    }
                }
                "freeze" => {
                    if !seen_name || f.len() != 3 || seen_freeze {
                        return Err(bad("freeze record"));
                    }
                    seen_freeze = true;
                    let cols = count(&f[1], 16_384).ok_or_else(|| bad("freeze columns"))? as u32;
                    let rows = count(&f[2], 1_048_576).ok_or_else(|| bad("freeze rows"))? as u32;
                    if (cols, rows) == (0, 0) || !sheet.set_freeze(cols, rows) {
                        return Err(bad("freeze record the writer never emits"));
                    }
                }
                "filter" => {
                    if !seen_name || f.len() != 5 || seen_filter {
                        return Err(bad("filter record"));
                    }
                    seen_filter = true;
                    let lo = addr(&f[1], &f[2]).ok_or_else(|| bad("filter address"))?;
                    let hi = addr(&f[3], &f[4]).ok_or_else(|| bad("filter address"))?;
                    if !sheet.set_filter(AutoFilter {
                        lo,
                        hi,
                        criteria: BTreeMap::new(),
                    }) {
                        return Err(bad("filter range is empty or unnormalized"));
                    }
                }
                "filtercol" => {
                    if f.len() != 3 {
                        return Err(bad("filtercol record"));
                    }
                    let col = count(&f[1], 16_383).ok_or_else(|| bad("filtercol column"))? as u32;
                    let blanks = flag(&f[2]).ok_or_else(|| bad("filtercol blanks flag"))?;
                    let Some(filter) = &sheet.filter else {
                        return Err(bad("filtercol without a filter"));
                    };
                    if filter.criteria.contains_key(&col)
                        || !sheet.set_filter_criterion(col, Vec::new(), blanks)
                    {
                        return Err(bad("filtercol duplicate or outside the filter range"));
                    }
                    pending_filter_col = Some(col);
                }
                "filterval" | "filtercustom" | "filtercrit" | "filtertop" | "filtercolour"
                | "filterdynamic" => {
                    let Some(col) = pending_filter_col else {
                        return Err(bad("filter criterion without a filtercol"));
                    };
                    // Apply onto the existing column so allowed
                    // values, custom criteria, top, colour and
                    // dynamic facets compose instead of the
                    // later record replacing the earlier ones.
                    let column = sheet
                        .filter
                        .as_mut()
                        .and_then(|flt| flt.criteria.get_mut(&col))
                        .ok_or_else(|| bad("filter criterion column vanished"))?;
                    match record {
                        "filterval" => {
                            if f.len() != 2 {
                                return Err(bad("filterval record"));
                            }
                            if column.allowed.len() >= 10_000 {
                                return Err(bad("too many filter values"));
                            }
                            column.allowed.push(f[1].clone());
                        }
                        "filtercustom" => {
                            if f.len() != 2 || !column.custom.is_empty() {
                                return Err(bad("filtercustom record"));
                            }
                            column.custom_and =
                                flag(&f[1]).ok_or_else(|| bad("filtercustom flag"))?;
                        }
                        "filtercrit" => {
                            if f.len() != 3 {
                                return Err(bad("filtercrit record"));
                            }
                            let op = FilterOp::from_token(&f[1])
                                .filter(|op| op.token() == f[1])
                                .ok_or_else(|| bad("unknown filter operator"))?;
                            if column.custom.len() >= 8 {
                                return Err(bad("too many custom filter criteria"));
                            }
                            column.custom.push(CustomCriterion::new(op, f[2].clone()));
                        }
                        "filtertop" => {
                            if f.len() != 4 || column.top.is_some() {
                                return Err(bad("filtertop record"));
                            }
                            let n = count(&f[1], 500).ok_or_else(|| bad("filtertop count"))? as u32;
                            column.top = Some(
                                TopFilter::new(
                                    n,
                                    flag(&f[2]).ok_or_else(|| bad("filtertop percent flag"))?,
                                    flag(&f[3]).ok_or_else(|| bad("filtertop bottom flag"))?,
                                )
                                .ok_or_else(|| bad("filtertop count out of range"))?,
                            );
                        }
                        "filtercolour" => {
                            if f.len() != 3 || column.colour.is_some() {
                                return Err(bad("filtercolour record"));
                            }
                            let colour = if f[1] == "none" {
                                None
                            } else {
                                Some(
                                    own_color(&f[1])
                                        .ok_or_else(|| bad("filtercolour not RRGGBB"))?
                                        .ok_or_else(|| bad("filtercolour not RRGGBB"))?,
                                )
                            };
                            column.colour = Some(ColourFilter {
                                colour,
                                font: flag(&f[2]).ok_or_else(|| bad("filtercolour font flag"))?,
                            });
                        }
                        _ => {
                            // filterdynamic
                            if f.len() != 5 || column.dynamic.is_some() {
                                return Err(bad("filterdynamic record"));
                            }
                            let kind = DynamicFilterKind::from_token(&f[1])
                                .filter(|k| k.token() == f[1])
                                .ok_or_else(|| bad("unknown dynamic filter kind"))?;
                            let reference_serial = if f[2].is_empty() {
                                None
                            } else {
                                Some(
                                    canon_i64(&f[2])
                                        .ok_or_else(|| bad("filterdynamic reference"))?,
                                )
                            };
                            let bound = |v: &str| -> Result<Option<f64>, String> {
                                if v.is_empty() {
                                    Ok(None)
                                } else {
                                    own_decimal(v, f64::MIN, f64::MAX)
                                        .map(Some)
                                        .ok_or_else(|| bad("filterdynamic bound"))
                                }
                            };
                            let dynamic = DynamicFilter {
                                kind,
                                reference_serial,
                                val: bound(&f[3])?,
                                max_val: bound(&f[4])?,
                            };
                            // Imported-bounds dynamics have no
                            // reference; a kind needing one with
                            // neither reference nor bounds is a
                            // record the writer never emits.
                            if kind.needs_reference()
                                && reference_serial.is_none()
                                && dynamic.val.is_none()
                            {
                                return Err(bad("filterdynamic without reference or bounds"));
                            }
                            column.dynamic = Some(dynamic);
                        }
                    }
                }
                "defined" => {
                    if !seen_name || f.len() != 6 {
                        return Err(bad("defined record"));
                    }
                    let a = addr(&f[2], &f[3]).ok_or_else(|| bad("defined address"))?;
                    let b = addr(&f[4], &f[5]).ok_or_else(|| bad("defined address"))?;
                    if a.col > b.col
                        || a.row > b.row
                        || sheet.names.contains_key(&f[1].to_ascii_uppercase())
                        || !sheet.add_name(&f[1], a, b)
                    {
                        return Err(bad("defined name invalid, duplicate or unnormalized"));
                    }
                }
                "cf" => {
                    if !seen_name || f.len() < 11 {
                        return Err(bad("cf record"));
                    }
                    let lo = addr(&f[1], &f[2]).ok_or_else(|| bad("cf address"))?;
                    let hi = addr(&f[3], &f[4]).ok_or_else(|| bad("cf address"))?;
                    if lo.col > hi.col || lo.row > hi.row {
                        return Err(bad("cf range unnormalized"));
                    }
                    let style = CfStyle {
                        fill: own_color(&f[6]).ok_or_else(|| bad("cf fill not RRGGBB"))?,
                        ink: own_color(&f[7]).ok_or_else(|| bad("cf ink not RRGGBB"))?,
                        bold: opt_flag(&f[8]).ok_or_else(|| bad("cf bold flag"))?,
                        italic: opt_flag(&f[9]).ok_or_else(|| bad("cf italic flag"))?,
                    };
                    let stop_if_true = flag(&f[5]).ok_or_else(|| bad("cf stop flag"))?;
                    let kind = match f[10].as_str() {
                        "cellis" => {
                            if f.len() != 14 {
                                return Err(bad("cf cellis record"));
                            }
                            CfKind::CellIs {
                                op: CfOp::from_token(&f[11])
                                    .ok_or_else(|| bad("unknown cf operator"))?,
                                value: f[12].clone(),
                                value2: (!f[13].is_empty()).then(|| f[13].clone()),
                            }
                        }
                        "text" => {
                            if f.len() != 13 {
                                return Err(bad("cf text record"));
                            }
                            CfKind::Text {
                                op: CfTextOp::from_token(&f[11])
                                    .ok_or_else(|| bad("unknown cf text operator"))?,
                                text: f[12].clone(),
                            }
                        }
                        "duplicate" => {
                            if f.len() != 12 {
                                return Err(bad("cf duplicate record"));
                            }
                            CfKind::Duplicate {
                                unique: flag(&f[11]).ok_or_else(|| bad("cf duplicate flag"))?,
                            }
                        }
                        "top" => {
                            if f.len() != 14 {
                                return Err(bad("cf top record"));
                            }
                            CfKind::Top {
                                count: count(&f[11], u32::MAX as usize)
                                    .ok_or_else(|| bad("cf top count"))?
                                    as u32,
                                percent: flag(&f[12]).ok_or_else(|| bad("cf top percent flag"))?,
                                bottom: flag(&f[13]).ok_or_else(|| bad("cf top bottom flag"))?,
                            }
                        }
                        "average" => {
                            if f.len() != 13 {
                                return Err(bad("cf average record"));
                            }
                            CfKind::AboveAverage {
                                below: flag(&f[11]).ok_or_else(|| bad("cf average flag"))?,
                                equal: flag(&f[12]).ok_or_else(|| bad("cf average flag"))?,
                            }
                        }
                        "formula" => {
                            if f.len() != 12 || f[11].is_empty() {
                                return Err(bad("cf formula record"));
                            }
                            CfKind::Formula(f[11].clone())
                        }
                        "scale" => {
                            let mut stops = Vec::new();
                            let mut i = 11;
                            while i < f.len() {
                                let threshold = CfThreshold::decode(&f[i])
                                    .filter(|t| t.encode() == f[i])
                                    .ok_or_else(|| bad("cf scale threshold"))?;
                                let colour = f
                                    .get(i + 1)
                                    .and_then(|c| own_color(c))
                                    .flatten()
                                    .ok_or_else(|| bad("cf scale colour"))?;
                                stops.push((threshold, colour));
                                i += 2;
                            }
                            if !(2..=3).contains(&stops.len()) {
                                return Err(bad("cf scale needs 2 or 3 stops"));
                            }
                            CfKind::ColorScale { stops }
                        }
                        "bar" => {
                            if f.len() != 15 {
                                return Err(bad("cf bar record"));
                            }
                            CfKind::DataBar {
                                min: CfThreshold::decode(&f[11])
                                    .filter(|t| t.encode() == f[11])
                                    .ok_or_else(|| bad("cf bar threshold"))?,
                                max: CfThreshold::decode(&f[12])
                                    .filter(|t| t.encode() == f[12])
                                    .ok_or_else(|| bad("cf bar threshold"))?,
                                colour: own_color(&f[13])
                                    .flatten()
                                    .ok_or_else(|| bad("cf bar colour"))?,
                                show_value: flag(&f[14]).ok_or_else(|| bad("cf bar show flag"))?,
                            }
                        }
                        "icons" => {
                            if f.len() < 14 {
                                return Err(bad("cf icons record"));
                            }
                            let set = f[11].clone();
                            let n =
                                cf_icon_count(&set).ok_or_else(|| bad("unknown cf icon set"))?;
                            let thresholds: Vec<CfThreshold> = f[14..]
                                .iter()
                                .map(|t| CfThreshold::decode(t).filter(|d| d.encode() == *t))
                                .collect::<Option<Vec<_>>>()
                                .ok_or_else(|| bad("cf icon threshold"))?;
                            if thresholds.len() != n {
                                return Err(bad("cf icon threshold count"));
                            }
                            CfKind::IconSet {
                                set,
                                thresholds,
                                reverse: flag(&f[12]).ok_or_else(|| bad("cf icons flag"))?,
                                show_value: flag(&f[13]).ok_or_else(|| bad("cf icons flag"))?,
                            }
                        }
                        "time" => {
                            if f.len() != 13 || !CF_TIME_PERIODS.contains(&f[11].as_str()) {
                                return Err(bad("cf time record"));
                            }
                            CfKind::TimePeriod {
                                period: f[11].clone(),
                                reference_serial: if f[12].is_empty() {
                                    None
                                } else {
                                    Some(
                                        canon_i64(&f[12])
                                            .ok_or_else(|| bad("cf time reference"))?,
                                    )
                                },
                            }
                        }
                        _ => return Err(bad("unknown cf kind")),
                    };
                    if !sheet.add_cf_rule_quiet(CfRule {
                        lo,
                        hi,
                        kind,
                        style,
                        stop_if_true,
                    }) {
                        return Err(bad("cf rule over the range/count cap"));
                    }
                }
                "dv" => {
                    if !seen_name || f.len() < 15 {
                        return Err(bad("dv record"));
                    }
                    let lo = addr(&f[1], &f[2]).ok_or_else(|| bad("dv address"))?;
                    let hi = addr(&f[3], &f[4]).ok_or_else(|| bad("dv address"))?;
                    if lo.col > hi.col || lo.row > hi.row {
                        return Err(bad("dv range unnormalized"));
                    }
                    let cmp = |make: fn(CfOp, String, Option<String>) -> DvKind| {
                        if f.len() != 18 {
                            return Err(bad("dv comparison record"));
                        }
                        Ok(make(
                            CfOp::from_token(&f[15]).ok_or_else(|| bad("unknown dv operator"))?,
                            f[16].clone(),
                            (!f[17].is_empty()).then(|| f[17].clone()),
                        ))
                    };
                    let kind = match f[14].as_str() {
                        "whole" => cmp(|op, formula1, formula2| DvKind::Whole {
                            op,
                            formula1,
                            formula2,
                        })?,
                        "decimal" => cmp(|op, formula1, formula2| DvKind::Decimal {
                            op,
                            formula1,
                            formula2,
                        })?,
                        "date" => cmp(|op, formula1, formula2| DvKind::Date {
                            op,
                            formula1,
                            formula2,
                        })?,
                        "time" => cmp(|op, formula1, formula2| DvKind::Time {
                            op,
                            formula1,
                            formula2,
                        })?,
                        "textLength" => cmp(|op, formula1, formula2| DvKind::TextLength {
                            op,
                            formula1,
                            formula2,
                        })?,
                        "list" => DvKind::List {
                            items: f[15..].to_vec(),
                        },
                        "listrange" => {
                            if f.len() != 19 {
                                return Err(bad("dv listrange record"));
                            }
                            let a = addr(&f[15], &f[16]).ok_or_else(|| bad("dv listrange"))?;
                            let b = addr(&f[17], &f[18]).ok_or_else(|| bad("dv listrange"))?;
                            if a.col > b.col || a.row > b.row {
                                return Err(bad("dv listrange unnormalized"));
                            }
                            DvKind::ListRange { lo: a, hi: b }
                        }
                        "custom" => {
                            if f.len() != 16 || f[15].is_empty() {
                                return Err(bad("dv custom record"));
                            }
                            DvKind::Custom {
                                formula: f[15].clone(),
                            }
                        }
                        _ => return Err(bad("unknown dv kind")),
                    };
                    let rule = DvRule {
                        lo,
                        hi,
                        kind,
                        allow_blank: flag(&f[5]).ok_or_else(|| bad("dv flag"))?,
                        show_dropdown: flag(&f[6]).ok_or_else(|| bad("dv flag"))?,
                        error_style: DvErrorStyle::from_token(&f[7])
                            .ok_or_else(|| bad("unknown dv error style"))?,
                        show_error: flag(&f[8]).ok_or_else(|| bad("dv flag"))?,
                        show_prompt: flag(&f[9]).ok_or_else(|| bad("dv flag"))?,
                        error_title: f[10].clone(),
                        error_message: f[11].clone(),
                        prompt_title: f[12].clone(),
                        prompt_message: f[13].clone(),
                    };
                    if !sheet.add_dv_rule_quiet(rule) {
                        return Err(bad("dv rule over the range/count cap or malformed"));
                    }
                }
                _ => return Err(bad("unknown or blank record")),
            }
        }
        if !seen_name {
            return Err(bad("missing name record"));
        }
        if pending.is_some() {
            return Err(bad("cell record not followed by its input"));
        }
        sheet.recalc();
        sheet.dirty = false;
        Ok(sheet)
    }

    /// Serialise a whole workbook (every tab + active index) in
    /// the own `CRABWORKBOOK 2` format. Each sheet embeds its
    /// sealed `CRABSHEET 2` block length-prefixed by line count, so a
    /// multi-tab Save loses no tab (previously Save wrote the
    /// active sheet only).
    pub fn workbook_to_own_format(sheets: &[Sheet], active: usize) -> String {
        let mut out = format!(
            "CRABWORKBOOK 2\nactive|{}\n",
            active.min(sheets.len().saturating_sub(1))
        );
        // Never silently drop a tab on Save: write every sheet.
        // The parser cap below is far above any GUI/import count
        // and refuses honestly instead of truncating.
        for sheet in sheets.iter() {
            let body = sheet.to_own_format();
            out.push_str(&format!("sheet|{}\n", body.lines().count()));
            out.push_str(&body);
        }
        own_seal(out)
    }

    /// Parse `CRABWORKBOOK 2` (legacy unsealed `CRABWORKBOOK 1` still read). Bounded (input size, at most 1024
    /// sheets, each block line-count checked with overflow-safe
    /// arithmetic) and strict about the header, the single
    /// `active` record and truncation: a corrupt workbook is an
    /// honest error, never a silently partial load.
    pub fn workbook_from_own_format(s: &str) -> Result<(Vec<Sheet>, usize), String> {
        const MAX_WORKBOOK_BYTES: usize = 64 * 1024 * 1024;
        const MAX_WORKBOOK_SHEETS: usize = 1024;
        if s.len() > MAX_WORKBOOK_BYTES {
            return Err("workbook file is too large".into());
        }
        if s.contains('\r') {
            return Err("malformed CRABWORKBOOK workbook: raw carriage return".into());
        }
        let (s, _sealed) = own_unseal(s, "CRABWORKBOOK 1", "CRABWORKBOOK 2")
            .map_err(|e| e.replace("file", "workbook"))?;
        let mut lines = s.lines();
        lines.next(); // header, validated by own_unseal
        let rest: Vec<&str> = lines.collect();
        // Exactly one canonical `active` record, first: the
        // writer clamps it into range on save, so an
        // out-of-range or missing active is refused rather
        // than silently reinterpreted as another tab.
        let Some(first) = rest.first() else {
            return Err("workbook has no active record".into());
        };
        let f = split_fields(first);
        if f.len() != 2 || f[0] != "active" {
            return Err("workbook active record must be the single first record".into());
        }
        let active = own_count(&f[1], MAX_WORKBOOK_SHEETS - 1)
            .ok_or("workbook active record is not a canonical in-range number")?;
        let mut sheets = Vec::new();
        let mut i = 1usize;
        while i < rest.len() {
            let f = split_fields(rest[i]);
            if f.len() != 2 || f[0] != "sheet" {
                return Err(format!(
                    "unknown workbook line: {}",
                    rest[i].chars().take(80).collect::<String>()
                ));
            }
            if sheets.len() >= MAX_WORKBOOK_SHEETS {
                return Err("workbook has too many sheets".into());
            }
            let n = own_count(&f[1], usize::MAX)
                .filter(|n| *n >= 2)
                .ok_or("workbook sheet block missing canonical line count")?;
            let end = i
                .checked_add(1)
                .and_then(|v| v.checked_add(n))
                .filter(|end| *end <= rest.len())
                .ok_or("workbook sheet block is truncated")?;
            // Restore the trailing newline the line join
            // strips, so a sealed v2 sheet block verifies
            // exactly as it was written.
            let body = format!("{}\n", rest[i + 1..end].join("\n"));
            sheets.push(Self::from_own_format(&body)?);
            i = end;
        }
        if sheets.is_empty() {
            return Err("workbook has no sheets".into());
        }
        if active >= sheets.len() {
            return Err("workbook active record is out of range".into());
        }
        Ok((sheets, active))
    }

    /// Seeded demo budget (labelled DEMO DATA in the UI).
    pub fn demo() -> Self {
        let mut s = Self::new("Harbor Budget");
        let header = CellFormat {
            bold: true,
            fill: Some(0x122a47),
            ink: Some(0xffffff),
            ..Default::default()
        };
        let money = CellFormat {
            num_fmt: NumFmt::Currency,
            align_right: true,
            ..Default::default()
        };
        let put = |s: &mut Self, addr: &str, input: &str, fmt: CellFormat| {
            let a = CellAddr::parse(addr).unwrap();
            s.cells.insert(
                a,
                Cell {
                    input: input.into(),
                    format: fmt,
                },
            );
        };
        for (addr, label) in [
            ("A1", "Item"),
            ("B1", "Qty"),
            ("C1", "Unit price"),
            ("D1", "Line total"),
            ("E1", "Share"),
        ] {
            put(&mut s, addr, label, header);
        }
        let rows: [(&str, f64, f64); 6] = [
            ("Design polish", 12.0, 95.0),
            ("Formula engine", 20.0, 110.0),
            ("Slide renderer", 16.0, 105.0),
            ("Screenshot QA", 8.0, 80.0),
            ("Docs and gaps", 6.0, 70.0),
            ("Release checks", 4.0, 90.0),
        ];
        for (i, (item, qty, price)) in rows.iter().enumerate() {
            let r = i + 2;
            put(&mut s, &format!("A{r}"), item, CellFormat::default());
            put(
                &mut s,
                &format!("B{r}"),
                &format_number(*qty),
                CellFormat {
                    align_right: true,
                    ..Default::default()
                },
            );
            put(&mut s, &format!("C{r}"), &format_number(*price), money);
            put(&mut s, &format!("D{r}"), &format!("=B{r}*C{r}"), money);
            put(
                &mut s,
                &format!("E{r}"),
                &format!("=IF($D$8=0,0,D{r}/$D$8)"),
                CellFormat {
                    num_fmt: NumFmt::Percent,
                    align_right: true,
                    ..Default::default()
                },
            );
        }
        let total_fmt = CellFormat {
            bold: true,
            num_fmt: NumFmt::Currency,
            align_right: true,
            fill: Some(0xffe3d1),
            ..Default::default()
        };
        put(
            &mut s,
            "A8",
            "Total",
            CellFormat {
                bold: true,
                fill: Some(0xffe3d1),
                ..Default::default()
            },
        );
        put(
            &mut s,
            "B8",
            "=SUM(B2:B7)",
            CellFormat {
                bold: true,
                align_right: true,
                fill: Some(0xffe3d1),
                ..Default::default()
            },
        );
        put(&mut s, "C8", "=AVERAGE(C2:C7)", total_fmt);
        put(&mut s, "D8", "=SUM(D2:D7)", total_fmt);
        put(
            &mut s,
            "E8",
            "=SUM(E2:E7)",
            CellFormat {
                bold: true,
                num_fmt: NumFmt::Percent,
                align_right: true,
                fill: Some(0xffe3d1),
                ..Default::default()
            },
        );
        put(
            &mut s,
            "A10",
            "Check",
            CellFormat {
                bold: true,
                ..Default::default()
            },
        );
        put(
            &mut s,
            "B10",
            "=IF(D8>5000,\"Over $5k\",\"Within budget\")",
            CellFormat::default(),
        );
        put(
            &mut s,
            "A11",
            "Largest line",
            CellFormat {
                bold: true,
                ..Default::default()
            },
        );
        put(&mut s, "B11", "=MAX(D2:D7)", money);
        put(
            &mut s,
            "A12",
            "Lines",
            CellFormat {
                bold: true,
                ..Default::default()
            },
        );
        put(
            &mut s,
            "B12",
            "=COUNT(D2:D7)",
            CellFormat {
                align_right: true,
                ..Default::default()
            },
        );
        // Defined names (Leap-3): the inspector lists them and
        // formulas may use them, e.g. =SUM(LineTotals).
        s.add_name(
            "LineTotals",
            CellAddr::parse("D2").unwrap(),
            CellAddr::parse("D7").unwrap(),
        );
        s.add_name(
            "GrandTotal",
            CellAddr::parse("D8").unwrap(),
            CellAddr::parse("D8").unwrap(),
        );
        s.col_widths.insert(0, 190.0);
        s.col_widths.insert(1, 84.0);
        s.col_widths.insert(2, 118.0);
        s.col_widths.insert(3, 128.0);
        s.col_widths.insert(4, 92.0);
        s.selected = CellAddr::parse("D8").unwrap();
        s.recalc();
        s.dirty = false;
        s
    }
}

/// FIXED/DOLLAR body: `decimals` fractional digits (negative
/// decimals round left of the point, already applied by the
/// caller), optional thousands commas.
fn fixed_text(n: f64, decimals: i32, commas: bool) -> String {
    let neg = n < 0.0;
    let places = decimals.max(0) as usize;
    let raw = format!("{:.*}", places, n.abs());
    let (int, frac) = match raw.split_once('.') {
        Some((i, f)) => (i.to_string(), Some(f.to_string())),
        None => (raw, None),
    };
    let int = if commas && int.len() > 3 {
        let mut out = String::new();
        for (i, c) in int.chars().enumerate() {
            if i > 0 && (int.len() - i) % 3 == 0 {
                out.push(',');
            }
            out.push(c);
        }
        out
    } else {
        int
    };
    let mut out = if neg { "-".to_string() } else { String::new() };
    out.push_str(&int);
    if let Some(f) = frac {
        out.push('.');
        out.push_str(&f);
    }
    out
}

/// TEXT(value, format) subset. Sections split on unquoted `;`
/// (positive;negative;zero, negative/zero fall back to the
/// positive section with a minus / as-is). A section is either
/// a date/time pattern (yyyy yy mmm mm m dd d hh h mm ss with
/// the usual m=month vs minute-after-h rule, AM/PM), or a
/// numeric pattern built from one `0`/`#` core with optional
/// `,` grouping, `.` fraction digits, `%`, a leading `$`, and
/// quoted or bare literal prefix/suffix text. Anything else
/// returns `None` so TEXT can refuse honestly.
fn text_format_value(n: f64, fmt: &str) -> Option<String> {
    if !n.is_finite() || fmt.len() > 256 {
        return None;
    }
    if fmt.trim().eq_ignore_ascii_case("general") {
        return Some(format_number(n));
    }
    // Split sections on ';' outside quotes.
    let mut sections: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    for c in fmt.chars() {
        match c {
            '"' => {
                in_q = !in_q;
                cur.push(c);
            }
            ';' if !in_q => {
                sections.push(std::mem::take(&mut cur));
            }
            _ => cur.push(c),
        }
    }
    if in_q {
        return None;
    }
    sections.push(cur);
    if sections.len() > 3 {
        return None;
    }
    // Leading bracket groups per section: conditionals
    // ([>100], [<=0], [=5], [<>5]) select the section, colour
    // names ([Red], [Color 10]) and locale codes ([$-409])
    // are accepted and ignored as TEXT has no colour to
    // apply, and elapsed-time codes ([h]) stay in place.
    // Anything else bracketed is refused honestly.
    let mut conditions: Vec<Option<(String, f64)>> = Vec::new();
    let mut stripped: Vec<String> = Vec::new();
    for section in &sections {
        let mut rest = section.trim_start();
        let mut condition = None;
        while let Some(after) = rest.strip_prefix('[') {
            let Some(close) = after.find(']') else {
                return None;
            };
            let inner = after[..close].trim();
            let lower = inner.to_ascii_lowercase();
            if ["h", "hh", "m", "mm", "s", "ss"].contains(&lower.as_str()) {
                break;
            }
            if let Some(op) = ["<=", ">=", "<>", "<", ">", "="]
                .iter()
                .find(|op| inner.starts_with(**op))
            {
                if condition.is_some() {
                    return None;
                }
                let bound: f64 = inner[op.len()..].trim().parse().ok()?;
                condition = Some((op.to_string(), bound));
            } else if [
                "black", "blue", "cyan", "green", "magenta", "red", "white", "yellow",
            ]
            .contains(&lower.as_str())
                || lower.starts_with("color")
                || lower.starts_with('$')
                || lower.starts_with("dbnum")
            {
                // Ignored: no colour/locale rendering in TEXT.
            } else {
                return None;
            }
            rest = after[close + 1..].trim_start();
        }
        conditions.push(condition);
        stripped.push(rest.to_string());
    }
    if conditions.iter().any(|c| c.is_some()) {
        // Conditional form: up to two conditioned sections
        // plus an unconditional else. The value formats
        // as-is (no sign stripping), per Excel.
        if conditions[..conditions.len().saturating_sub(1)]
            .iter()
            .any(|c| c.is_none())
            || conditions.iter().filter(|c| c.is_some()).count() > 2
        {
            return None;
        }
        for (condition, section) in conditions.iter().zip(&stripped) {
            let hit = match condition {
                None => true,
                Some((op, bound)) => match op.as_str() {
                    "<" => n < *bound,
                    "<=" => n <= *bound,
                    ">" => n > *bound,
                    ">=" => n >= *bound,
                    "=" => n == *bound,
                    _ => n != *bound,
                },
            };
            if hit {
                return text_format_section(n, section);
            }
        }
        return None;
    }
    let sections = stripped;
    let (section, neg_prefix) = if n < 0.0 {
        match sections.get(1) {
            Some(s) => (s.clone(), false),
            None => (sections[0].clone(), true),
        }
    } else if n == 0.0 {
        (sections.get(2).unwrap_or(&sections[0]).clone(), false)
    } else {
        (sections[0].clone(), false)
    };
    let value = if sections.len() > 1 && n < 0.0 {
        n.abs()
    } else {
        n
    };
    let rendered = text_format_section(value, &section)?;
    Some(if neg_prefix && !rendered.starts_with('-') {
        format!("-{rendered}")
    } else {
        rendered
    })
}

fn text_format_section(n: f64, section: &str) -> Option<String> {
    // Scientific notation (0.00E+00 / 0.0E-00): handled before
    // tokenising, since E is not a date code. The mantissa
    // pattern (with any literal prefix) renders through the
    // numeric path; exponent sign follows the pattern.
    {
        let chars: Vec<char> = section.chars().collect();
        let mut in_q = false;
        let mut sci: Option<usize> = None;
        for i in 0..chars.len() {
            match chars[i] {
                '"' => in_q = !in_q,
                '?' | '_' if !in_q => return None, // digit-pad/spacing codes unsupported
                'e' | 'E' if !in_q => {
                    let prev_ok = i > 0 && "0#.".contains(chars[i - 1]);
                    let next_ok = i + 2 < chars.len()
                        && (chars[i + 1] == '+' || chars[i + 1] == '-')
                        && chars[i + 2..].iter().all(|c| *c == '0');
                    if prev_ok && next_ok {
                        sci = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        if let Some(i) = sci {
            let mantissa_pat: String = chars[..i].iter().collect();
            let exp_digits = chars.len() - i - 2;
            let always_sign = chars[i + 1] == '+';
            let decimals = mantissa_pat
                .rsplit_once('.')
                .map(|(_, frac)| frac.chars().filter(|c| "0#".contains(*c)).count())
                .unwrap_or(0);
            let (mut mantissa, mut exponent) = if n == 0.0 {
                (0.0, 0i32)
            } else {
                let e = n.abs().log10().floor() as i32;
                (n / 10f64.powi(e), e)
            };
            // Rounding the mantissa can carry into the next
            // power of ten (9.99 -> 10.0 at one decimal).
            let scale = 10f64.powi(decimals as i32);
            if (mantissa * scale).round() / scale >= 10.0 {
                mantissa /= 10.0;
                exponent += 1;
            }
            let body = text_format_section(mantissa, &mantissa_pat)?;
            let sign = if exponent < 0 {
                "-"
            } else if always_sign {
                "+"
            } else {
                ""
            };
            return Some(format!(
                "{body}E{sign}{:0width$}",
                exponent.abs(),
                width = exp_digits
            ));
        }
    }
    // Tokenise: quoted literals stay literal; runs of format
    // letters are codes; everything else is literal text.
    #[derive(Debug)]
    enum Tok {
        Lit(String),
        Code(String),
    }
    let chars: Vec<char> = section.chars().collect();
    let mut toks: Vec<Tok> = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        match chars[i] {
            '"' => {
                i += 1;
                let mut lit = String::new();
                while i < chars.len() && chars[i] != '"' {
                    lit.push(chars[i]);
                    i += 1;
                }
                if i >= chars.len() {
                    return None;
                }
                i += 1;
                toks.push(Tok::Lit(lit));
            }
            c if "ymdhHsS".contains(c) => {
                let start = i;
                while i < chars.len() && chars[i].eq_ignore_ascii_case(&c) {
                    i += 1;
                }
                toks.push(Tok::Code(
                    chars[start..i]
                        .iter()
                        .collect::<String>()
                        .to_ascii_lowercase(),
                ));
            }
            '[' => {
                // Elapsed-time code [h] [mm] [s]; any other
                // bracket group was stripped or refused by
                // text_format_value, so refuse here too.
                let rest: String = chars[i..].iter().collect();
                let lower = rest.to_ascii_lowercase();
                let mut matched = None;
                for code in ["[hh]", "[mm]", "[ss]", "[h]", "[m]", "[s]"] {
                    if lower.starts_with(code) {
                        matched = Some(code);
                        break;
                    }
                }
                let code = matched?;
                toks.push(Tok::Code(code.into()));
                i += code.len();
            }
            c if c.is_ascii_alphabetic() => {
                // AM/PM or A/P marker, else an unknown code.
                let rest: String = chars[i..].iter().collect();
                if rest.len() >= 5 && rest[..5].eq_ignore_ascii_case("am/pm") {
                    toks.push(Tok::Code("am/pm".into()));
                    i += 5;
                } else if rest.len() >= 3 && rest[..3].eq_ignore_ascii_case("a/p") {
                    toks.push(Tok::Code("a/p".into()));
                    i += 3;
                } else {
                    return None;
                }
            }
            c => {
                // Numeric core and literal punctuation are
                // handled by the numeric path below; collect
                // the raw run as a literal for now.
                let start = i;
                while i < chars.len()
                    && !chars[i].is_ascii_alphabetic()
                    && chars[i] != '"'
                    && chars[i] != '['
                {
                    i += 1;
                }
                let _ = c;
                toks.push(Tok::Lit(chars[start..i].iter().collect()));
            }
        }
    }
    let is_date = toks.iter().any(|t| matches!(t, Tok::Code(_)));
    if is_date {
        // Serial must be a plausible Excel date/time.
        if !(0.0..=2_958_465.0).contains(&n) {
            return None;
        }
        let serial = n.floor() as i64;
        let (year, month, day) = excel_serial_ymd(serial.max(1));
        let secs = ((n - n.floor()) * 86_400.0).round() as i64 % 86_400;
        let (mut hour, minute, second) = (secs / 3600, (secs % 3600) / 60, secs % 60);
        let ampm = toks
            .iter()
            .any(|t| matches!(t, Tok::Code(c) if c == "am/pm" || c == "a/p"));
        let pm = hour >= 12;
        if ampm {
            hour %= 12;
            if hour == 0 {
                hour = 12;
            }
        }
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        const MONTHS_FULL: [&str; 12] = [
            "January",
            "February",
            "March",
            "April",
            "May",
            "June",
            "July",
            "August",
            "September",
            "October",
            "November",
            "December",
        ];
        const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
        const DAYS_FULL: [&str; 7] = [
            "Monday",
            "Tuesday",
            "Wednesday",
            "Thursday",
            "Friday",
            "Saturday",
            "Sunday",
        ];
        let weekday = serial_weekday_mon0(serial.max(1));
        let total_secs = (n * 86_400.0).round() as i64;
        let mut out = String::new();
        let mut prev_was_hour = false;
        for (idx, tok) in toks.iter().enumerate() {
            match tok {
                Tok::Lit(l) => {
                    if l.chars().any(|c| "0#".contains(c)) {
                        return None; // mixed numeric+date core
                    }
                    out.push_str(l);
                }
                Tok::Code(code) => {
                    // m is minutes after h/[h] or before s,
                    // month otherwise (Excel's rule).
                    let next_is_second = toks[idx + 1..]
                        .iter()
                        .find_map(|t| match t {
                            Tok::Code(c) => Some(c.as_str()),
                            Tok::Lit(_) => None,
                        })
                        .is_some_and(|c| c.starts_with('s') || c == "[s]" || c == "[ss]");
                    let c = code.chars().next().unwrap();
                    let len = code.len();
                    match code.as_str() {
                        "[h]" | "[hh]" => {
                            let v = total_secs / 3600;
                            if len == 4 {
                                out.push_str(&format!("{v:02}"));
                            } else {
                                out.push_str(&v.to_string());
                            }
                        }
                        "[m]" | "[mm]" => {
                            let v = total_secs / 60;
                            if len == 4 {
                                out.push_str(&format!("{v:02}"));
                            } else {
                                out.push_str(&v.to_string());
                            }
                        }
                        "[s]" | "[ss]" => {
                            let v = total_secs;
                            if len == 4 {
                                out.push_str(&format!("{v:02}"));
                            } else {
                                out.push_str(&v.to_string());
                            }
                        }
                        "am/pm" => out.push_str(if pm { "PM" } else { "AM" }),
                        "a/p" => out.push_str(if pm { "P" } else { "A" }),
                        _ => match c {
                            'y' if len >= 3 => out.push_str(&format!("{year:04}")),
                            'y' => out.push_str(&format!("{:02}", year.rem_euclid(100))),
                            'd' if len >= 4 => out.push_str(DAYS_FULL[weekday]),
                            'd' if len == 3 => out.push_str(DAYS[weekday]),
                            'd' if len == 2 => out.push_str(&format!("{day:02}")),
                            'd' => out.push_str(&day.to_string()),
                            'h' if len >= 2 => out.push_str(&format!("{hour:02}")),
                            'h' => out.push_str(&hour.to_string()),
                            's' if len >= 2 => out.push_str(&format!("{second:02}")),
                            's' => out.push_str(&second.to_string()),
                            'm' if len < 3 && (prev_was_hour || next_is_second) => {
                                if len == 2 {
                                    out.push_str(&format!("{minute:02}"));
                                } else {
                                    out.push_str(&minute.to_string());
                                }
                            }
                            'm' if len >= 5 => {
                                out.push_str(&MONTHS[(month.clamp(1, 12) - 1) as usize][..1])
                            }
                            'm' if len == 4 => {
                                out.push_str(MONTHS_FULL[(month.clamp(1, 12) - 1) as usize])
                            }
                            'm' if len == 3 => {
                                out.push_str(MONTHS[(month.clamp(1, 12) - 1) as usize])
                            }
                            'm' if len == 2 => out.push_str(&format!("{month:02}")),
                            'm' => out.push_str(&month.to_string()),
                            _ => return None,
                        },
                    }
                    prev_was_hour = c == 'h' || code == "[h]" || code == "[hh]";
                }
            }
        }
        return Some(out);
    }
    // Numeric section: literals around one 0/# core.
    let raw: String = toks
        .iter()
        .map(|t| match t {
            Tok::Lit(l) => l.clone(),
            Tok::Code(_) => String::new(),
        })
        .collect();
    // Find the core span (first to last 0/#/./,/%) and keep
    // prefix/suffix literal, unquoting quoted parts: quoted
    // literals were merged into Lit, so recover by scanning
    // the original section for the core characters.
    let sec_chars: Vec<char> = section.chars().collect();
    let Some(core_start) = sec_chars.iter().position(|c| "0#".contains(*c)) else {
        // Literal-only section (e.g. the zero section
        // `"zero"`): quoted text and punctuation, no core.
        // Bare letters were already refused by the tokeniser.
        let mut out = String::new();
        let mut j = 0usize;
        while j < sec_chars.len() {
            if sec_chars[j] == '"' {
                j += 1;
                while j < sec_chars.len() && sec_chars[j] != '"' {
                    out.push(sec_chars[j]);
                    j += 1;
                }
                j += 1;
            } else {
                out.push(sec_chars[j]);
                j += 1;
            }
        }
        return Some(out);
    };
    let mut core_end = sec_chars.iter().rposition(|c| "0#%".contains(*c))? + 1;
    // Trailing scaling commas belong to the core.
    while core_end < sec_chars.len() && sec_chars[core_end] == ',' {
        core_end += 1;
    }
    let unquote = |s: &[char]| -> String {
        let mut out = String::new();
        let mut j = 0usize;
        while j < s.len() {
            if s[j] == '"' {
                j += 1;
                while j < s.len() && s[j] != '"' {
                    out.push(s[j]);
                    j += 1;
                }
                j += 1;
            } else {
                out.push(s[j]);
                j += 1;
            }
        }
        out
    };
    let prefix = unquote(&sec_chars[..core_start]);
    let suffix = unquote(&sec_chars[core_end..]);
    let core: String = sec_chars[core_start..core_end].iter().collect();
    let _ = raw;
    let percent = core.ends_with('%');
    let core = core.trim_end_matches('%');
    if core.matches('.').count() > 1 || !core.chars().all(|c| "0#,.".contains(c)) || core.is_empty()
    {
        return None;
    }
    let (int_pat, frac_pat) = match core.split_once('.') {
        Some((a, b)) => (a, b),
        None => (core, ""),
    };
    // Trailing commas scale by thousands each (#,##0, shows
    // 1,234,567 as 1,235); they may sit after the fraction.
    let scale_commas = int_pat.chars().rev().take_while(|c| *c == ',').count()
        + frac_pat.chars().rev().take_while(|c| *c == ',').count();
    let int_pat = int_pat.trim_end_matches(',');
    let frac_pat = frac_pat.trim_end_matches(',');
    if frac_pat.contains(',') {
        return None;
    }
    let grouping = int_pat.contains(',');
    let int_zeros = int_pat.chars().filter(|c| *c == '0').count();
    let frac_digits = frac_pat.len();
    let scaled = (if percent { n * 100.0 } else { n }) / 1000f64.powi(scale_commas as i32);
    let mut body = fixed_text(scaled, frac_digits as i32, grouping);
    // Honour mandatory integer zeros (e.g. 000.00) and trim
    // optional fraction zeros for '#' fraction digits.
    let neg = body.starts_with('-');
    let unsigned = body.trim_start_matches('-').to_string();
    let (mut int_part, mut frac_part) = match unsigned.split_once('.') {
        Some((a, b)) => (a.to_string(), b.to_string()),
        None => (unsigned, String::new()),
    };
    let int_digits = int_part.chars().filter(|c| c.is_ascii_digit()).count();
    if int_digits < int_zeros {
        int_part = format!("{}{}", "0".repeat(int_zeros - int_digits), int_part);
    }
    while frac_part.len() > frac_pat.chars().filter(|c| *c == '0').count()
        && frac_part.ends_with('0')
    {
        frac_part.pop();
    }
    body = format!(
        "{}{}{}",
        if neg { "-" } else { "" },
        int_part,
        if frac_part.is_empty() {
            String::new()
        } else {
            format!(".{frac_part}")
        }
    );
    Some(format!(
        "{prefix}{body}{}{suffix}",
        if percent { "%" } else { "" }
    ))
}

/// Duplicate/unique comparison key: type-aware, text
/// case-insensitive, numbers by exact bits (Excel compares
/// the stored value, not the display rounding).
fn cf_value_key(value: &CellValue) -> String {
    match value {
        CellValue::Empty => "empty".into(),
        CellValue::Number(n) => format!("n:{}", n.to_bits()),
        CellValue::Text(t) => format!("t:{}", t.to_lowercase()),
        CellValue::Bool(b) => format!("b:{b}"),
        CellValue::Error(e) => format!("e:{e}"),
    }
}

fn literal_value(input: &str) -> CellValue {
    // A leading apostrophe is the text marker (as in Excel): the rest
    // is literal text even when it looks like a number, a boolean or
    // a formula. OOXML/ODF import uses it to preserve string cells.
    if let Some(text) = input.strip_prefix('\'') {
        return CellValue::Text(text.to_string());
    }
    let t = input.trim();
    if t.is_empty() {
        return CellValue::Empty;
    }
    if t.eq_ignore_ascii_case("true") {
        return CellValue::Bool(true);
    }
    if t.eq_ignore_ascii_case("false") {
        return CellValue::Bool(false);
    }
    // Numbers, with optional leading $ or trailing %.
    let cleaned = t.strip_prefix('$').unwrap_or(t).replace(',', "");
    if let Some(pct) = cleaned.strip_suffix('%') {
        if let Ok(n) = pct.parse::<f64>() {
            return CellValue::Number(n / 100.0);
        }
    }
    if let Ok(n) = cleaned.parse::<f64>() {
        return CellValue::Number(n);
    }
    CellValue::Text(input.to_string())
}

/// Exact lookup equality (VLOOKUP/HLOOKUP exact, XLOOKUP):
/// same category only — the number 5 does not match the text
/// "5", TRUE does not match 1, and an empty cell matches only
/// an empty lookup. Text compares case-insensitively. Unlike
/// COUNTIF criteria, a lookup string such as ">5" is literal.
fn lookup_eq(key: &CellValue, lookup: &CellValue) -> bool {
    match (key, lookup) {
        (CellValue::Number(a), CellValue::Number(b)) => a == b,
        (CellValue::Text(a), CellValue::Text(b)) => a.to_lowercase() == b.to_lowercase(),
        (CellValue::Bool(a), CellValue::Bool(b)) => a == b,
        (CellValue::Empty, CellValue::Empty) => true,
        _ => false,
    }
}

/// Ordering for XLOOKUP next-smaller/next-larger: only
/// same-category values order against each other; anything
/// else (including empty and error keys) is not a candidate.
fn lookup_cmp(key: &CellValue, lookup: &CellValue) -> Option<std::cmp::Ordering> {
    match (key, lookup) {
        (CellValue::Number(a), CellValue::Number(b)) => a.partial_cmp(b),
        (CellValue::Text(a), CellValue::Text(b)) => Some(a.to_lowercase().cmp(&b.to_lowercase())),
        (CellValue::Bool(a), CellValue::Bool(b)) => Some(a.cmp(b)),
        _ => None,
    }
}

/// Shared XLOOKUP/XMATCH search: index of the winning key, or
/// `None`. match_mode: 0 exact, -1 exact or next smaller, 1
/// exact or next larger, 2 wildcard (text only). search_mode:
/// 1 first-to-last, -1 last-to-first, 2 / -2 binary
/// ascending/descending — evaluated with the same result on
/// sorted data, since the scan is linear. Ties keep the first
/// key met in search order. Only same-category keys compare.
fn lookup_find(
    lookup: &CellValue,
    keys: &[CellValue],
    match_mode: i64,
    search_mode: i64,
) -> Option<usize> {
    let order: Vec<usize> = if search_mode < 0 {
        (0..keys.len()).rev().collect()
    } else {
        (0..keys.len()).collect()
    };
    let mut found: Option<usize> = None;
    match match_mode {
        0 | 2 => {
            for i in order {
                let hit = if match_mode == 2 {
                    match (lookup, &keys[i]) {
                        (CellValue::Text(pat), CellValue::Text(text)) => wildcard_match(pat, text),
                        _ => lookup_eq(&keys[i], lookup),
                    }
                } else {
                    lookup_eq(&keys[i], lookup)
                };
                if hit {
                    found = Some(i);
                    break;
                }
            }
        }
        _ => {
            // Next smaller (-1) / next larger (1): keep the
            // closest key on the requested side.
            for i in order {
                let Some(ord) = lookup_cmp(&keys[i], lookup) else {
                    continue;
                };
                let eligible = if match_mode < 0 {
                    ord != std::cmp::Ordering::Greater
                } else {
                    ord != std::cmp::Ordering::Less
                };
                if !eligible {
                    continue;
                }
                let better = match found {
                    None => true,
                    Some(prev) => {
                        let ord_prev =
                            lookup_cmp(&keys[i], &keys[prev]).unwrap_or(std::cmp::Ordering::Equal);
                        if match_mode < 0 {
                            ord_prev == std::cmp::Ordering::Greater
                        } else {
                            ord_prev == std::cmp::Ordering::Less
                        }
                    }
                };
                if better {
                    found = Some(i);
                }
            }
        }
    }
    found
}

/// Excel wildcard match for XLOOKUP match_mode 2: `*` any run,
/// `?` any single character, `~` escapes `*`, `?` and `~`.
/// Case-insensitive. Greedy scan with star backtracking, so
/// hostile patterns cannot force exponential work.
fn gcd_i128(mut a: i128, mut b: i128) -> i128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a.abs()
}

/// Does `pattern` (Excel wildcards: `*` any run, `?` one char,
/// `~` escapes `*`, `?` and `~`) match a prefix of `text`?
/// Unicode case-insensitive, for SEARCH. Iterative greedy
/// scan with star backtracking (like `wildcard_match`), so a
/// hostile pattern such as `*a*a*a*...b` against a long run
/// of `a`s cannot force exponential work or deep recursion.
/// The text need not be consumed: exhausting the pattern is
/// a match wherever the scan has reached.
fn wildcard_prefix_match(pattern: &str, text: &str) -> bool {
    #[derive(Clone, Copy, PartialEq)]
    enum Tok {
        Lit(char),
        AnyOne,
        AnySeq,
    }
    let mut toks: Vec<Tok> = Vec::new();
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '*' => toks.push(Tok::AnySeq),
            '?' => toks.push(Tok::AnyOne),
            '~' if matches!(chars.peek(), Some('*' | '?' | '~')) => {
                toks.push(Tok::Lit(chars.next().unwrap()));
            }
            c => toks.push(Tok::Lit(c)),
        }
    }
    let pat: Vec<Tok> = toks
        .into_iter()
        .flat_map(|t| match t {
            Tok::Lit(c) => c.to_lowercase().map(Tok::Lit).collect::<Vec<_>>(),
            other => vec![other],
        })
        .collect();
    let text: Vec<char> = text.chars().flat_map(|c| c.to_lowercase()).collect();
    let (mut p, mut t) = (0usize, 0usize);
    let (mut star, mut star_text) = (usize::MAX, 0usize);
    loop {
        if p == pat.len() {
            return true;
        }
        match pat[p] {
            Tok::AnySeq => {
                star = p;
                star_text = t;
                p += 1;
            }
            Tok::AnyOne if t < text.len() => {
                p += 1;
                t += 1;
            }
            Tok::Lit(c) if t < text.len() && text[t] == c => {
                p += 1;
                t += 1;
            }
            _ => {
                if star == usize::MAX || star_text >= text.len() {
                    return false;
                }
                star_text += 1;
                t = star_text;
                p = star + 1;
            }
        }
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date
/// (Howard Hinnant's days-from-civil).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Excel 1900-system serial for DATE(year, month, day) with
/// overflow normalisation; `None` outside 1900-01-01..9999-12-31
/// (after normalisation), matching Excel's #NUM!.
fn excel_date_serial(year: i64, month: i64, day: i64) -> Option<i64> {
    let year = if (0..=1899).contains(&year) {
        year + 1900
    } else {
        year
    };
    // Normalise month into 1..=12, carrying into the year.
    let total_months = year.checked_mul(12)?.checked_add(month - 1)?;
    let y = total_months.div_euclid(12);
    let m = (total_months.rem_euclid(12) + 1) as u32;
    // Day may overflow/underflow the month; anchor on the 1st.
    let epoch_days = days_from_civil(y, m, 1).checked_add(day - 1)?;
    // 1899-12-31 is 25568 days before the Unix epoch; serials
    // after 1900-02-28 shift up by one for the fictitious
    // 1900-02-29 (serial 60), which DATE(1900,2,29) yields.
    let mut serial = epoch_days + 25_568;
    if (y, m, day) == (1900, 2, 29) {
        serial = 60;
    } else if serial >= 60 {
        serial += 1;
    }
    if (1..=2_958_465).contains(&serial) {
        Some(serial)
    } else {
        None
    }
}

/// (year, month, day) for an Excel 1900-system serial day,
/// inverse of [`excel_date_serial`] incl. serial 60.
pub(crate) fn excel_serial_ymd(serial: i64) -> (i64, u32, u32) {
    if serial == 60 {
        return (1900, 2, 29);
    }
    let adjusted = if serial > 60 { serial - 1 } else { serial };
    civil_from_days_sheet(adjusted - 25_568)
}

/// Days in a Gregorian month (1900 is not a leap year here;
/// the fictitious 1900-02-29 only exists as serial 60).
fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// EDATE/EOMONTH core: shift a serial by whole months, clamping
/// the day to the target month (Jan 31 + 1 month = Feb 28/29),
/// or landing on the target month's last day for EOMONTH. The
/// time fraction is preserved. `None` outside Excel's range.
fn add_months_serial(serial: f64, months: i64, end_of_month: bool) -> Option<f64> {
    if !serial.is_finite() || serial < 1.0 {
        return None;
    }
    let day_serial = serial.floor() as i64;
    let frac = serial - day_serial as f64;
    let (y, m, d) = excel_serial_ymd(day_serial);
    let total = y
        .checked_mul(12)?
        .checked_add(m as i64 - 1)?
        .checked_add(months)?;
    let ny = total.div_euclid(12);
    let nm = (total.rem_euclid(12) + 1) as u32;
    // Before 1900 is #NUM!; without this guard the year
    // would fall into DATE()'s 0..=1899-adds-1900 rule and
    // silently land in the 37xx-38xx range. February 1900
    // has Excel's fictitious 29th day (serial 60).
    if ny < 1900 {
        return None;
    }
    let last = if (ny, nm) == (1900, 2) {
        29
    } else {
        days_in_month(ny, nm)
    };
    let nd = if end_of_month { last } else { d.min(last) };
    let base = excel_date_serial(ny, nm as i64, nd as i64)?;
    Some(base as f64 + frac)
}

/// Weekday of an Excel serial, Monday=0..Sunday=6, using the
/// same serial arithmetic as WEEKDAY (so pre-1900-03 dates
/// match Excel, fictitious leap day included).
fn serial_weekday_mon0(serial: i64) -> usize {
    let dow_sun1 = (serial - 1).rem_euclid(7) + 1;
    ((dow_sun1 + 5) % 7) as usize
}

/// Weekend mask, index Monday=0..Sunday=6, from an INTL spec:
/// a 7-character "0000011" string (Monday first, 1 = weekend)
/// or Excel's numeric codes 1..7 (two-day) and 11..17
/// (single-day). All-weekend masks are refused, as in Excel.
fn weekend_mask(spec: &CellValue) -> Result<[bool; 7], String> {
    let mut mask = [false; 7];
    match spec {
        CellValue::Text(t) => {
            let t = t.trim();
            if t.len() != 7 || !t.bytes().all(|b| b == b'0' || b == b'1') {
                return Err("#VALUE!".into());
            }
            for (i, b) in t.bytes().enumerate() {
                mask[i] = b == b'1';
            }
        }
        CellValue::Number(n) => {
            let code = n.trunc() as i64;
            let days: &[usize] = match code {
                1 => &[5, 6],
                2 => &[6, 0],
                3 => &[0, 1],
                4 => &[1, 2],
                5 => &[2, 3],
                6 => &[3, 4],
                7 => &[4, 5],
                11 => &[6],
                12 => &[0],
                13 => &[1],
                14 => &[2],
                15 => &[3],
                16 => &[4],
                17 => &[5],
                _ => return Err("#VALUE!".into()),
            };
            for &d in days {
                mask[d] = true;
            }
        }
        CellValue::Error(e) => return Err(e.clone()),
        _ => return Err("#VALUE!".into()),
    }
    if mask.iter().all(|&w| w) {
        return Err("#VALUE!".into());
    }
    Ok(mask)
}

/// Holiday serials from flattened argument values: numbers
/// (floored, deduplicated), empties ignored, errors propagate,
/// text is #VALUE! as in Excel.
fn holiday_serials(values: &[CellValue]) -> Result<std::collections::HashSet<i64>, String> {
    let mut out = std::collections::HashSet::new();
    for v in values {
        match v {
            CellValue::Number(n) => {
                out.insert(n.floor() as i64);
            }
            CellValue::Empty => {}
            CellValue::Error(e) => return Err(e.clone()),
            _ => return Err("#VALUE!".into()),
        }
    }
    Ok(out)
}

/// NETWORKDAYS core: working days in the inclusive range,
/// negative when end precedes start. Arithmetic over whole
/// weeks, so even a millennium range is O(holidays).
fn networkdays(
    start: i64,
    end: i64,
    weekend: [bool; 7],
    holidays: &std::collections::HashSet<i64>,
) -> Option<i64> {
    if start < 1 || end < 1 || start > 2_958_465 || end > 2_958_465 {
        return None;
    }
    let (lo, hi, sign) = if start <= end {
        (start, end, 1i64)
    } else {
        (end, start, -1i64)
    };
    let span = hi - lo + 1;
    let work_per_week = weekend.iter().filter(|&&w| !w).count() as i64;
    let mut count = (span / 7) * work_per_week;
    let mut day = lo + (span / 7) * 7;
    while day <= hi {
        if !weekend[serial_weekday_mon0(day)] {
            count += 1;
        }
        day += 1;
    }
    for &h in holidays {
        if h >= lo && h <= hi && !weekend[serial_weekday_mon0(h)] {
            count -= 1;
        }
    }
    Some(sign * count)
}

/// WORKDAY core: move `days` working days from start (either
/// direction), skipping weekends and holidays; the time
/// fraction is preserved and 0 returns the start unchanged.
fn workday(
    start: f64,
    days: i64,
    weekend: [bool; 7],
    holidays: &std::collections::HashSet<i64>,
) -> Option<f64> {
    if !start.is_finite() || start < 1.0 || days.abs() > 1_000_000 {
        return None;
    }
    let frac = start - start.floor();
    let mut day = start.floor() as i64;
    let step: i64 = if days >= 0 { 1 } else { -1 };
    let mut remaining = days.abs();
    while remaining > 0 {
        day += step;
        if !(1..=2_958_465).contains(&day) {
            return None;
        }
        if !weekend[serial_weekday_mon0(day)] && !holidays.contains(&day) {
            remaining -= 1;
        }
    }
    Some(day as f64 + frac)
}

/// WEEKNUM core: type 1 weeks start Sunday, type 2 Monday
/// (week 1 contains Jan 1 either way), type 21 is ISO 8601.
fn weeknum(serial: f64, ty: i64) -> Option<i64> {
    if !serial.is_finite() || serial < 1.0 {
        return None;
    }
    let day = serial.floor() as i64;
    let (y, m, d) = excel_serial_ymd(day);
    match ty {
        21 => {
            // ISO: the Thursday of this week fixes the ISO year.
            let epoch = days_from_civil(y, m, d);
            let mon0 = (epoch + 3).rem_euclid(7);
            let thursday = epoch + (3 - mon0);
            let (iso_year, _, _) = civil_from_days_sheet(thursday);
            let jan1 = days_from_civil(iso_year, 1, 1);
            Some((thursday - jan1) / 7 + 1)
        }
        1 | 2 => {
            let jan1_serial = excel_date_serial(y, 1, 1)?;
            // Weekday of Jan 1 in the chosen system (0 = first
            // day of a week): type 1 Sunday-first, type 2
            // Monday-first.
            let jan1_mon0 = serial_weekday_mon0(jan1_serial) as i64;
            let offset = if ty == 1 {
                (jan1_mon0 + 1) % 7
            } else {
                jan1_mon0
            };
            let doy = days_from_civil(y, m, d) - days_from_civil(y, 1, 1);
            Some((doy + offset) / 7 + 1)
        }
        _ => None,
    }
}

/// DATEDIF core: complete years/months/days between two
/// serials. Units Y, M, D, YM (months past whole years), YD
/// (days past whole years), MD (days past whole months).
fn datedif(start: f64, end: f64, unit: &str) -> Option<i64> {
    if !start.is_finite() || !end.is_finite() || start < 1.0 || end.floor() < start.floor() {
        return None;
    }
    let (sy, sm, sd) = excel_serial_ymd(start.floor() as i64);
    let (ey, em, ed) = excel_serial_ymd(end.floor() as i64);
    let total_days = end.floor() as i64 - start.floor() as i64;
    // Complete months: month difference, minus one when the
    // end day-of-month has not reached the start's (clamped to
    // the end month's length, so Jan 31 -> Feb 28 is a month).
    let mut months = (ey - sy) * 12 + em as i64 - sm as i64;
    if (ed as i64) < (sd as i64).min(days_in_month(ey, em) as i64) {
        months -= 1;
    }
    match unit {
        "D" => Some(total_days),
        "M" => Some(months),
        "Y" => Some(months / 12),
        "YM" => Some(months % 12),
        "YD" => {
            // Days since the most recent anniversary of start.
            let years = months / 12;
            let anniversary = add_months_serial(start.floor(), years * 12, false)?;
            Some(end.floor() as i64 - anniversary as i64)
        }
        "MD" => {
            let anchor = add_months_serial(start.floor(), months, false)?;
            Some(end.floor() as i64 - anchor as i64)
        }
        _ => None,
    }
}

fn month_from_name(name: &str) -> Option<u32> {
    // Exact English month names or abbreviations only: a
    // prefix rule would read "Marx" as March.
    let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
    let month = match n.as_str() {
        "jan" | "january" => 1,
        "feb" | "february" => 2,
        "mar" | "march" => 3,
        "apr" | "april" => 4,
        "may" => 5,
        "jun" | "june" => 6,
        "jul" | "july" => 7,
        "aug" | "august" => 8,
        "sep" | "sept" | "september" => 9,
        "oct" | "october" => 10,
        "nov" | "november" => 11,
        "dec" | "december" => 12,
        _ => return None,
    };
    Some(month)
}

/// Serial for a validated calendar date: no overflow
/// normalisation (DATEVALUE("2/30/2024") is #VALUE!, unlike
/// DATE(2024,2,30)), years before 1900 refused, and Excel's
/// fictitious 1900-02-29 kept as serial 60.
fn strict_date_serial(year: i64, month: i64, day: i64) -> Option<i64> {
    if !(1900..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let last = if (year, month) == (1900, 2) {
        29
    } else {
        days_in_month(year, month as u32) as i64
    };
    if !(1..=last).contains(&day) {
        return None;
    }
    excel_date_serial(year, month, day)
}

/// Two-digit years use Excel's 1930-2029 window
/// (00-29 -> 2000s, 30-99 -> 1900s).
fn expand_year(year: i64) -> i64 {
    if (0..=29).contains(&year) {
        year + 2000
    } else if (30..=99).contains(&year) {
        year + 1900
    } else {
        year
    }
}

/// DATEVALUE core, strict forms only (no time part):
/// `YYYY-MM-DD`, `YYYY/MM/DD`, `MM/DD/YYYY`, `DD-Mon-YYYY`,
/// `Mon DD, YYYY` and `DD Mon YYYY` (month names English,
/// any case). Locale is pinned: slash dates are month-first
/// and anything else is #VALUE! rather than a locale guess.
fn parse_datevalue_strict(text: &str) -> Option<i64> {
    let t = text.trim();
    let num = |s: &str| s.trim().parse::<i64>().ok();
    // YYYY-MM-DD and DD-Mon-YYYY
    let parts: Vec<&str> = t.split('-').collect();
    if parts.len() == 3 {
        if parts[0].trim().len() == 4 {
            if let (Some(y), Some(m), Some(d)) = (num(parts[0]), num(parts[1]), num(parts[2])) {
                return strict_date_serial(y, m, d);
            }
        }
        if let (Some(d), Some(m), Some(y)) =
            (num(parts[0]), month_from_name(parts[1]), num(parts[2]))
        {
            return strict_date_serial(expand_year(y), m as i64, d);
        }
    }
    // MM/DD/YYYY and YYYY/MM/DD
    let parts: Vec<&str> = t.split('/').collect();
    if parts.len() == 3 {
        if parts[0].trim().len() == 4 {
            if let (Some(y), Some(m), Some(d)) = (num(parts[0]), num(parts[1]), num(parts[2])) {
                return strict_date_serial(y, m, d);
            }
        }
        if let (Some(m), Some(d), Some(y)) = (num(parts[0]), num(parts[1]), num(parts[2])) {
            return strict_date_serial(expand_year(y), m, d);
        }
    }
    // Mon DD, YYYY / DD Mon YYYY
    let cleaned = t.replace(',', " ");
    let words: Vec<&str> = cleaned.split_whitespace().collect();
    if words.len() == 3 {
        if let (Some(m), Some(d), Some(y)) =
            (month_from_name(words[0]), num(words[1]), num(words[2]))
        {
            return strict_date_serial(expand_year(y), m as i64, d);
        }
        if let (Some(d), Some(m), Some(y)) =
            (num(words[0]), month_from_name(words[1]), num(words[2]))
        {
            return strict_date_serial(expand_year(y), m as i64, d);
        }
    }
    None
}

/// DATEVALUE: strict date text, with a trailing time part
/// ignored as in Excel (DATEVALUE("8/22/2008 6:35") is the
/// date serial).
fn parse_datevalue(text: &str) -> Option<i64> {
    let t = text.trim();
    if let Some(serial) = parse_datevalue_strict(t) {
        return Some(serial);
    }
    for (i, _) in t.match_indices(' ') {
        if parse_timevalue_strict(&t[i + 1..]).is_some() {
            if let Some(serial) = parse_datevalue_strict(&t[..i]) {
                return Some(serial);
            }
        }
    }
    None
}

/// TIMEVALUE core, strict form only (no date part):
/// `HH:MM[:SS[.fraction]]` with optional AM/PM.
fn parse_timevalue_strict(text: &str) -> Option<f64> {
    let mut t = text.trim().to_ascii_uppercase();
    let mut pm: Option<bool> = None;
    for suffix in ["AM", "PM"] {
        if let Some(stripped) = t.strip_suffix(suffix) {
            pm = Some(suffix == "PM");
            t = stripped.trim().to_string();
            break;
        }
    }
    let parts: Vec<&str> = t.split(':').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return None;
    }
    let mut h: i64 = parts[0].trim().parse().ok()?;
    let m: i64 = parts[1].trim().parse().ok()?;
    let sec: f64 = if parts.len() == 3 {
        parts[2].trim().parse().ok()?
    } else {
        0.0
    };
    if !(0..60).contains(&m) || !(0.0..60.0).contains(&sec) {
        return None;
    }
    match pm {
        Some(is_pm) => {
            if !(1..=12).contains(&h) {
                return None;
            }
            if is_pm && h != 12 {
                h += 12;
            }
            if !is_pm && h == 12 {
                h = 0;
            }
        }
        None => {
            if !(0..24).contains(&h) {
                return None;
            }
        }
    }
    Some((h as f64 * 3600.0 + m as f64 * 60.0 + sec) / 86_400.0)
}

/// TIMEVALUE: strict time text, with a leading date part
/// ignored as in Excel (TIMEVALUE("22-Aug-2008 6:35 AM")).
fn parse_timevalue(text: &str) -> Option<f64> {
    let t = text.trim();
    if let Some(frac) = parse_timevalue_strict(t) {
        return Some(frac);
    }
    for (i, _) in t.match_indices(' ') {
        if parse_datevalue_strict(&t[..i]).is_some() {
            if let Some(frac) = parse_timevalue_strict(&t[i + 1..]) {
                return Some(frac);
            }
        }
    }
    None
}

fn civil_from_days_sheet(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    #[derive(Clone, Copy, PartialEq)]
    enum Tok {
        Lit(char),
        AnyOne,
        AnySeq,
    }
    let mut toks: Vec<Tok> = Vec::new();
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '*' => toks.push(Tok::AnySeq),
            '?' => toks.push(Tok::AnyOne),
            '~' if matches!(chars.peek(), Some('*' | '?' | '~')) => {
                toks.push(Tok::Lit(chars.next().unwrap()));
            }
            c => toks.push(Tok::Lit(c)),
        }
    }
    let pat: Vec<Tok> = toks
        .into_iter()
        .flat_map(|t| match t {
            Tok::Lit(c) => c.to_lowercase().map(Tok::Lit).collect::<Vec<_>>(),
            other => vec![other],
        })
        .collect();
    let text: Vec<char> = text.chars().flat_map(|c| c.to_lowercase()).collect();
    let (mut p, mut t) = (0usize, 0usize);
    let (mut star, mut star_text) = (usize::MAX, 0usize);
    while t < text.len() {
        match pat.get(p) {
            Some(Tok::AnySeq) => {
                star = p;
                star_text = t;
                p += 1;
            }
            Some(Tok::AnyOne) => {
                p += 1;
                t += 1;
            }
            Some(Tok::Lit(c)) if *c == text[t] => {
                p += 1;
                t += 1;
            }
            _ if star != usize::MAX => {
                p = star + 1;
                star_text += 1;
                t = star_text;
            }
            _ => return false,
        }
    }
    while matches!(pat.get(p), Some(Tok::AnySeq)) {
        p += 1;
    }
    p == pat.len()
}

/// Whether a criteria pattern uses Excel wildcards: an
/// unescaped `*`/`?`, or a `~` escape of `*`, `?` or `~`
/// (so `a~*b` is the literal text `a*b`, not `a~*b`).
fn has_wildcard(pattern: &str) -> bool {
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '*' | '?' => return true,
            '~' if matches!(chars.peek(), Some('*' | '?' | '~')) => return true,
            _ => {}
        }
    }
    false
}

/// Database-family criteria test. Excel's database criteria
/// differ from COUNTIF in one place: plain text matches by
/// prefix, so the criterion `Dav` finds `David` (wildcards
/// in the criterion work, still prefix-anchored), while
/// `=Dav` — written in a cell as the formula `="=Dav"` —
/// demands the exact text. Comparison strings, numbers and
/// booleans behave exactly as in COUNTIF criteria.
fn database_criteria_matches(value: &CellValue, criteria: &CellValue) -> bool {
    if let (CellValue::Text(raw), CellValue::Text(text)) = (criteria, value) {
        let t = raw.trim();
        let comparison = t.starts_with(['>', '<', '=']);
        if !comparison && !t.is_empty() {
            return if has_wildcard(t) {
                wildcard_match(&format!("{t}*"), text)
            } else {
                text.to_lowercase().starts_with(&t.to_lowercase())
            };
        }
    }
    criteria_matches(value, criteria)
}

/// COUNTIF-family criteria test: a comparison string (">5",
/// ">=abc", "<>done", "=x") compares against the parsed operand;
/// any other criteria value is an equality test (numbers compare
/// numerically, text case-insensitively). Equality text criteria
/// support Excel wildcards (`*`, `?`, `~` escapes, text cells
/// only), `=` matches empty cells, `<>` non-empty ones, and a
/// `<>` comparison never matches an empty cell.
fn criteria_matches(value: &CellValue, criteria: &CellValue) -> bool {
    use std::cmp::Ordering;
    if let CellValue::Text(raw) = criteria {
        if raw.is_empty() {
            return matches!(value, CellValue::Empty)
                || matches!(value, CellValue::Text(v) if v.is_empty());
        }
        let t = raw.trim();
        if t == "=" {
            return matches!(value, CellValue::Empty);
        }
        if t == "<>" {
            return !matches!(value, CellValue::Empty);
        }
        // Wildcard equality: plain, `=pattern` or `<>pattern`.
        let (negated, pattern) = if let Some(rest) = t.strip_prefix("<>") {
            (true, rest.trim())
        } else if let Some(rest) = t.strip_prefix('=') {
            (false, rest.trim())
        } else {
            (false, t)
        };
        // Comparison criteria (">a*") compare literally; only
        // equality forms treat `*`/`?` as wildcards.
        let equality_form = !t.starts_with('>') && !(t.starts_with('<') && !negated);
        if equality_form && has_wildcard(pattern) {
            let hit = matches!(value, CellValue::Text(v) if wildcard_match(pattern, v));
            return if negated {
                !matches!(value, CellValue::Empty) && !hit
            } else {
                hit
            };
        }
        if negated && matches!(value, CellValue::Empty) {
            return false;
        }
        for (op, rest) in [
            (">=", &t[2.min(t.len())..]),
            ("<=", &t[2.min(t.len())..]),
            ("<>", &t[2.min(t.len())..]),
            (">", &t[1.min(t.len())..]),
            ("<", &t[1.min(t.len())..]),
            ("=", &t[1.min(t.len())..]),
        ] {
            if t.starts_with(op) {
                let operand = match rest.trim().parse::<f64>() {
                    Ok(n) => CellValue::Number(n),
                    Err(_) => CellValue::Text(rest.trim().to_string()),
                };
                // Criteria comparisons are type-aware, unlike
                // cell `>` (where text sorts above numbers):
                // ">=6" never matches the text "many", and
                // ">abc" never matches a number. Numeric text
                // still compares numerically; a cross-type
                // value only satisfies `<>`.
                let ord = match (&operand, value) {
                    (CellValue::Number(n), CellValue::Text(v)) => match v.trim().parse::<f64>() {
                        Ok(m) => m.partial_cmp(n).unwrap_or(Ordering::Equal),
                        Err(_) => return op == "<>",
                    },
                    (CellValue::Number(_), CellValue::Bool(_))
                    | (CellValue::Text(_), CellValue::Number(_) | CellValue::Bool(_)) => {
                        return op == "<>";
                    }
                    _ => match compare(value, &operand) {
                        Ok(ord) => ord,
                        Err(_) => return false,
                    },
                };
                return match op {
                    ">=" => ord != Ordering::Less,
                    "<=" => ord != Ordering::Greater,
                    "<>" => ord != Ordering::Equal,
                    ">" => ord == Ordering::Greater,
                    "<" => ord == Ordering::Less,
                    _ => ord == Ordering::Equal,
                };
            }
        }
    }
    compare(value, criteria)
        .map(|o| o == Ordering::Equal)
        .unwrap_or(false)
}

fn compare(l: &CellValue, r: &CellValue) -> Result<std::cmp::Ordering, String> {
    use std::cmp::Ordering;
    match (l, r) {
        (CellValue::Error(e), _) | (_, CellValue::Error(e)) => Err(e.clone()),
        (CellValue::Number(a), CellValue::Number(b)) => {
            Ok(a.partial_cmp(b).unwrap_or(Ordering::Equal))
        }
        (CellValue::Text(a), CellValue::Text(b)) => Ok(a.to_lowercase().cmp(&b.to_lowercase())),
        (CellValue::Bool(a), CellValue::Bool(b)) => Ok(a.cmp(b)),
        (CellValue::Empty, CellValue::Empty) => Ok(Ordering::Equal),
        (CellValue::Empty, CellValue::Number(b)) => {
            Ok(0f64.partial_cmp(b).unwrap_or(Ordering::Equal))
        }
        (CellValue::Number(a), CellValue::Empty) => {
            Ok(a.partial_cmp(&0.0).unwrap_or(Ordering::Equal))
        }
        _ => Ok(l.display().to_lowercase().cmp(&r.display().to_lowercase())),
    }
}

/// Rewrite defined-name references in a formula (rename):
/// whole identifier tokens matching `old` case-insensitively,
/// outside string literals and not function calls, become
/// `new`. Cell refs never match (a valid name is never a ref).
fn rename_in_formula(formula: &str, old: &str, new: &str) -> String {
    let chars: Vec<char> = formula.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    // Inside an array constant `{...}` nothing is a name:
    // copy verbatim (a string element is still copied by the
    // '"' branch, so braces inside strings never count).
    let mut array_depth = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c != '"' && (array_depth > 0 || c == '{') {
            if c == '{' {
                array_depth += 1;
            } else if c == '}' {
                array_depth = array_depth.saturating_sub(1);
            }
            out.push(c);
            i += 1;
        } else if c == '\'' {
            // Quoted sheet name 'My Sheet'! — verbatim; the ref
            // after ! still shifts (relative cross-sheet ref).
            out.push(c);
            i += 1;
            while i < chars.len() {
                out.push(chars[i]);
                if chars[i] == '\'' {
                    i += 1;
                    if chars.get(i) == Some(&'\'') {
                        out.push('\'');
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
        } else if c == '"' {
            out.push(c);
            i += 1;
            while i < chars.len() {
                out.push(chars[i]);
                if chars[i] == '"' {
                    i += 1;
                    if chars.get(i) == Some(&'"') {
                        out.push('"');
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
        } else if c.is_ascii_alphabetic() || c == '_' || c == '\\' {
            let start = i;
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric() || matches!(chars[i], '_' | '.' | '\\'))
            {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            if word.eq_ignore_ascii_case(old) && chars.get(i) != Some(&'(') {
                out.push_str(new);
            } else {
                out.push_str(&word);
            }
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// Translate a formula for copy/paste/fill: relative axes of
/// each ref shift by (`dcol`, `drow`), `$`-anchored axes stay
/// (and keep their `$`), a ref pushed off the grid becomes
/// `#REF!` (a range with either endpoint off-grid collapses
/// to one `#REF!`). Function names, defined names, booleans
/// and string literals are copied verbatim.

/// Rewrite every formula operand inside a validation kind
/// (row/column insert/delete), mirroring CF operand shifting.
fn dv_shift_kind(kind: &mut DvKind, mut shift: impl FnMut(&str) -> String) {
    match kind {
        DvKind::Whole {
            formula1, formula2, ..
        }
        | DvKind::Decimal {
            formula1, formula2, ..
        }
        | DvKind::Date {
            formula1, formula2, ..
        }
        | DvKind::Time {
            formula1, formula2, ..
        }
        | DvKind::TextLength {
            formula1, formula2, ..
        } => {
            *formula1 = shift(formula1);
            if let Some(f2) = formula2 {
                *f2 = shift(f2);
            }
        }
        DvKind::Custom { formula } => *formula = shift(formula),
        DvKind::List { .. } | DvKind::ListRange { .. } => {}
    }
}

fn translate_formula(formula: &str, dcol: i64, drow: i64) -> String {
    enum Part {
        Text(String),
        Ref {
            addr: CellAddr,
            col_abs: bool,
            row_abs: bool,
        },
    }
    let chars: Vec<char> = formula.chars().collect();
    let mut parts: Vec<Part> = Vec::new();
    let mut lit = String::new();
    let mut i = 0usize;
    // Array constants hold no refs: verbatim, strings aside.
    let mut array_depth = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c != '"' && (array_depth > 0 || c == '{') {
            if c == '{' {
                array_depth += 1;
            } else if c == '}' {
                array_depth = array_depth.saturating_sub(1);
            }
            lit.push(c);
            i += 1;
        } else if c == '\'' {
            // Quoted sheet name 'My Sheet'! — verbatim; the ref
            // after ! still shifts (relative cross-sheet ref).
            lit.push(c);
            i += 1;
            while i < chars.len() {
                lit.push(chars[i]);
                if chars[i] == '\'' {
                    i += 1;
                    if chars.get(i) == Some(&'\'') {
                        lit.push('\'');
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
        } else if c == '"' {
            // String literal, with "" as an escaped quote.
            lit.push(c);
            i += 1;
            while i < chars.len() {
                lit.push(chars[i]);
                if chars[i] == '"' {
                    i += 1;
                    if chars.get(i) == Some(&'"') {
                        lit.push('"');
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
        } else if c.is_ascii_alphabetic() || c == '$' || c == '_' {
            let start = i;
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric() || matches!(chars[i], '$' | '_' | '.'))
            {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            // Sheet qualifier Sheet2! or 3-D Sheet1:Sheet3! —
            // the name is not a ref even when ref-shaped
            // (Sheet1); copy verbatim, the following ref shifts.
            if chars.get(i) == Some(&'!') {
                lit.push_str(&word);
                lit.push('!');
                i += 1;
                continue;
            }
            if chars.get(i) == Some(&':') {
                let mut j = i + 1;
                while j < chars.len()
                    && (chars[j].is_ascii_alphanumeric() || matches!(chars[j], '$' | '_' | '.'))
                {
                    j += 1;
                }
                if j > i + 1 && chars.get(j) == Some(&'!') {
                    lit.extend(&chars[start..=j]);
                    i = j + 1;
                    continue;
                }
            }
            // A following '(' makes it a function name (LOG10,
            // _xlfn.XLOOKUP); otherwise only the strict
            // [$]COL[$]ROW shape is a ref (TRUE, names stay).
            // A '(' makes it a function name (LOG10,
            // _xlfn.XLOOKUP); a preceding digit/dot makes it
            // part of a number (1E5), not a ref.
            let in_number =
                start > 0 && (chars[start - 1].is_ascii_digit() || chars[start - 1] == '.');
            let parsed = if chars.get(i) == Some(&'(') || in_number {
                None
            } else {
                parse_anchored_ref(&word)
            };
            match parsed {
                Some((addr, col_abs, row_abs)) => {
                    if !lit.is_empty() {
                        parts.push(Part::Text(std::mem::take(&mut lit)));
                    }
                    parts.push(Part::Ref {
                        addr,
                        col_abs,
                        row_abs,
                    });
                }
                None => lit.push_str(&word),
            }
        } else {
            lit.push(c);
            i += 1;
        }
    }
    if !lit.is_empty() {
        parts.push(Part::Text(lit));
    }
    let shift = |addr: CellAddr, col_abs: bool, row_abs: bool| -> Option<String> {
        let col = if col_abs {
            i64::from(addr.col)
        } else {
            i64::from(addr.col) + dcol
        };
        let row = if row_abs {
            i64::from(addr.row)
        } else {
            i64::from(addr.row) + drow
        };
        if col < 0 || row < 0 || col > i64::from(u32::MAX) || row > i64::from(u32::MAX) {
            return None;
        }
        Some(format!(
            "{}{}{}{}",
            if col_abs { "$" } else { "" },
            CellAddr::col_letters(col as u32),
            if row_abs { "$" } else { "" },
            row + 1
        ))
    };
    let mut out = String::new();
    let mut idx = 0usize;
    while idx < parts.len() {
        match &parts[idx] {
            Part::Text(t) => out.push_str(t),
            Part::Ref {
                addr,
                col_abs,
                row_abs,
            } => {
                let mine = shift(*addr, *col_abs, *row_abs);
                // Range pair Ref ':' Ref?
                let other = match (parts.get(idx + 1), parts.get(idx + 2)) {
                    (
                        Some(Part::Text(t)),
                        Some(Part::Ref {
                            addr: o,
                            col_abs: oc,
                            row_abs: orow,
                        }),
                    ) if t == ":" => Some(shift(*o, *oc, *orow)),
                    _ => None,
                };
                match (mine, other) {
                    (Some(m), Some(Some(o))) => {
                        out.push_str(&m);
                        out.push(':');
                        out.push_str(&o);
                        idx += 2;
                    }
                    (Some(m), None) => out.push_str(&m),
                    // Standalone off-grid, or a range with an
                    // off-grid endpoint: one honest #REF!.
                    (_, Some(_)) => {
                        out.push_str("#REF!");
                        idx += 2;
                    }
                    (None, None) => out.push_str("#REF!"),
                }
            }
        }
        idx += 1;
    }
    out
}

/// Parse `[$]COL[$]ROW` strictly; `None` for anything else
/// (function/defined names, booleans, row 0).
fn parse_anchored_ref(word: &str) -> Option<(CellAddr, bool, bool)> {
    let rest = word.strip_prefix('$');
    let col_abs = rest.is_some();
    let rest = rest.unwrap_or(word);
    let split = rest.find(|c: char| !c.is_ascii_alphabetic())?;
    let (letters, rest) = rest.split_at(split);
    if letters.is_empty() {
        return None;
    }
    let digits = rest.strip_prefix('$');
    let row_abs = digits.is_some();
    let digits = digits.unwrap_or(rest);
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let addr = CellAddr::parse(&format!("{letters}{digits}"))?;
    Some((addr, col_abs, row_abs))
}

/// Rewrite every cell ref in a formula through `f`. `f` receives
/// the ref and, for a range endpoint (`A1:B2`), the other
/// endpoint; returning `None` writes `#REF!` (a range whose both
/// endpoints die collapses to a single `#REF!`). Function names
/// and string literals are copied verbatim; `$` absolute markers
/// are dropped, matching the existing insert-row behaviour.
fn rewrite_refs(
    formula: &str,
    f: impl Fn(CellAddr, Option<CellAddr>) -> Option<CellAddr>,
) -> String {
    // Tokenise into literal text and refs first so range pairs
    // can see each other.
    enum Part {
        Text(String),
        Ref(CellAddr),
    }
    let chars: Vec<char> = formula.chars().collect();
    let mut parts: Vec<Part> = Vec::new();
    let mut lit = String::new();
    let mut i = 0usize;
    // A ref right after `Sheet!` belongs to that sheet:
    // insert/delete on this sheet must not move it (a
    // self-qualified ref is likewise left alone — named
    // limitation). Track the qualifier for one word.
    let mut qualified = false;
    // Array constants hold no refs: verbatim, strings aside
    // (the '"' branch below still copies string elements).
    let mut array_depth = 0usize;
    while i < chars.len() {
        if chars[i] != '"' && (array_depth > 0 || chars[i] == '{') {
            if chars[i] == '{' {
                array_depth += 1;
            } else if chars[i] == '}' {
                array_depth = array_depth.saturating_sub(1);
            }
            lit.push(chars[i]);
            i += 1;
        } else if chars[i] == '\'' {
            // Quoted sheet name, verbatim incl. the '!'.
            lit.push(chars[i]);
            i += 1;
            while i < chars.len() {
                lit.push(chars[i]);
                if chars[i] == '\'' {
                    i += 1;
                    if chars.get(i) == Some(&'\'') {
                        lit.push('\'');
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            if chars.get(i) == Some(&'!') {
                lit.push('!');
                i += 1;
                qualified = true;
            }
        } else if chars[i].is_ascii_alphabetic() || chars[i] == '$' {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '$') {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            if chars.get(i) == Some(&'!') {
                // Sheet qualifier (even ref-shaped: Sheet1!).
                lit.push_str(&word);
                lit.push('!');
                i += 1;
                qualified = true;
                continue;
            }
            if chars.get(i) == Some(&':') && !qualified {
                // 3-D qualifier Sheet1:Sheet3! — verbatim.
                let mut j = i + 1;
                while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '$') {
                    j += 1;
                }
                if j > i + 1 && chars.get(j) == Some(&'!') {
                    lit.extend(&chars[start..=j]);
                    i = j + 1;
                    qualified = true;
                    continue;
                }
            }
            if qualified {
                // The qualified ref/range-endpoint itself:
                // verbatim, but a following :B2 endpoint is
                // part of the same qualified range.
                lit.push_str(&word);
                qualified = chars.get(i) == Some(&':');
                continue;
            }
            if chars.get(i) != Some(&'(') {
                if let Some(addr) = CellAddr::parse(&word) {
                    if !lit.is_empty() {
                        parts.push(Part::Text(std::mem::take(&mut lit)));
                    }
                    parts.push(Part::Ref(addr));
                    continue;
                }
            }
            lit.push_str(&word);
        } else if chars[i] == '"' {
            lit.push(chars[i]);
            i += 1;
            while i < chars.len() {
                lit.push(chars[i]);
                if chars[i] == '"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
        } else {
            if chars[i] != ':' {
                qualified = false;
            }
            lit.push(chars[i]);
            i += 1;
        }
    }
    if !lit.is_empty() {
        parts.push(Part::Text(lit));
    }
    let mut out = String::new();
    let mut idx = 0usize;
    while idx < parts.len() {
        match &parts[idx] {
            Part::Text(t) => out.push_str(t),
            Part::Ref(addr) => {
                // Range pair Ref ':' Ref?
                let other = match (parts.get(idx + 1), parts.get(idx + 2)) {
                    (Some(Part::Text(t)), Some(Part::Ref(o))) if t == ":" => Some(*o),
                    _ => None,
                };
                let prev_other = if idx >= 2 {
                    match (&parts[idx - 2], &parts[idx - 1]) {
                        (Part::Ref(o), Part::Text(t)) if t == ":" => Some(*o),
                        _ => None,
                    }
                } else {
                    None
                };
                match f(*addr, other.or(prev_other)) {
                    Some(new) => out.push_str(&new.name()),
                    None => {
                        out.push_str("#REF!");
                        if other.is_some() {
                            // Skip ':' and the other endpoint if it
                            // also dies; if it survives, the range
                            // becomes just that endpoint.
                            if f(other.unwrap(), Some(*addr)).is_none() {
                                idx += 2;
                            } else {
                                idx += 1; // drop ':' only
                            }
                        }
                    }
                }
            }
        }
        idx += 1;
    }
    out
}

/// Rewrite refs in a formula when rows at/after `at_row` shift by
/// `d_row` (insert-row).
fn shift_formula_refs(formula: &str, _d_col: i64, at_row: u32, d_row: i64) -> String {
    rewrite_refs(formula, |addr, _| {
        if addr.row >= at_row {
            Some(CellAddr::new(
                addr.col,
                (addr.row as i64 + d_row).max(0) as u32,
            ))
        } else {
            Some(addr)
        }
    })
}

fn csv_field(v: &str) -> String {
    if v.contains(',') || v.contains('"') || v.contains('\n') {
        format!("\"{}\"", v.replace('"', "\"\""))
    } else {
        v.to_string()
    }
}

fn parse_csv(csv: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut chars = csv.chars().peekable();
    let mut in_quotes = false;
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    field.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' if field.is_empty() => in_quotes = true,
                ',' => row.push(std::mem::take(&mut field)),
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut row));
                }
                '\r' => {}
                _ => field.push(c),
            }
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn val(s: &Sheet, addr: &str) -> CellValue {
        s.value(CellAddr::parse(addr).unwrap())
    }
    fn num(s: &Sheet, addr: &str) -> f64 {
        match val(s, addr) {
            CellValue::Number(n) => n,
            other => panic!("{addr} = {other:?}"),
        }
    }

    #[test]
    fn addr_parse_and_letters() {
        assert_eq!(CellAddr::parse("A1"), Some(CellAddr::new(0, 0)));
        assert_eq!(CellAddr::parse("$bc$27"), Some(CellAddr::new(54, 26)));
        assert_eq!(CellAddr::new(54, 26).name(), "BC27");
        assert_eq!(CellAddr::parse("A0"), None);
        assert_eq!(CellAddr::parse("1A"), None);
        assert_eq!(CellAddr::col_letters(25), "Z");
        assert_eq!(CellAddr::col_letters(26), "AA");
    }

    #[test]
    fn arithmetic_precedence_and_parens() {
        let mut s = Sheet::new("t");
        s.set(CellAddr::new(0, 0), "=1+2*3");
        s.set(CellAddr::new(0, 1), "=(1+2)*3");
        s.set(CellAddr::new(0, 2), "=2^3^2");
        s.set(CellAddr::new(0, 3), "=-4+10%");
        assert_eq!(num(&s, "A1"), 7.0);
        assert_eq!(num(&s, "A2"), 9.0);
        assert_eq!(num(&s, "A3"), 512.0);
        assert!((num(&s, "A4") - -3.9).abs() < 1e-9);
    }

    #[test]
    fn refs_ranges_and_recalc() {
        let mut s = Sheet::new("t");
        s.set(CellAddr::parse("A1").unwrap(), "10");
        s.set(CellAddr::parse("A2").unwrap(), "20");
        s.set(CellAddr::parse("A3").unwrap(), "=SUM(A1:A2)");
        s.set(CellAddr::parse("B1").unwrap(), "=A3*2");
        assert_eq!(num(&s, "B1"), 60.0);
        s.set(CellAddr::parse("A1").unwrap(), "5");
        assert_eq!(num(&s, "A3"), 25.0);
        assert_eq!(num(&s, "B1"), 50.0);
        assert_eq!(
            s.precedents(CellAddr::parse("A3").unwrap()),
            vec!["A1", "A2"]
        );
    }

    #[test]
    fn functions_if_text_and_logic() {
        let mut s = Sheet::new("t");
        s.set(CellAddr::parse("A1").unwrap(), "=IF(3>2,\"yes\",\"no\")");
        s.set(
            CellAddr::parse("A2").unwrap(),
            "=UPPER(\"crab\")&\"-\"&LEN(\"office\")",
        );
        s.set(CellAddr::parse("A3").unwrap(), "=ROUND(3.14159,2)");
        s.set(CellAddr::parse("A4").unwrap(), "=AND(TRUE,1=1,NOT(FALSE))");
        s.set(CellAddr::parse("A5").unwrap(), "=IFERROR(1/0,-1)");
        s.set(CellAddr::parse("A6").unwrap(), "=AVERAGE(2,4,9)");
        s.set(
            CellAddr::parse("A7").unwrap(),
            "=LEFT(\"harbor\",3)&RIGHT(\"harbor\",2)&MID(\"harbor\",2,2)",
        );
        assert_eq!(val(&s, "A1"), CellValue::Text("yes".into()));
        assert_eq!(val(&s, "A2"), CellValue::Text("CRAB-6".into()));
        assert!((num(&s, "A3") - 3.14).abs() < 1e-9);
        assert_eq!(val(&s, "A4"), CellValue::Bool(true));
        assert_eq!(num(&s, "A5"), -1.0);
        assert_eq!(num(&s, "A6"), 5.0);
        assert_eq!(val(&s, "A7"), CellValue::Text("harorar".into()));
    }

    #[test]
    fn leap2_lazy_forms_and_textjoin() {
        let mut s = Sheet::new("t");
        s.set(CellAddr::parse("A1").unwrap(), "alpha");
        s.set(CellAddr::parse("A2").unwrap(), "");
        s.set(CellAddr::parse("A3").unwrap(), "gamma");
        s.set(
            CellAddr::parse("B1").unwrap(),
            "=TEXTJOIN(\", \",TRUE,A1:A3,\"delta\")",
        );
        s.set(
            CellAddr::parse("B2").unwrap(),
            "=TEXTJOIN(\"-\",FALSE,A1:A3)",
        );
        // IFS is lazy: the error branch is never evaluated.
        s.set(
            CellAddr::parse("B3").unwrap(),
            "=IFS(1>2,1/0,2>1,\"hit\",TRUE,\"miss\")",
        );
        s.set(CellAddr::parse("B4").unwrap(), "=IFS(FALSE,1)");
        // IFNA catches only #N/A, IFERROR catches everything.
        s.set(
            CellAddr::parse("B5").unwrap(),
            "=IFNA(VLOOKUP(\"zz\",A1:A3,1,FALSE),\"none\")",
        );
        s.set(CellAddr::parse("B6").unwrap(), "=IFNA(1/0,\"none\")");
        assert_eq!(val(&s, "B1"), CellValue::Text("alpha, gamma, delta".into()));
        assert_eq!(val(&s, "B2"), CellValue::Text("alpha--gamma".into()));
        assert_eq!(val(&s, "B3"), CellValue::Text("hit".into()));
        assert_eq!(val(&s, "B4"), CellValue::Error("#N/A".into()));
        assert_eq!(val(&s, "B5"), CellValue::Text("none".into()));
        assert_eq!(val(&s, "B6"), CellValue::Error("#DIV/0!".into()));
    }

    #[test]
    fn leap2_rounding_text_and_info_functions() {
        let mut s = Sheet::new("t");
        let cases: &[(&str, &str)] = &[
            ("A1", "=ROUNDUP(3.14159,2)"),
            ("A2", "=ROUNDDOWN(-3.99,0)"),
            ("A3", "=INT(-3.1)"),
            ("A4", "=SIGN(-42)+SIGN(0)+SIGN(7)"),
            ("A5", "=CEILING(4.1,2)+FLOOR(4.9,2)"),
            ("A6", "=GCD(24,36,60)+LCM(4,6)"),
            ("A7", "=SUBSTITUTE(\"a-b-a\",\"a\",\"x\",2)"),
            ("A8", "=REPT(\"ab\",3)&PROPER(\"hELLO world\")"),
            ("A9", "=FIND(\"b\",\"abcabc\",3)+SEARCH(\"B*\",\"abc\")"),
            ("B1", "=EXACT(\"Crab\",\"crab\")"),
            ("B2", "=CHAR(65)&CODE(\"Z\")"),
            ("B3", "=VALUE(\"(1,234.5)\")+VALUE(\"50%\")"),
            ("B4", "=COUNTBLANK(A1:A3)"),
            ("B5", "=ISNUMBER(3)&ISTEXT(\"x\")&ISERROR(1/0)&ISNA(NA())"),
        ];
        // NA() is not implemented; use a lookup miss instead.
        for (addr, f) in cases {
            let f = f.replace("NA()", "VLOOKUP(\"zz\",A1:A3,1,FALSE)");
            s.set(CellAddr::parse(addr).unwrap(), &f);
        }
        assert!((num(&s, "A1") - 3.15).abs() < 1e-9);
        assert_eq!(num(&s, "A2"), -3.0);
        assert_eq!(num(&s, "A3"), -4.0);
        assert_eq!(num(&s, "A4"), 0.0);
        assert_eq!(num(&s, "A5"), 10.0);
        assert_eq!(num(&s, "A6"), 24.0);
        assert_eq!(val(&s, "A7"), CellValue::Text("a-b-x".into()));
        assert_eq!(val(&s, "A8"), CellValue::Text("abababHello World".into()));
        assert_eq!(num(&s, "A9"), 7.0);
        assert_eq!(val(&s, "B1"), CellValue::Bool(false));
        assert_eq!(val(&s, "B2"), CellValue::Text("A90".into()));
        assert!((num(&s, "B3") - -1234.0).abs() < 1e-9);
        assert_eq!(num(&s, "B4"), 0.0);
        assert_eq!(val(&s, "B5"), CellValue::Text("TRUETRUETRUETRUE".into()));
        // Caps and honest errors.
        s.set(CellAddr::parse("C1").unwrap(), "=REPT(\"x\",40000)");
        s.set(CellAddr::parse("C2").unwrap(), "=FIND(\"z\",\"abc\")");
        s.set(CellAddr::parse("C3").unwrap(), "=CEILING(1,-2)");
        assert_eq!(val(&s, "C1"), CellValue::Error("#VALUE!".into()));
        assert_eq!(val(&s, "C2"), CellValue::Error("#VALUE!".into()));
        assert_eq!(val(&s, "C3"), CellValue::Error("#NUM!".into()));
    }

    #[test]
    fn leap2_date_serial_functions() {
        let mut s = Sheet::new("t");
        s.set(CellAddr::parse("A1").unwrap(), "=DATE(2023,1,1)");
        s.set(CellAddr::parse("A2").unwrap(), "=DATE(1900,2,29)");
        s.set(CellAddr::parse("A3").unwrap(), "=DATE(2023,13,32)");
        s.set(
            CellAddr::parse("A4").unwrap(),
            "=YEAR(A1)&\"-\"&MONTH(A1)&\"-\"&DAY(A1)",
        );
        s.set(CellAddr::parse("A5").unwrap(), "=WEEKDAY(A1)");
        s.set(CellAddr::parse("A6").unwrap(), "=WEEKDAY(A1,2)");
        s.set(
            CellAddr::parse("A7").unwrap(),
            "=YEAR(DATE(2024,2,29))&MONTH(DATE(2024,2,29))&DAY(DATE(2024,2,29))",
        );
        s.set(CellAddr::parse("A8").unwrap(), "=DATE(1800,1,1)");
        assert_eq!(num(&s, "A1"), 44927.0);
        assert_eq!(num(&s, "A2"), 60.0);
        // 2023-13-32 normalises to 2024-02-01.
        assert_eq!(num(&s, "A3"), 45323.0);
        assert_eq!(val(&s, "A4"), CellValue::Text("2023-1-1".into()));
        assert_eq!(num(&s, "A5"), 1.0); // Sunday
        assert_eq!(num(&s, "A6"), 7.0); // Monday=1 form
        assert_eq!(val(&s, "A7"), CellValue::Text("2024229".into()));
        // Year 1800 reads as 3800 in Excel (0..=1899 add 1900),
        // so this is a valid far-future serial, not an error.
        assert!(num(&s, "A8") > 44927.0);
    }

    #[test]
    fn leap4_date_time_workday_functions() {
        let mut s = Sheet::new("t");
        let set = |s: &mut Sheet, addr: &str, f: &str| {
            s.set(CellAddr::parse(addr).unwrap(), f);
        };
        // TIME / HOUR / MINUTE / SECOND, with overflow wrap.
        set(&mut s, "A1", "=TIME(13,30,15)");
        set(&mut s, "A2", "=HOUR(A1)&\":\"&MINUTE(A1)&\":\"&SECOND(A1)");
        set(&mut s, "A3", "=HOUR(TIME(27,0,0))");
        set(&mut s, "A4", "=TIME(-1,0,0)");
        // EDATE clamps Jan 31 -> Feb 29 (2024 leap); EOMONTH.
        set(&mut s, "B1", "=EDATE(DATE(2024,1,31),1)");
        set(&mut s, "B2", "=EOMONTH(DATE(2024,1,15),1)");
        set(&mut s, "B3", "=EDATE(DATE(2024,3,31),-1)");
        set(&mut s, "B4", "=DAYS(DATE(2024,1,8),DATE(2024,1,1))");
        // 2024-01-01 is a Monday; Jan 1..7 has 5 workdays.
        set(&mut s, "C1", "=NETWORKDAYS(DATE(2024,1,1),DATE(2024,1,7))");
        set(
            &mut s,
            "C2",
            "=NETWORKDAYS(DATE(2024,1,1),DATE(2024,1,7),DATE(2024,1,1))",
        );
        set(&mut s, "C3", "=NETWORKDAYS(DATE(2024,1,7),DATE(2024,1,1))");
        // Holiday on a weekend must not double-subtract.
        set(
            &mut s,
            "C4",
            "=NETWORKDAYS(DATE(2024,1,1),DATE(2024,1,7),DATE(2024,1,6))",
        );
        // INTL: Friday/Saturday weekend (code 7) -> Sun..Thu work.
        set(
            &mut s,
            "C5",
            "=NETWORKDAYS.INTL(DATE(2024,1,1),DATE(2024,1,7),7)",
        );
        set(
            &mut s,
            "C6",
            "=NETWORKDAYS.INTL(DATE(2024,1,1),DATE(2024,1,7),\"0000011\")",
        );
        // WORKDAY: Fri Jan 5 + 1 = Mon Jan 8; holiday pushes on.
        set(&mut s, "D1", "=WORKDAY(DATE(2024,1,5),1)");
        set(&mut s, "D2", "=WORKDAY(DATE(2024,1,5),1,DATE(2024,1,8))");
        set(&mut s, "D3", "=WORKDAY(DATE(2024,1,8),-1)");
        set(&mut s, "D4", "=WORKDAY(DATE(2024,1,6),0)");
        // Week numbers.
        set(&mut s, "E1", "=WEEKNUM(DATE(2024,1,1))");
        set(&mut s, "E2", "=WEEKNUM(DATE(2024,1,7))");
        set(&mut s, "E3", "=ISOWEEKNUM(DATE(2023,1,1))");
        set(&mut s, "E4", "=ISOWEEKNUM(DATE(2024,1,1))");
        set(&mut s, "E5", "=WEEKNUM(DATE(2024,1,1),21)");
        // DATEDIF 2020-01-15 -> 2024-03-20.
        set(
            &mut s,
            "F1",
            "=DATEDIF(DATE(2020,1,15),DATE(2024,3,20),\"Y\")",
        );
        set(
            &mut s,
            "F2",
            "=DATEDIF(DATE(2020,1,15),DATE(2024,3,20),\"M\")",
        );
        set(
            &mut s,
            "F3",
            "=DATEDIF(DATE(2020,1,15),DATE(2024,3,20),\"YM\")",
        );
        set(
            &mut s,
            "F4",
            "=DATEDIF(DATE(2020,1,15),DATE(2024,3,20),\"MD\")",
        );
        set(
            &mut s,
            "F5",
            "=DATEDIF(DATE(2020,1,15),DATE(2024,3,20),\"YD\")",
        );
        set(
            &mut s,
            "F6",
            "=DATEDIF(DATE(2024,1,1),DATE(2020,1,1),\"Y\")",
        );
        // DATEVALUE / TIMEVALUE.
        set(&mut s, "G1", "=DATEVALUE(\"2024-01-01\")");
        set(&mut s, "G2", "=DATEVALUE(\"01/01/2024\")");
        set(&mut s, "G3", "=DATEVALUE(\"1-Jan-2024\")");
        set(&mut s, "G4", "=DATEVALUE(\"Jan 1, 2024\")");
        set(&mut s, "G5", "=TIMEVALUE(\"13:30\")");
        set(&mut s, "G6", "=TIMEVALUE(\"1:30 PM\")");
        set(&mut s, "G7", "=DATEVALUE(\"not a date\")");

        assert!((num(&s, "A1") - (13.5 * 3600.0 + 15.0) / 86_400.0).abs() < 1e-12);
        assert_eq!(val(&s, "A2"), CellValue::Text("13:30:15".into()));
        assert_eq!(num(&s, "A3"), 3.0);
        assert_eq!(val(&s, "A4"), CellValue::Error("#NUM!".into()));
        assert_eq!(num(&s, "B1"), num(&s, "B2")); // both 2024-02-29
        assert_eq!(num(&s, "B3"), 45351.0); // 2024-02-29
        assert_eq!(num(&s, "B4"), 7.0);
        assert_eq!(num(&s, "C1"), 5.0);
        assert_eq!(num(&s, "C2"), 4.0);
        assert_eq!(num(&s, "C3"), -5.0);
        assert_eq!(num(&s, "C4"), 5.0);
        assert_eq!(num(&s, "C5"), 5.0); // Mon-Thu + Sun
        assert_eq!(num(&s, "C6"), 5.0);
        assert_eq!(num(&s, "D1"), 45299.0); // 2024-01-08
        assert_eq!(num(&s, "D2"), 45300.0);
        assert_eq!(num(&s, "D3"), 45296.0); // 2024-01-05
        assert_eq!(num(&s, "D4"), 45297.0); // Saturday, unchanged
        assert_eq!(num(&s, "E1"), 1.0);
        assert_eq!(num(&s, "E2"), 2.0);
        assert_eq!(num(&s, "E3"), 52.0);
        assert_eq!(num(&s, "E4"), 1.0);
        assert_eq!(num(&s, "E5"), 1.0);
        assert_eq!(num(&s, "F1"), 4.0);
        assert_eq!(num(&s, "F2"), 50.0);
        assert_eq!(num(&s, "F3"), 2.0);
        assert_eq!(num(&s, "F4"), 5.0);
        assert_eq!(num(&s, "F5"), 65.0);
        assert_eq!(val(&s, "F6"), CellValue::Error("#NUM!".into()));
        assert_eq!(num(&s, "G1"), 45292.0);
        assert_eq!(num(&s, "G2"), 45292.0);
        assert_eq!(num(&s, "G3"), 45292.0);
        assert_eq!(num(&s, "G4"), 45292.0);
        assert!((num(&s, "G5") - 13.5 / 24.0).abs() < 1e-12);
        assert!((num(&s, "G6") - 13.5 / 24.0).abs() < 1e-12);
        assert_eq!(val(&s, "G7"), CellValue::Error("#VALUE!".into()));
    }

    #[test]
    fn errors_and_cycle_detection() {
        let mut s = Sheet::new("t");
        s.set(CellAddr::parse("A1").unwrap(), "=1/0");
        s.set(CellAddr::parse("A2").unwrap(), "=NOPE(1)");
        s.set(CellAddr::parse("B1").unwrap(), "=B2+1");
        s.set(CellAddr::parse("B2").unwrap(), "=B1+1");
        s.set(CellAddr::parse("C1").unwrap(), "=A1+1");
        assert_eq!(val(&s, "A1"), CellValue::Error("#DIV/0!".into()));
        assert_eq!(val(&s, "A2"), CellValue::Error("#NAME?".into()));
        assert_eq!(val(&s, "B1"), CellValue::Error("#CYCLE!".into()));
        assert_eq!(val(&s, "C1"), CellValue::Error("#DIV/0!".into()));
    }

    #[test]
    fn literal_parsing_and_formats() {
        let mut s = Sheet::new("t");
        s.set(CellAddr::parse("A1").unwrap(), "$1,234.5");
        s.set(CellAddr::parse("A2").unwrap(), "25%");
        s.set(CellAddr::parse("A3").unwrap(), "TRUE");
        assert_eq!(num(&s, "A1"), 1234.5);
        assert_eq!(num(&s, "A2"), 0.25);
        assert_eq!(val(&s, "A3"), CellValue::Bool(true));
        assert_eq!(
            NumFmt::Currency.format(&CellValue::Number(-12.5)),
            "-$12.50"
        );
        assert_eq!(NumFmt::Percent.format(&CellValue::Number(0.256)), "25.6%");
        assert_eq!(
            NumFmt::Thousands.format(&CellValue::Number(1234567.0)),
            "1,234,567"
        );
    }

    #[test]
    fn csv_round_trip_with_quotes() {
        let csv = "name,note,amount\n\"Crab, Inc\",\"said \"\"hi\"\"\",42\nplain,,3.5\n";
        let s = Sheet::from_csv("t", csv);
        assert_eq!(val(&s, "A2"), CellValue::Text("Crab, Inc".into()));
        assert_eq!(num(&s, "C2"), 42.0);
        let out = s.to_csv();
        let back = Sheet::from_csv("t", &out);
        assert_eq!(val(&back, "B2"), CellValue::Text("said \"hi\"".into()));
    }

    #[test]
    fn workbook_own_format_round_trips_all_tabs() {
        let mut a = Sheet::new("One");
        a.set(CellAddr::parse("A1").unwrap(), "1");
        let mut b = Sheet::new("Two");
        b.set(CellAddr::parse("B2").unwrap(), "=2+3");
        let text = Sheet::workbook_to_own_format(&[a, b], 1);
        let (sheets, active) = Sheet::workbook_from_own_format(&text).unwrap();
        assert_eq!(sheets.len(), 2);
        assert_eq!(active, 1);
        assert_eq!(sheets[1].name, "Two");
        assert_eq!(sheets[1].display(CellAddr::parse("B2").unwrap()), "5");
        assert!(Sheet::workbook_from_own_format("junk").is_err());
        assert!(Sheet::workbook_from_own_format("CRABWORKBOOK 1\nsheet|9\nCRABSHEET 1").is_err());
        // Hostile line count must not overflow the slice bounds.
        assert!(Sheet::workbook_from_own_format(&format!(
            "CRABWORKBOOK 1\nsheet|{}\nCRABSHEET 1",
            usize::MAX
        ))
        .is_err());
        // Strict active record: bad or duplicate is an error.
        assert!(Sheet::workbook_from_own_format("CRABWORKBOOK 1\nactive|nope").is_err());
        assert!(Sheet::workbook_from_own_format("CRABWORKBOOK 1\nactive|0\nactive|0").is_err());
        // More than 64 tabs round-trip: Save never drops a tab.
        let many: Vec<Sheet> = (0..65).map(|i| Sheet::new(format!("S{i}"))).collect();
        let text = Sheet::workbook_to_own_format(&many, 64);
        let (sheets, active) = Sheet::workbook_from_own_format(&text).unwrap();
        assert_eq!(sheets.len(), 65);
        assert_eq!(active, 64);
    }

    #[test]
    fn own_format_preserves_formulas_and_formats() {
        let s = Sheet::demo();
        let back = Sheet::from_own_format(&s.to_own_format()).unwrap();
        assert_eq!(back.input(CellAddr::parse("D8").unwrap()), "=SUM(D2:D7)");
        assert_eq!(num(&back, "D8"), num(&s, "D8"));
        assert_eq!(
            back.format(CellAddr::parse("D8").unwrap()).num_fmt,
            NumFmt::Currency
        );
        assert!(Sheet::from_own_format("junk").is_err());
    }

    #[test]
    fn demo_totals_are_consistent() {
        let s = Sheet::demo();
        // 12*95 + 20*110 + 16*105 + 8*80 + 6*70 + 4*90
        assert_eq!(
            num(&s, "D8"),
            1140.0 + 2200.0 + 1680.0 + 640.0 + 420.0 + 360.0
        );
        assert!((num(&s, "E8") - 1.0).abs() < 1e-9);
        assert_eq!(val(&s, "B10"), CellValue::Text("Over $5k".into()));
        let (sum, count, avg) = s.range_stats(
            CellAddr::parse("D2").unwrap(),
            CellAddr::parse("D7").unwrap(),
        );
        assert_eq!((sum, count), (num(&s, "D8"), 6));
        assert!(avg.is_some());
    }

    #[test]
    fn insert_row_shifts_cells_and_refs() {
        let mut s = Sheet::new("t");
        s.set(CellAddr::parse("A1").unwrap(), "1");
        s.set(CellAddr::parse("A2").unwrap(), "2");
        s.set(CellAddr::parse("A3").unwrap(), "=SUM(A1:A2)");
        s.insert_row(1);
        assert_eq!(s.input(CellAddr::parse("A4").unwrap()), "=SUM(A1:A3)");
        assert_eq!(num(&s, "A4"), 3.0);
    }

    #[test]
    fn lookup_and_conditional_functions() {
        let mut s = Sheet::from_csv("t", "item,qty,price\napple,10,2\npear,4,3\napple,6,2\n");
        let set = |s: &mut Sheet, a: &str, f: &str| {
            s.set(CellAddr::parse(a).unwrap(), f);
        };
        set(&mut s, "E1", "=COUNTIF(A2:A4,\"apple\")");
        set(&mut s, "E2", "=SUMIF(A2:A4,\"apple\",B2:B4)");
        set(&mut s, "E3", "=COUNTIF(B2:B4,\">5\")");
        set(&mut s, "E4", "=AVERAGEIF(A2:A4,\"apple\",B2:B4)");
        set(&mut s, "E5", "=VLOOKUP(\"pear\",A2:C4,3,FALSE)");
        set(&mut s, "E6", "=VLOOKUP(\"missing\",A2:C4,2,FALSE)");
        set(&mut s, "E7", "=MEDIAN(B2:B4)");
        set(&mut s, "E8", "=LARGE(B2:B4,2)");
        set(&mut s, "E9", "=SMALL(B2:B4,1)");
        assert_eq!(num(&s, "E1"), 2.0);
        assert_eq!(num(&s, "E2"), 16.0);
        assert_eq!(num(&s, "E3"), 2.0);
        assert_eq!(num(&s, "E4"), 8.0);
        assert_eq!(num(&s, "E5"), 3.0);
        assert_eq!(val(&s, "E6"), CellValue::Error("#N/A".into()));
        assert_eq!(num(&s, "E7"), 6.0);
        assert_eq!(num(&s, "E8"), 6.0);
        assert_eq!(num(&s, "E9"), 4.0);
        set(&mut s, "E10", "=STDEVP(B2:B4)");
        assert!((num(&s, "E10") - 2.4944).abs() < 0.001);
    }

    #[test]
    fn multi_criteria_ifs_functions() {
        // item, qty, price rows 2..5; row 6 has a text qty so
        // numeric-only aggregation is exercised.
        let mut s = Sheet::from_csv(
            "t",
            "item,qty,price\napple,10,2\npear,4,3\napple,6,2\napricot,8,5\napple,many,2\n",
        );
        let set = |s: &mut Sheet, a: &str, f: &str| {
            s.set(CellAddr::parse(a).unwrap(), f);
        };
        set(&mut s, "E1", "=COUNTIFS(A2:A6,\"apple\",B2:B6,\">=6\")");
        set(&mut s, "E2", "=SUMIFS(B2:B6,A2:A6,\"apple\",C2:C6,2)");
        set(&mut s, "E3", "=AVERAGEIFS(B2:B6,A2:A6,\"apple\")");
        set(&mut s, "E4", "=MAXIFS(B2:B6,A2:A6,\"ap*\")");
        set(&mut s, "E5", "=MINIFS(B2:B6,A2:A6,\"ap*\",B2:B6,\">5\")");
        // No matches: MAXIFS/MINIFS/SUMIFS are 0, AVERAGEIFS is
        // #DIV/0!, as in Excel.
        set(&mut s, "E6", "=MAXIFS(B2:B6,A2:A6,\"fig\")");
        set(&mut s, "E7", "=MINIFS(B2:B6,A2:A6,\"fig\")");
        set(&mut s, "E8", "=SUMIFS(B2:B6,A2:A6,\"fig\")");
        set(&mut s, "E9", "=AVERAGEIFS(B2:B6,A2:A6,\"fig\")");
        set(&mut s, "E10", "=COUNTIFS(A2:A6,\"fig\")");
        assert_eq!(num(&s, "E1"), 2.0); // apple qty 10 and 6; text "many" is not >=6
        assert_eq!(num(&s, "E2"), 16.0); // 10 + 6, text qty ignored
        assert_eq!(num(&s, "E3"), 8.0); // (10 + 6) / 2 numeric
        assert_eq!(num(&s, "E4"), 10.0);
        assert_eq!(num(&s, "E5"), 6.0);
        assert_eq!(num(&s, "E6"), 0.0);
        assert_eq!(num(&s, "E7"), 0.0);
        assert_eq!(num(&s, "E8"), 0.0);
        assert_eq!(val(&s, "E9"), CellValue::Error("#DIV/0!".into()));
        assert_eq!(num(&s, "E10"), 0.0);

        // Shape mismatch (incl. transposed), odd argument
        // counts and an error criteria are honest errors.
        set(&mut s, "F1", "=COUNTIFS(A2:A6,\"apple\",B2:B5,\">1\")");
        set(&mut s, "F2", "=SUMIFS(B2:B6,A2:E2,\"apple\")");
        set(&mut s, "F3", "=COUNTIFS(A2:A6)");
        set(&mut s, "F4", "=SUMIFS(B2:B6,A2:A6)");
        set(&mut s, "F5", "=COUNTIFS(A2:A6,1/0)");
        set(&mut s, "F6", "=COUNTIF(A2:A6,1/0)");
        for a in ["F1", "F2", "F3", "F4"] {
            assert_eq!(val(&s, a), CellValue::Error("#VALUE!".into()), "{a}");
        }
        assert_eq!(val(&s, "F5"), CellValue::Error("#DIV/0!".into()));
        assert_eq!(val(&s, "F6"), CellValue::Error("#DIV/0!".into()));

        // Two-dimensional ranges aggregate cell by cell.
        set(&mut s, "F7", "=SUMIFS(B2:C3,B2:C3,\">=4\")");
        assert_eq!(num(&s, "F7"), 10.0 + 4.0);
    }

    #[test]
    fn criteria_wildcards_and_empty() {
        let mut s = Sheet::from_csv("t", "apple\napricot\npear\na*b\n55\n\nfig\n");
        let set = |s: &mut Sheet, a: &str, f: &str| {
            s.set(CellAddr::parse(a).unwrap(), f);
        };
        set(&mut s, "C1", "=COUNTIF(A1:A7,\"ap*\")");
        set(&mut s, "C2", "=COUNTIF(A1:A7,\"a?ple\")");
        set(&mut s, "C3", "=COUNTIF(A1:A7,\"a~*b\")");
        set(&mut s, "C4", "=COUNTIF(A1:A7,\"<>ap*\")");
        set(&mut s, "C5", "=COUNTIF(A1:A7,\"=\")");
        set(&mut s, "C6", "=COUNTIF(A1:A7,\"<>\")");
        set(&mut s, "C7", "=COUNTIF(A1:A7,\"\")");
        set(&mut s, "C8", "=COUNTIF(A1:A7,\"<>apple\")");
        // Wildcards match text only: the number 55 is not "5*".
        set(&mut s, "C9", "=COUNTIF(A1:A7,\"5*\")");
        set(&mut s, "C10", "=COUNTIFS(A1:A7,\"a*\",A1:A7,\"<>ap*\")");
        // Comparison criteria are type-aware: text is not >=6,
        // the number 55 is.
        set(&mut s, "C11", "=COUNTIF(A1:A7,\">=6\")");
        set(&mut s, "C12", "=COUNTIF(A1:A7,\"<>55\")");
        assert_eq!(num(&s, "C1"), 2.0);
        assert_eq!(num(&s, "C2"), 1.0);
        assert_eq!(num(&s, "C3"), 1.0);
        assert_eq!(num(&s, "C4"), 4.0); // pear, a*b, 55, fig (not empty)
        assert_eq!(num(&s, "C5"), 1.0);
        assert_eq!(num(&s, "C6"), 6.0);
        assert_eq!(num(&s, "C7"), 1.0);
        assert_eq!(num(&s, "C8"), 5.0); // non-empty, not apple
        assert_eq!(num(&s, "C9"), 0.0);
        assert_eq!(num(&s, "C10"), 1.0); // a*b only
        assert_eq!(num(&s, "C11"), 1.0);
        assert_eq!(num(&s, "C12"), 5.0);
    }

    // ---- Formula corpus (#759): *IFS, MATCH, INDEX 2-D, errors ----
    //
    // Reference basis for every expected value below: hand-computed
    // per Excel/LibreOffice documented semantics (Microsoft support
    // pages for SUMIFS, COUNTIFS, AVERAGEIFS, MATCH and INDEX; the
    // LibreOffice Calc help for the same functions). None of these
    // values were produced by running Excel or LibreOffice. The
    // arithmetic is shown next to each case against this table:
    //
    //   row  A region  B item     C qty  D price
    //    2   North     apple      10     2.5
    //    3   South     apricot     4     3
    //    4   North     pear        7     1.5
    //    5   East      a*b         2     10
    //    6   South     apple       5     2
    //    7   West      a?c         1     4
    //    8   North     x~y         3     1
    //
    // E1:E3 = 1, =NA(), 3 with labels F1:F3 = x, x, y; G1:G5 =
    // 10..50 ascending, H1:H5 = 50..10 descending; J1:J3 is empty.
    fn formula_corpus() -> Sheet {
        let mut s = Sheet::from_csv(
            "t",
            "region,item,qty,price\n\
             North,apple,10,2.5\n\
             South,apricot,4,3\n\
             North,pear,7,1.5\n\
             East,a*b,2,10\n\
             South,apple,5,2\n\
             West,a?c,1,4\n\
             North,x~y,3,1\n",
        );
        for (a, v) in [
            ("E1", "1"),
            ("E2", "=NA()"),
            ("E3", "3"),
            ("F1", "x"),
            ("F2", "x"),
            ("F3", "y"),
        ] {
            s.set(CellAddr::parse(a).unwrap(), v);
        }
        for i in 1..=5u32 {
            s.set(CellAddr::new(6, i - 1), &(i * 10).to_string());
            s.set(CellAddr::new(7, i - 1), &((6 - i) * 10).to_string());
        }
        s
    }

    /// Evaluate `formula` in a scratch cell outside every range.
    fn ev(s: &mut Sheet, formula: &str) -> CellValue {
        let at = CellAddr::parse("Z1").unwrap();
        s.set(at, formula);
        s.value(at)
    }

    /// Evaluate every case and report all mismatches at once.
    fn check(s: &mut Sheet, cases: &[(&str, CellValue)]) {
        let bad: Vec<String> = cases
            .iter()
            .filter_map(|(f, want)| {
                let got = ev(s, f);
                (got != *want).then(|| format!("{f}: got {got:?}, want {want:?}"))
            })
            .collect();
        assert!(bad.is_empty(), "{}", bad.join("\n"));
    }

    fn n(v: f64) -> CellValue {
        CellValue::Number(v)
    }
    fn t(v: &str) -> CellValue {
        CellValue::Text(v.into())
    }
    fn e(v: &str) -> CellValue {
        CellValue::Error(v.into())
    }

    #[test]
    fn sheet_corpus_ifs_criteria_operators() {
        let mut s = formula_corpus();
        let cases: &[(&str, CellValue)] = &[
            // North rows: 10 + 7 + 3.
            ("=SUMIFS(C2:C8,A2:A8,\"North\")", n(20.0)),
            // Text criteria are case-insensitive; North AND apple: row 2.
            ("=SUMIFS(C2:C8,A2:A8,\"north\",B2:B8,\"APPLE\")", n(10.0)),
            // >= on numbers: 10, 7, 5.
            ("=COUNTIFS(C2:C8,\">=5\")", n(3.0)),
            // qty >= 5 AND price < 2.5: rows 4 (7, 1.5) and 6 (5, 2).
            ("=COUNTIFS(C2:C8,\">=5\",D2:D8,\"<2.5\")", n(2.0)),
            // <> on text: every non-South row (no blanks in A2:A8).
            ("=COUNTIFS(A2:A8,\"<>South\")", n(5.0)),
            // Criteria built by concatenation: 4 + 2 + 5 + 1.
            ("=SUMIFS(C2:C8,A2:A8,\"<>\"&\"North\")", n(12.0)),
            // A number criterion is an equality test: price 2 is row 6.
            ("=SUMIFS(C2:C8,D2:D8,2)", n(5.0)),
            // Numeric text criteria match numbers, with or without "=".
            ("=COUNTIFS(C2:C8,\"10\")", n(1.0)),
            ("=COUNTIFS(C2:C8,\"=10\")", n(1.0)),
            // Operator joined to a cell value: C4 = 7, so 10 and 7.
            ("=COUNTIFS(C2:C8,\">=\"&C4)", n(2.0)),
            // Text comparison (case-insensitive): pear and x~y sort >= "p".
            ("=COUNTIFS(B2:B8,\">=P\")", n(2.0)),
            // South prices: (3 + 2) / 2.
            ("=AVERAGEIFS(D2:D8,A2:A8,\"South\")", n(2.5)),
            // North AND qty > 5: rows 2, 4 -> (2.5 + 1.5) / 2.
            ("=AVERAGEIFS(D2:D8,A2:A8,\"North\",C2:C8,\">5\")", n(2.0)),
            // No qty above 100: SUMIFS of no match is 0.
            ("=SUMIFS(C2:C8,C2:C8,\">100\")", n(0.0)),
        ];
        check(&mut s, cases);
    }

    #[test]
    fn sheet_corpus_ifs_wildcards_and_escapes() {
        let mut s = formula_corpus();
        let cases: &[(&str, CellValue)] = &[
            // * is any run: apple 10 + apricot 4 + apple 5.
            ("=SUMIFS(C2:C8,B2:B8,\"ap*\")", n(19.0)),
            // ? is one character: apple twice.
            ("=COUNTIFS(B2:B8,\"a?ple\")", n(2.0)),
            // a* also matches the literal cells a*b and a?c: 5 rows.
            ("=COUNTIFS(B2:B8,\"a*\")", n(5.0)),
            // ~* is a literal asterisk: only a*b.
            ("=COUNTIFS(B2:B8,\"a~*b\")", n(1.0)),
            // ~? is a literal question mark anywhere: only a?c.
            ("=COUNTIFS(B2:B8,\"*~?*\")", n(1.0)),
            // ~~ is a literal tilde: only x~y.
            ("=COUNTIFS(B2:B8,\"x~~y\")", n(1.0)),
            // <> with a wildcard negates the match: pear, x~y.
            ("=COUNTIFS(B2:B8,\"<>a*\")", n(2.0)),
            // Wildcard text criterion with a second pair: South
            // AND a* -> apricot 4 + apple 5, averaged = 4.5.
            ("=AVERAGEIFS(C2:C8,A2:A8,\"South\",B2:B8,\"a*\")", n(4.5)),
        ];
        check(&mut s, cases);
    }

    #[test]
    fn sheet_corpus_ifs_empty_range_shape_and_type_errors() {
        let mut s = formula_corpus();
        let cases: &[(&str, CellValue)] = &[
            // "" matches blank cells: J1:J3 is three blanks.
            ("=COUNTIFS(J1:J3,\"\")", n(3.0)),
            // "<>" matches non-blank cells: none.
            ("=COUNTIFS(J1:J3,\"<>\")", n(0.0)),
            // Blank cells are not numbers, so the sum is 0 ...
            ("=SUMIFS(J1:J3,J1:J3,\"\")", n(0.0)),
            // ... and the average has no numeric cell: #DIV/0!.
            ("=AVERAGEIFS(J1:J3,J1:J3,\"\")", e("#DIV/0!")),
            // No row matches: AVERAGEIFS is #DIV/0!.
            ("=AVERAGEIFS(D2:D8,A2:A8,\"Nowhere\")", e("#DIV/0!")),
            // criteria_range shape differs from sum_range: #VALUE!.
            ("=SUMIFS(C2:C8,A2:A7,\"North\")", e("#VALUE!")),
            // Second criteria_range shape differs from the first: #VALUE!.
            ("=COUNTIFS(A2:A8,\"North\",B2:B7,\"apple\")", e("#VALUE!")),
            // Odd criteria arguments (a range without criteria): the
            // formula is malformed; reported as #VALUE! here.
            ("=COUNTIFS(A2:A8,\"North\",B2:B8)", e("#VALUE!")),
            // Type mismatch: text cells never satisfy a numeric
            // comparison, numbers never satisfy a text comparison.
            ("=COUNTIFS(A2:A8,\">=5\")", n(0.0)),
            ("=COUNTIFS(C2:C8,\">=pear\")", n(0.0)),
        ];
        check(&mut s, cases);
    }

    #[test]
    fn sheet_corpus_ifs_error_cells() {
        // Basis: Excel's observed behaviour (the `"<>#N/A"` guard
        // idiom on a sum range exists because a matched error is
        // the result). Microsoft's SUMIFS page does not state it
        // outright; hand-computed, not run in Excel or LibreOffice.
        let mut s = formula_corpus();
        let cases: &[(&str, CellValue)] = &[
            // The #N/A in E2 sits on an unmatched row: ignored, 3.
            ("=SUMIFS(E1:E3,F1:F3,\"y\")", n(3.0)),
            // An error in a matched sum_range cell is the result.
            ("=SUMIFS(E1:E3,F1:F3,\"x\")", e("#N/A")),
            ("=AVERAGEIFS(E1:E3,F1:F3,\"x\")", e("#N/A")),
            ("=SUMIF(F1:F3,\"x\",E1:E3)", e("#N/A")),
            ("=MAXIFS(E1:E3,F1:F3,\"x\")", e("#N/A")),
            // COUNTIFS reads no value range: rows 1 and 2 match x.
            ("=COUNTIFS(F1:F3,\"x\")", n(2.0)),
            // An error inside a criteria_range never matches a
            // numeric criterion and does not propagate: 1 and 3.
            ("=COUNTIFS(E1:E3,\">0\")", n(2.0)),
            // The usual guard idiom excludes the error row: 1 + 3.
            ("=SUMIFS(E1:E3,E1:E3,\"<>#N/A\")", n(4.0)),
        ];
        check(&mut s, cases);
    }

    #[test]
    fn sheet_corpus_match_exact_approx_wildcard() {
        let mut s = formula_corpus();
        let cases: &[(&str, CellValue)] = &[
            // Exact: 30 is the third of 10..50.
            ("=MATCH(30,G1:G5,0)", n(3.0)),
            // Exact miss: #N/A.
            ("=MATCH(35,G1:G5,0)", e("#N/A")),
            // Type 1 (ascending): largest value <= 35 is 30, pos 3.
            ("=MATCH(35,G1:G5,1)", n(3.0)),
            // match_type omitted means 1.
            ("=MATCH(35,G1:G5)", n(3.0)),
            // Above every value: the last position.
            ("=MATCH(99,G1:G5)", n(5.0)),
            // Below every value with type 1: #N/A.
            ("=MATCH(5,G1:G5,1)", e("#N/A")),
            // Type -1 (descending 50..10): smallest value >= 35 is
            // 40, position 2.
            ("=MATCH(35,H1:H5,-1)", n(2.0)),
            // Above every value with type -1: #N/A.
            ("=MATCH(60,H1:H5,-1)", e("#N/A")),
            // Exact text is case-insensitive: pear is item 3.
            ("=MATCH(\"PEAR\",B2:B8,0)", n(3.0)),
            // Wildcards (type 0 only): first ap* is apple, item 1.
            ("=MATCH(\"AP*\",B2:B8,0)", n(1.0)),
            // a?r* is apricot, item 2.
            ("=MATCH(\"a?r*\",B2:B8,0)", n(2.0)),
            // ~* and ~? are literal: a*b is item 4, a?c is item 6.
            ("=MATCH(\"a~*b\",B2:B8,0)", n(4.0)),
            ("=MATCH(\"a~?c\",B2:B8,0)", n(6.0)),
            // Header lookup along a row: price is column 4.
            ("=MATCH(\"price\",A1:D1,0)", n(4.0)),
            // Type mismatch: the text "30" is not the number 30.
            ("=MATCH(\"30\",G1:G5,0)", e("#N/A")),
            // Empty lookup range: nothing to find.
            ("=MATCH(1,J1:J3,0)", e("#N/A")),
        ];
        check(&mut s, cases);
    }

    #[test]
    fn sheet_corpus_index_two_dimensional() {
        let mut s = formula_corpus();
        let cases: &[(&str, CellValue)] = &[
            // Row 3, column 2 of A2:D8 is B4.
            ("=INDEX(A2:D8,3,2)", t("pear")),
            // Row 6, column 4 is D7.
            ("=INDEX(A2:D8,6,4)", n(4.0)),
            // Row past the 7-row range: #REF!.
            ("=INDEX(A2:D8,8,1)", e("#REF!")),
            // Column past the 4-column range: #REF!.
            ("=INDEX(A2:D8,1,5)", e("#REF!")),
            // Non-integer indexes truncate: (2.9, 1.2) -> (2, 1) = A3.
            ("=INDEX(A2:D8,2.9,1.2)", t("South")),
            // Non-numeric index: #VALUE!.
            ("=INDEX(A2:D8,\"x\",1)", e("#VALUE!")),
            // Two-way lookup: apricot is row 2, price column 4 -> D3.
            (
                "=INDEX(A2:D8,MATCH(\"apricot\",B2:B8,0),MATCH(\"price\",A1:D1,0))",
                n(3.0),
            ),
            // Array constant {1,2;3,4}: row 2, column 1.
            ("=INDEX({1,2;3,4},2,1)", n(3.0)),
            // Only the selected cell counts: E2's #N/A is not hit.
            ("=INDEX(E1:F3,3,1)", n(3.0)),
            // The selected cell's error is the result.
            ("=INDEX(E1:F3,2,1)", e("#N/A")),
        ];
        check(&mut s, cases);
    }

    #[test]
    fn sheet_corpus_error_propagation() {
        let mut s = formula_corpus();
        let cases: &[(&str, CellValue)] = &[
            // An error lookup value is the result.
            ("=MATCH(1/0,G1:G5,0)", e("#DIV/0!")),
            // A failed MATCH feeds #N/A into INDEX.
            ("=INDEX(C2:C8,MATCH(\"kiwi\",B2:B8,0))", e("#N/A")),
            // IFERROR / ISNA catch it.
            ("=IFERROR(MATCH(\"kiwi\",B2:B8,0),\"none\")", t("none")),
            ("=ISNA(MATCH(\"kiwi\",B2:B8,0))", CellValue::Bool(true)),
            // Arithmetic on the #N/A in E2 stays #N/A.
            ("=E2+1", e("#N/A")),
            // An error criterion is the result.
            ("=SUMIFS(C2:C8,A2:A8,1/0)", e("#DIV/0!")),
        ];
        check(&mut s, cases);
    }

    /// Known gaps (#759 follow-up): these pin the CURRENT result
    /// where it is believed to differ from Excel/LibreOffice. The
    /// reference values in the comments are from general Excel
    /// knowledge, not from documentation that states them and not
    /// from running Excel or LibreOffice, so they are left unfixed
    /// here. Changing any of them should update this test.
    #[test]
    fn sheet_corpus_known_gaps() {
        let mut s = formula_corpus();
        let cases: &[(&str, CellValue)] = &[
            // Blank cells compare as 0 under a numeric operator, so
            // all three blanks are "<1". Excel is believed to skip
            // blanks for numeric comparisons (result 0).
            ("=COUNTIFS(J1:J3,\"<1\")", n(3.0)),
            // "<>5" skips blank cells here (also pinned by
            // criteria_wildcards_and_empty). Excel is believed to
            // count blanks as "not 5" (result 3).
            ("=COUNTIFS(J1:J3,\"<>5\")", n(0.0)),
            // An error-literal text criterion does not match error
            // cells. Excel is believed to count the #N/A in E2
            // (result 1).
            ("=COUNTIF(E1:E3,\"#N/A\")", n(0.0)),
            // A two-dimensional MATCH lookup_array is #VALUE! here.
            // Excel is believed to return #N/A.
            ("=MATCH(1,A2:D8,0)", e("#VALUE!")),
        ];
        check(&mut s, cases);
    }

    #[test]
    fn xlookup_and_hlookup() {
        let mut s = Sheet::from_csv(
            "t",
            "item,qty,price\napple,10,2\npear,4,3\napple,6,2\n>5,99,1\n",
        );
        let set = |s: &mut Sheet, a: &str, f: &str| {
            s.set(CellAddr::parse(a).unwrap(), f);
        };
        // Exact (default), case-insensitive, first duplicate wins;
        // the return array may sit left of the lookup array.
        set(&mut s, "E1", "=XLOOKUP(\"PEAR\",A2:A5,C2:C5)");
        set(&mut s, "E2", "=XLOOKUP(\"apple\",A2:A5,B2:B5)");
        set(
            &mut s,
            "E3",
            "=XLOOKUP(\"apple\",A2:A5,B2:B5,\"none\",0,-1)",
        );
        set(&mut s, "E4", "=XLOOKUP(\"fig\",A2:A5,B2:B5,\"none\")");
        set(&mut s, "E5", "=XLOOKUP(\"fig\",A2:A5,B2:B5)");
        // if_not_found is lazy: the error branch is not evaluated
        // when the lookup succeeds, and is when it fails.
        set(&mut s, "E6", "=XLOOKUP(\"pear\",A2:A5,B2:B5,1/0)");
        set(&mut s, "E7", "=XLOOKUP(\"fig\",A2:A5,B2:B5,1/0)");
        // A lookup string is literal, not COUNTIF criteria.
        set(&mut s, "E8", "=XLOOKUP(\">5\",A2:A5,B2:B5)");
        set(&mut s, "E9", "=VLOOKUP(\">5\",A2:C5,2,FALSE)");
        assert_eq!(num(&s, "E1"), 3.0);
        assert_eq!(num(&s, "E2"), 10.0);
        assert_eq!(num(&s, "E3"), 6.0);
        assert_eq!(val(&s, "E4"), CellValue::Text("none".into()));
        assert_eq!(val(&s, "E5"), CellValue::Error("#N/A".into()));
        assert_eq!(num(&s, "E6"), 4.0);
        assert_eq!(val(&s, "E7"), CellValue::Error("#DIV/0!".into()));
        assert_eq!(num(&s, "E8"), 99.0);
        assert_eq!(num(&s, "E9"), 99.0);

        // Next smaller / next larger over numeric thresholds,
        // binary search modes, and strict type equality (the
        // number 5 does not match the text "5").
        let mut t = Sheet::from_csv("t", "0,0\n10,5\n20,10\n'5,77\n");
        let set = |s: &mut Sheet, a: &str, f: &str| {
            s.set(CellAddr::parse(a).unwrap(), f);
        };
        set(&mut t, "D1", "=XLOOKUP(15,A1:A3,B1:B3,\"none\",-1)");
        set(&mut t, "D2", "=XLOOKUP(15,A1:A3,B1:B3,\"none\",1)");
        set(&mut t, "D3", "=XLOOKUP(10,A1:A3,B1:B3,\"none\",-1,2)");
        set(&mut t, "D4", "=XLOOKUP(-1,A1:A3,B1:B3,\"none\",-1)");
        set(&mut t, "D5", "=XLOOKUP(99,A1:A3,B1:B3,\"none\",1)");
        set(&mut t, "D6", "=XLOOKUP(5,A4:A4,B4:B4,\"none\")");
        assert_eq!(num(&t, "D1"), 5.0);
        assert_eq!(num(&t, "D2"), 10.0);
        assert_eq!(num(&t, "D3"), 5.0);
        assert_eq!(val(&t, "D4"), CellValue::Text("none".into()));
        assert_eq!(val(&t, "D5"), CellValue::Text("none".into()));
        assert_eq!(val(&t, "D6"), CellValue::Text("none".into()));

        // Wildcards: * and ? match, ~ escapes them literally.
        let mut w = Sheet::from_csv("t", "pear,1\na*b,2\nplum,3\n");
        let set = |s: &mut Sheet, a: &str, f: &str| {
            s.set(CellAddr::parse(a).unwrap(), f);
        };
        set(&mut w, "D1", "=XLOOKUP(\"p*r\",A1:A3,B1:B3,\"none\",2)");
        set(&mut w, "D2", "=XLOOKUP(\"p?um\",A1:A3,B1:B3,\"none\",2)");
        set(&mut w, "D3", "=XLOOKUP(\"a~*b\",A1:A3,B1:B3,\"none\",2)");
        set(&mut w, "D4", "=XLOOKUP(\"a*b\",A1:A3,B1:B3,\"none\",0)");
        assert_eq!(num(&w, "D1"), 1.0);
        assert_eq!(num(&w, "D2"), 3.0);
        assert_eq!(num(&w, "D3"), 2.0);
        assert_eq!(num(&w, "D4"), 2.0);

        // Horizontal arrays work the same way.
        set(&mut w, "D5", "=XLOOKUP(\"plum\",A1:A3,B1:B3)");
        assert_eq!(num(&w, "D5"), 3.0);

        // Malformed / invalid calls are honest errors, no panic:
        // wrong arity, mismatched lengths, 2-D arrays (no spill
        // model), invalid modes, and unparseable formulas.
        for (addr, formula, err) in [
            ("F1", "=XLOOKUP(\"pear\",A1:A3)", "#VALUE!"),
            ("F2", "=XLOOKUP(\"pear\",A1:A3,B1:B2)", "#VALUE!"),
            ("F3", "=XLOOKUP(\"pear\",A1:B3,B1:B3)", "#VALUE!"),
            ("F4", "=XLOOKUP(\"pear\",A1:A3,B1:B3,\"x\",3)", "#VALUE!"),
            ("F5", "=XLOOKUP(\"pear\",A1:A3,B1:B3,\"x\",0,0)", "#VALUE!"),
            ("F6", "=XLOOKUP(", "#VALUE!"),
        ] {
            set(&mut w, addr, formula);
            assert_eq!(val(&w, addr), CellValue::Error(err.into()), "{formula}");
        }

        // Trailing omitted if-not-found is a default, not an
        // error (Leap-26 omitted arguments).
        set(&mut w, "F7", "=XLOOKUP(\"pear\",A1:A3,B1:B3,)");
        assert_eq!(num(&w, "F7"), 1.0);

        // HLOOKUP: exact and approximate over the first row.
        let mut h = Sheet::from_csv("t", "0,10,20\n0,5,10\nitem,pear,fig\n");
        let set = |s: &mut Sheet, a: &str, f: &str| {
            s.set(CellAddr::parse(a).unwrap(), f);
        };
        set(&mut h, "E1", "=HLOOKUP(10,A1:C3,2,FALSE)");
        set(&mut h, "E2", "=HLOOKUP(15,A1:C3,2)");
        set(&mut h, "E3", "=HLOOKUP(20,A1:C3,3,TRUE)");
        set(&mut h, "E4", "=HLOOKUP(99,A1:C3,2,FALSE)");
        set(&mut h, "E5", "=HLOOKUP(10,A1:C3,4,FALSE)");
        set(&mut h, "E6", "=HLOOKUP(10,A1:C3,0,FALSE)");
        set(&mut h, "E7", "=HLOOKUP(\"pear\")");
        assert_eq!(num(&h, "E1"), 5.0);
        assert_eq!(num(&h, "E2"), 5.0);
        assert_eq!(val(&h, "E3"), CellValue::Text("fig".into()));
        assert_eq!(val(&h, "E4"), CellValue::Error("#N/A".into()));
        assert_eq!(val(&h, "E5"), CellValue::Error("#REF!".into()));
        assert_eq!(val(&h, "E6"), CellValue::Error("#REF!".into()));
        assert_eq!(val(&h, "E7"), CellValue::Error("#VALUE!".into()));
    }

    #[test]
    fn match_and_index_functions() {
        // item, qty, price rows 2..5 (apple twice for first-hit
        // exact matching), plus a sorted numeric column G and a
        // descending one in H for approximate MATCH.
        let mut s = Sheet::from_csv(
            "t",
            "item,qty,price,,,,lo,hi\napple,10,2,,,,0,50\npear,4,3,,,,10,40\napple,6,2,,,,10,30\nplum,8,5,,,,20,20\n",
        );
        let set = |s: &mut Sheet, a: &str, f: &str| {
            s.set(CellAddr::parse(a).unwrap(), f);
        };
        // Exact MATCH: first hit, case-insensitive, wildcards,
        // horizontal array, and the INDEX/MATCH pair both ways.
        set(&mut s, "E2", "=MATCH(\"APPLE\",A2:A5,0)");
        set(&mut s, "E3", "=MATCH(\"p*r\",A2:A5,0)");
        set(&mut s, "E4", "=MATCH(\"qty\",A1:C1,0)");
        set(&mut s, "E5", "=INDEX(C2:C5,MATCH(\"pear\",A2:A5,0))");
        set(
            &mut s,
            "E6",
            "=INDEX(A2:C5,MATCH(\"plum\",A2:A5,0),MATCH(\"price\",A1:C1,0))",
        );
        set(&mut s, "E7", "=MATCH(\"fig\",A2:A5,0)");
        set(&mut s, "E8", "=MATCH(10,A2:A5,0)"); // number never matches text
        assert_eq!(num(&s, "E2"), 1.0);
        assert_eq!(num(&s, "E3"), 2.0);
        assert_eq!(num(&s, "E4"), 2.0);
        assert_eq!(num(&s, "E5"), 3.0);
        assert_eq!(num(&s, "E6"), 5.0);
        assert_eq!(val(&s, "E7"), CellValue::Error("#N/A".into()));
        assert_eq!(val(&s, "E8"), CellValue::Error("#N/A".into()));

        // Approximate MATCH: type 1 (and the default) takes the
        // largest value <= lookup, ties on the last position;
        // type -1 takes the smallest value >= lookup in a
        // descending array. Below/above the ends is #N/A.
        set(&mut s, "I2", "=MATCH(15,G2:G5,1)");
        set(&mut s, "I3", "=MATCH(10,G2:G5)");
        set(&mut s, "I4", "=MATCH(99,G2:G5,1)");
        set(&mut s, "I5", "=MATCH(-1,G2:G5,1)");
        set(&mut s, "J2", "=MATCH(35,H2:H5,-1)");
        set(&mut s, "J3", "=MATCH(20,H2:H5,-1)");
        set(&mut s, "J4", "=MATCH(99,H2:H5,-1)");
        set(&mut s, "J5", "=MATCH(5,H2:H5,-1)");
        assert_eq!(num(&s, "I2"), 3.0);
        assert_eq!(num(&s, "I3"), 3.0); // last of the two 10s
        assert_eq!(num(&s, "I4"), 4.0);
        assert_eq!(val(&s, "I5"), CellValue::Error("#N/A".into()));
        assert_eq!(num(&s, "J2"), 2.0); // 40 is smallest >= 35
        assert_eq!(num(&s, "J3"), 4.0);
        assert_eq!(val(&s, "J4"), CellValue::Error("#N/A".into()));
        assert_eq!(num(&s, "J5"), 4.0);

        // INDEX shapes: column, single row along its length,
        // two-dimensional row+column, reversed range, scalar,
        // truncated index, and an error elsewhere in the array
        // not propagating into the selected cell.
        set(&mut s, "E9", "=INDEX(B2:B5,4)");
        set(&mut s, "E10", "=INDEX(A1:C1,3)");
        set(&mut s, "E11", "=INDEX(A2:C5,2,3)");
        set(&mut s, "E12", "=INDEX(C5:A2,1,1)");
        set(&mut s, "E13", "=INDEX(42,1)");
        set(&mut s, "E14", "=INDEX(B2:B5,2.9)");
        set(&mut s, "B6", "=1/0");
        set(&mut s, "E15", "=INDEX(B2:B6,1)");
        assert_eq!(num(&s, "E9"), 8.0);
        assert_eq!(val(&s, "E10"), CellValue::Text("price".into()));
        assert_eq!(num(&s, "E11"), 3.0);
        assert_eq!(val(&s, "E12"), CellValue::Text("apple".into()));
        assert_eq!(num(&s, "E13"), 42.0);
        assert_eq!(num(&s, "E14"), 4.0);
        assert_eq!(num(&s, "E15"), 10.0);

        // Only the sign of match_type matters.
        set(&mut s, "I6", "=MATCH(15,G2:G5,2)");
        set(&mut s, "I7", "=MATCH(15,G2:G5,0.9)");
        set(&mut s, "J6", "=MATCH(35,H2:H5,-2)");
        assert_eq!(num(&s, "I6"), 3.0);
        assert_eq!(num(&s, "I7"), 3.0);
        assert_eq!(num(&s, "J6"), 2.0);

        // Whole-row/column INDEX spills (Leap-25): single
        // index into 2-D is the row, 0 is whole row/column.
        set(&mut s, "K2", "=INDEX(A2:C5,2)");
        assert_eq!(val(&s, "K2"), CellValue::Text("pear".into()));
        assert_eq!(num(&s, "L2"), 4.0);
        set(&mut s, "K4", "=INDEX(A2:C5,2,0)");
        assert_eq!(val(&s, "K4"), CellValue::Text("pear".into()));
        set(&mut s, "O2", "=INDEX(A2:C5,0,2)");
        assert_eq!(num(&s, "O2"), 10.0);
        assert_eq!(num(&s, "O5"), 8.0);
        // Honest errors, no panic: out-of-range is #REF!, bad
        // arity / 2-D MATCH array is #VALUE!, and a lookup
        // error propagates.
        for (addr, formula, err) in [
            ("K5", "=INDEX(B2:B5,5)", "#REF!"),
            ("K6", "=INDEX(B2:B5,-1)", "#REF!"),
            ("K7", "=INDEX(A2:C5,1,4)", "#REF!"),
            ("K8", "=INDEX(B2:B5)", "#VALUE!"),
            ("K10", "=MATCH(\"pear\",A2:B5,0)", "#VALUE!"),
            ("K11", "=MATCH(\"pear\")", "#VALUE!"),
            ("K12", "=MATCH(1/0,A2:A5,0)", "#DIV/0!"),
            ("K13", "=INDEX(A2:C5,1,1,2)", "#REF!"),
        ] {
            set(&mut s, addr, formula);
            assert_eq!(val(&s, addr), CellValue::Error(err.into()), "{formula}");
        }
        set(&mut s, "K14", "=INDEX(A2:C5,2,2,1)");
        assert_eq!(num(&s, "K14"), 4.0);
    }

    #[test]
    fn xmatch_function() {
        // G: 0,10,10,20 ascending with a duplicate; A: text.
        let mut s = Sheet::from_csv(
            "t",
            "item,,,,,,lo\napple,,,,,,0\npear,,,,,,10\napple,,,,,,10\nplum,,,,,,20\n",
        );
        let set = |s: &mut Sheet, a: &str, f: &str| {
            s.set(CellAddr::parse(a).unwrap(), f);
        };
        // Exact (default): first hit; search -1: last hit;
        // case-insensitive text; INDEX/XMATCH pair.
        set(&mut s, "E2", "=XMATCH(\"APPLE\",A2:A5)");
        set(&mut s, "E3", "=XMATCH(\"apple\",A2:A5,0,-1)");
        set(&mut s, "E4", "=XMATCH(10,G2:G5)");
        set(&mut s, "E5", "=XMATCH(10,G2:G5,0,-1)");
        set(&mut s, "E6", "=INDEX(A2:A5,XMATCH(\"plum\",A2:A5))");
        assert_eq!(num(&s, "E2"), 1.0);
        assert_eq!(num(&s, "E3"), 3.0);
        assert_eq!(num(&s, "E4"), 2.0);
        assert_eq!(num(&s, "E5"), 3.0);
        assert_eq!(val(&s, "E6"), CellValue::Text("plum".into()));
        // Next smaller / next larger, incl. exact value under
        // both and the ends falling off to #N/A.
        set(&mut s, "E7", "=XMATCH(15,G2:G5,-1)");
        set(&mut s, "E8", "=XMATCH(15,G2:G5,1)");
        set(&mut s, "E9", "=XMATCH(10,G2:G5,-1)");
        set(&mut s, "E10", "=XMATCH(10,G2:G5,1)");
        set(&mut s, "E11", "=XMATCH(-1,G2:G5,-1)");
        set(&mut s, "E12", "=XMATCH(99,G2:G5,1)");
        assert_eq!(num(&s, "E7"), 2.0); // first of the two 10s in search order
        assert_eq!(num(&s, "E8"), 4.0);
        assert_eq!(num(&s, "E9"), 2.0);
        assert_eq!(num(&s, "E10"), 2.0);
        assert_eq!(val(&s, "E11"), CellValue::Error("#N/A".into()));
        assert_eq!(val(&s, "E12"), CellValue::Error("#N/A".into()));
        // Wildcard mode, horizontal array, binary search modes
        // (same result as linear on sorted data).
        set(&mut s, "E13", "=XMATCH(\"p*r\",A2:A5,2)");
        set(&mut s, "E14", "=XMATCH(\"lo\",A1:G1)");
        set(&mut s, "E15", "=XMATCH(20,G2:G5,0,2)");
        set(&mut s, "E16", "=XMATCH(0,G2:G5,0,-2)");
        assert_eq!(num(&s, "E13"), 2.0);
        assert_eq!(num(&s, "E14"), 7.0);
        assert_eq!(num(&s, "E15"), 4.0);
        assert_eq!(num(&s, "E16"), 1.0);
        // Honest errors: bad modes/arity/2-D array #VALUE!,
        // missing exact #N/A, lookup error propagates, number
        // never matches text.
        for (addr, formula, err) in [
            ("K2", "=XMATCH(10,G2:G5,3)", "#VALUE!"),
            ("K3", "=XMATCH(10,G2:G5,0,0)", "#VALUE!"),
            ("K4", "=XMATCH(10,G2:G5,0,3)", "#VALUE!"),
            ("K5", "=XMATCH(10)", "#VALUE!"),
            ("K6", "=XMATCH(10,G2:G5,0,1,1)", "#VALUE!"),
            ("K7", "=XMATCH(10,A2:G5)", "#VALUE!"),
            ("K8", "=XMATCH(\"fig\",A2:A5)", "#N/A"),
            ("K9", "=XMATCH(1/0,G2:G5)", "#DIV/0!"),
            ("K10", "=XMATCH(10,A2:A5)", "#N/A"),
        ] {
            set(&mut s, addr, formula);
            assert_eq!(val(&s, addr), CellValue::Error(err.into()), "{formula}");
        }
    }

    #[test]
    fn delete_row_and_col_shift_refs() {
        let mut s = Sheet::new("t");
        s.set(CellAddr::parse("A1").unwrap(), "1");
        s.set(CellAddr::parse("A2").unwrap(), "2");
        s.set(CellAddr::parse("A3").unwrap(), "4");
        s.set(CellAddr::parse("B1").unwrap(), "=SUM(A1:A3)");
        s.set(CellAddr::parse("B3").unwrap(), "=A2*10");
        s.delete_row(1); // row 2
        assert_eq!(num(&s, "A2"), 4.0);
        assert_eq!(s.input(CellAddr::parse("B1").unwrap()), "=SUM(A1:A2)");
        assert_eq!(num(&s, "B1"), 5.0);
        // Standalone ref to the deleted row is an honest #REF!.
        assert_eq!(
            val(&s, "B2"),
            CellValue::Error("#REF!".into()),
            "input {}",
            s.input(CellAddr::parse("B2").unwrap())
        );
        s.delete_col(0);
        assert_eq!(s.input(CellAddr::parse("A1").unwrap()), "=SUM(#REF!)");
        assert!(s.undo());
        assert!(s.undo());
        assert_eq!(num(&s, "B1"), 7.0);
    }

    #[test]
    fn sort_uses_evaluated_formula_values() {
        let mut s = Sheet::new("t");
        s.set(CellAddr::parse("A1").unwrap(), "x");
        s.set(CellAddr::parse("B1").unwrap(), "=9+1"); // 10
        s.set(CellAddr::parse("A2").unwrap(), "y");
        s.set(CellAddr::parse("B2").unwrap(), "=2+1"); // 3
        s.sort_rows(0, 1, 1, true);
        assert_eq!(val(&s, "A1"), CellValue::Text("y".into()));
        assert_eq!(val(&s, "A2"), CellValue::Text("x".into()));
    }

    #[test]
    fn sort_rows_and_undo() {
        let mut s = Sheet::from_csv("t", "b,2\na,3\nc,1\n");
        s.sort_rows(0, 2, 1, true);
        assert_eq!(val(&s, "A1"), CellValue::Text("c".into()));
        assert_eq!(val(&s, "A3"), CellValue::Text("a".into()));
        assert!(s.undo());
        assert_eq!(val(&s, "A1"), CellValue::Text("b".into()));
    }
    #[test]
    fn copy_paste_translates_relative_refs_and_keeps_anchors() {
        let mut s = Sheet::new("t");
        let at = |a: &str| CellAddr::parse(a).unwrap();
        s.set(at("A1"), "2");
        s.set(at("A2"), "3");
        s.set(at("B1"), "10");
        s.set(at("C1"), "=A1*$B$1+A$2+$A1+SUM(A1:A2)");
        let mut fmt = s.format(at("C1"));
        fmt.bold = true;
        s.set_format(at("C1"), fmt);
        assert_eq!(num(&s, "C1"), 2.0 * 10.0 + 3.0 + 2.0 + 5.0);
        // Copy C1, paste at D3 (one right, two down): relative
        // axes shift, $-anchored axes stay, format travels.
        let clip = s.copy_range(at("C1"), at("C1")).unwrap();
        assert!(s.paste(&clip, at("D3")));
        assert_eq!(s.input(at("D3")), "=B3*$B$1+B$2+$A3+SUM(B3:B4)");
        assert!(s.format(at("D3")).bold);
        // Paste is one undo step; the clipboard survives it.
        assert!(s.undo());
        assert_eq!(s.input(at("D3")), "");
        assert!(s.redo());
        assert_eq!(s.input(at("D3")), "=B3*$B$1+B$2+$A3+SUM(B3:B4)");
        // Pasting a rectangle clears empty source positions in
        // the destination and carries fully-inside merges.
        s.set(at("A5"), "Title");
        assert!(s.merge_cells(at("A5"), at("B5")));
        s.set(at("E5"), "stale");
        s.set(at("E6"), "stale");
        let clip = s.copy_range(at("A5"), at("B6")).unwrap();
        assert!(s.paste(&clip, at("E5")));
        assert_eq!(val(&s, "E5"), CellValue::Text("Title".into()));
        assert_eq!(s.merge_at(at("F5")), Some((at("E5"), at("F5"))));
        assert_eq!(s.input(at("E6")), "", "empty source clears dest");
        // A destination partly overlapped by an existing merge
        // refuses and changes nothing.
        let clip = s.copy_range(at("A1"), at("A1")).unwrap();
        assert!(!s.paste(&clip, at("F5")));
        assert_eq!(val(&s, "E5"), CellValue::Text("Title".into()));
        // Oversized rectangles refuse to copy.
        assert!(s
            .copy_range(CellAddr::new(0, 0), CellAddr::new(999, 999))
            .is_none());
    }

    #[test]
    fn paste_off_grid_refs_become_ref_errors() {
        let mut s = Sheet::new("t");
        let at = |a: &str| CellAddr::parse(a).unwrap();
        s.set(at("B2"), "=A1+SUM(A1:B2)+LOG10(100)+1E5+\"A1\"");
        let clip = s.copy_range(at("B2"), at("B2")).unwrap();
        // One left, one up: A1 and the range fall off the grid;
        // the function name, the scientific literal and the
        // string literal are untouched.
        assert!(s.paste(&clip, at("A1")));
        assert_eq!(s.input(at("A1")), "=#REF!+SUM(#REF!)+LOG10(100)+1E5+\"A1\"");
        assert_eq!(val(&s, "A1"), CellValue::Error("#REF!".into()));
    }

    #[test]
    fn fill_down_and_right_copy_with_translation() {
        let mut s = Sheet::new("t");
        let at = |a: &str| CellAddr::parse(a).unwrap();
        s.set(at("A1"), "2");
        s.set(at("A2"), "3");
        s.set(at("A3"), "4");
        s.set(at("B1"), "=A1*$A$1");
        // Fill B1 down over B1:B3.
        assert!(s.fill_down(at("B1"), at("B3")));
        assert_eq!(s.input(at("B2")), "=A2*$A$1");
        assert_eq!(s.input(at("B3")), "=A3*$A$1");
        assert_eq!(num(&s, "B3"), 8.0);
        assert!(s.undo(), "fill is one undo step");
        assert_eq!(s.input(at("B2")), "");
        assert!(s.redo());
        // Fill right: C1 holds =B1, filled to E1 shifts columns.
        s.set(at("C1"), "=B1+1");
        assert!(s.fill_right(at("C1"), at("E1")));
        assert_eq!(s.input(at("D1")), "=C1+1");
        assert_eq!(s.input(at("E1")), "=D1+1");
        // Empty source cells clear their targets.
        s.set(at("B6"), "stale");
        assert!(s.fill_down(at("B5"), at("B6")));
        assert_eq!(s.input(at("B6")), "");
        // Refusals: single row/column, merged intersection.
        assert!(!s.fill_down(at("A1"), at("B1")));
        assert!(!s.fill_right(at("A1"), at("A3")));
        assert!(s.merge_cells(at("A7"), at("B7")));
        assert!(!s.fill_down(at("A6"), at("A7")));
    }

    #[test]
    fn merges_model_own_format_and_structural_edits() {
        let mut s = Sheet::new("M");
        s.set(CellAddr::new(0, 0), "Title");
        s.set(CellAddr::new(1, 0), "cleared");
        assert!(!s.merge_cells(CellAddr::new(3, 3), CellAddr::new(3, 3)));
        assert!(s.merge_cells(CellAddr::new(2, 1), CellAddr::new(0, 0)));
        assert_eq!(s.merges, vec![(CellAddr::new(0, 0), CellAddr::new(2, 1))]);
        assert_eq!(
            s.value(CellAddr::new(0, 0)),
            CellValue::Text("Title".into())
        );
        assert_eq!(s.value(CellAddr::new(1, 0)), CellValue::Empty);
        assert!(s.is_covered(CellAddr::new(2, 1)));
        assert!(
            !s.merge_cells(CellAddr::new(1, 1), CellAddr::new(4, 4)),
            "overlap"
        );
        // Own format round-trips merges.
        let back = Sheet::from_own_format(&s.to_own_format()).unwrap();
        assert_eq!(back.merges, s.merges);
        // Undo restores merges too.
        assert!(s.unmerge_at(CellAddr::new(1, 1)));
        assert!(s.merges.is_empty());
        assert!(s.undo());
        assert_eq!(s.merges.len(), 1);
        // Insert/delete row shifts and shrinks merges.
        s.insert_row(0);
        assert_eq!(s.merges, vec![(CellAddr::new(0, 1), CellAddr::new(2, 2))]);
        s.delete_row(2);
        assert_eq!(s.merges, vec![(CellAddr::new(0, 1), CellAddr::new(2, 1))]);
        s.delete_row(1);
        assert!(s.merges.is_empty(), "merge on deleted row dropped");
    }

    #[test]
    fn named_ranges_evaluate_and_persist() {
        let mut s = Sheet::new("Budget");
        s.set(CellAddr::parse("A1").unwrap(), "10");
        s.set(CellAddr::parse("A2").unwrap(), "20");
        s.set(CellAddr::parse("A3").unwrap(), "30");
        s.define_name(
            "Amounts",
            CellAddr::parse("A1").unwrap(),
            CellAddr::parse("A3").unwrap(),
        )
        .unwrap();
        s.define_name(
            "Rate",
            CellAddr::parse("A1").unwrap(),
            CellAddr::parse("A1").unwrap(),
        )
        .unwrap();
        s.set(CellAddr::parse("B1").unwrap(), "=SUM(amounts)");
        s.set(CellAddr::parse("B2").unwrap(), "=Rate*2");
        s.set(CellAddr::parse("B3").unwrap(), "=INDEX(Amounts,2)");
        s.set(CellAddr::parse("B4").unwrap(), "=Amounts");
        s.set(CellAddr::parse("B5").unwrap(), "=NoSuchName");
        s.set(CellAddr::parse("B6").unwrap(), "=COUNTIF(Amounts,\">15\")");
        fn v(s: &Sheet, a: &str) -> CellValue {
            s.value(CellAddr::parse(a).unwrap())
        }
        assert_eq!(v(&s, "B1"), CellValue::Number(60.0));
        assert_eq!(v(&s, "B2"), CellValue::Number(20.0));
        assert_eq!(v(&s, "B3"), CellValue::Number(20.0));
        // Bare multi-cell name spills (Leap-26); B5/B6 are
        // occupied, so the spill is honestly obstructed.
        assert_eq!(v(&s, "B4"), CellValue::Error("#SPILL!".into()));
        assert_eq!(v(&s, "B5"), CellValue::Error("#NAME?".into()));
        assert_eq!(v(&s, "B6"), CellValue::Number(2.0));
        assert_eq!(s.named_range("AMOUNTS").unwrap().reference(), "A1:A3");
        assert!(s
            .precedents(CellAddr::parse("B1").unwrap())
            .contains(&"A2".to_string()));
        // Invalid names refused: cell refs, booleans, R1C1.
        for bad in ["A1", "Tax2024", "TRUE", "R1C1", "R", "1Rate", "has space"] {
            assert!(
                s.define_name(bad, CellAddr::new(0, 0), CellAddr::new(0, 0))
                    .is_err(),
                "{bad}"
            );
        }
        // Own format round-trips names; rename rewrites formulas;
        // delete makes uses #NAME?; undo restores.
        let back = Sheet::from_own_format(&s.to_own_format()).unwrap();
        assert_eq!(back.defined_names().len(), 2);
        assert_eq!(
            back.value(CellAddr::parse("B1").unwrap()),
            CellValue::Number(60.0)
        );
        s.rename_name("Amounts", "Values").unwrap();
        assert_eq!(s.input(CellAddr::parse("B1").unwrap()), "=SUM(Values)");
        assert_eq!(v(&s, "B1"), CellValue::Number(60.0));
        assert!(s.delete_name("Values"));
        assert_eq!(v(&s, "B1"), CellValue::Error("#NAME?".into()));
        assert!(s.undo());
        assert_eq!(v(&s, "B1"), CellValue::Number(60.0));
        // Insert/delete rows shift/shrink named ranges.
        s.insert_row(0);
        assert_eq!(s.named_range("Values").unwrap().reference(), "A2:A4");
        s.delete_row(1);
        assert_eq!(s.named_range("Values").unwrap().reference(), "A2:A3");
    }
    #[test]
    fn leap5_statistics_family() {
        let mut s = Sheet::new("t");
        for (i, v) in ["2", "4", "4", "6", "8"].iter().enumerate() {
            s.set(CellAddr::new(0, i as u32), *v);
            s.set(CellAddr::new(1, i as u32), "10");
        }
        s.set(CellAddr::parse("C1").unwrap(), "=SUMPRODUCT(A1:A5,B1:B5)");
        s.set(CellAddr::parse("C2").unwrap(), "=SUMPRODUCT(A1:A5)");
        s.set(CellAddr::parse("C3").unwrap(), "=SUMSQ(A1:A5)");
        s.set(CellAddr::parse("C4").unwrap(), "=MODE(A1:A5)");
        s.set(CellAddr::parse("C5").unwrap(), "=MODE.SNGL(1,2,3)");
        s.set(CellAddr::parse("C6").unwrap(), "=GEOMEAN(2,8)");
        s.set(CellAddr::parse("C7").unwrap(), "=HARMEAN(2,8)");
        s.set(CellAddr::parse("C8").unwrap(), "=AVEDEV(A1:A5)");
        s.set(CellAddr::parse("C9").unwrap(), "=DEVSQ(A1:A5)");
        s.set(CellAddr::parse("D1").unwrap(), "=PERCENTILE.INC(A1:A5,0.5)");
        s.set(CellAddr::parse("D2").unwrap(), "=PERCENTILE(A1:A5,0.25)");
        s.set(CellAddr::parse("D3").unwrap(), "=PERCENTILE.EXC(A1:A5,0.5)");
        s.set(CellAddr::parse("D4").unwrap(), "=QUARTILE.INC(A1:A5,3)");
        s.set(CellAddr::parse("D5").unwrap(), "=QUARTILE.EXC(A1:A5,1)");
        s.set(CellAddr::parse("D6").unwrap(), "=RANK.EQ(4,A1:A5)");
        s.set(CellAddr::parse("D7").unwrap(), "=RANK.AVG(4,A1:A5)");
        s.set(CellAddr::parse("D8").unwrap(), "=RANK(4,A1:A5,1)");
        s.set(CellAddr::parse("D9").unwrap(), "=RANK.EQ(5,A1:A5)");
        assert_eq!(num(&s, "C1"), 240.0);
        assert_eq!(num(&s, "C2"), 24.0);
        assert_eq!(num(&s, "C3"), 136.0);
        assert_eq!(num(&s, "C4"), 4.0);
        assert_eq!(val(&s, "C5"), CellValue::Error("#N/A".into()));
        assert!((num(&s, "C6") - 4.0).abs() < 1e-9);
        assert!((num(&s, "C7") - 3.2).abs() < 1e-9);
        assert!((num(&s, "C8") - 1.76).abs() < 1e-9);
        assert!((num(&s, "C9") - 20.8).abs() < 1e-9);
        assert_eq!(num(&s, "D1"), 4.0);
        assert_eq!(num(&s, "D2"), 4.0);
        assert_eq!(num(&s, "D3"), 4.0);
        assert_eq!(num(&s, "D4"), 6.0);
        assert_eq!(num(&s, "D5"), 3.0);
        assert_eq!(num(&s, "D6"), 3.0);
        assert_eq!(num(&s, "D7"), 3.5);
        assert_eq!(num(&s, "D8"), 2.0);
        assert_eq!(num(&s, "D9"), 3.0);
        // Honest errors, never invented values.
        s.set(CellAddr::parse("E1").unwrap(), "=SUMPRODUCT(A1:A5,A1:A4)");
        s.set(CellAddr::parse("E2").unwrap(), "=GEOMEAN(2,0)");
        s.set(CellAddr::parse("E3").unwrap(), "=PERCENTILE.INC(A1:A5,1.5)");
        s.set(CellAddr::parse("E4").unwrap(), "=PERCENTILE.EXC(A1:A5,0.1)");
        s.set(CellAddr::parse("E5").unwrap(), "=QUARTILE.EXC(A1:A5,0)");
        s.set(CellAddr::parse("E6").unwrap(), "=SUMPRODUCT(\"x\",3)");
        assert_eq!(val(&s, "E1"), CellValue::Error("#VALUE!".into()));
        assert_eq!(val(&s, "E2"), CellValue::Error("#NUM!".into()));
        assert_eq!(val(&s, "E3"), CellValue::Error("#NUM!".into()));
        assert_eq!(val(&s, "E4"), CellValue::Error("#NUM!".into()));
        assert_eq!(val(&s, "E5"), CellValue::Error("#NUM!".into()));
        assert_eq!(num(&s, "E6"), 0.0);
    }

    #[test]
    fn leap6_paired_statistics_and_regression() {
        let mut s = Sheet::new("t");
        // A = x 1..5, B = y 2,4,5,4,5 (slope 0.6, intercept 2.2),
        // D = 2,4,4,6,8, E = trimmed-mean data with an outlier.
        for (i, (x, y, d, e)) in [
            ("1", "2", "2", "1"),
            ("2", "4", "4", "2"),
            ("3", "5", "4", "3"),
            ("4", "4", "6", "4"),
            ("5", "5", "8", "100"),
        ]
        .iter()
        .enumerate()
        {
            s.set(CellAddr::new(0, i as u32), *x);
            s.set(CellAddr::new(1, i as u32), *y);
            s.set(CellAddr::new(3, i as u32), *d);
            s.set(CellAddr::new(4, i as u32), *e);
        }
        // A text/number pair is ignored, not zero-filled.
        s.set(CellAddr::parse("A6").unwrap(), "n/a");
        s.set(CellAddr::parse("B6").unwrap(), "99");
        let cases: &[(&str, &str, f64)] = &[
            ("F1", "=SLOPE(B1:B6,A1:A6)", 0.6),
            ("F2", "=INTERCEPT(B1:B5,A1:A5)", 2.2),
            ("F3", "=CORREL(B1:B5,A1:A5)", 0.7745966692414834),
            ("F4", "=RSQ(B1:B5,A1:A5)", 0.6),
            ("F5", "=STEYX(B1:B5,A1:A5)", 0.8944271909999159),
            ("F6", "=FORECAST(6,B1:B5,A1:A5)", 5.8),
            ("F7", "=FORECAST.LINEAR(6,B1:B5,A1:A5)", 5.8),
            ("F8", "=COVAR(B1:B5,A1:A5)", 1.2),
            ("F9", "=COVARIANCE.P(B1:B5,A1:A5)", 1.2),
            ("G1", "=COVARIANCE.S(B1:B5,A1:A5)", 1.5),
            ("G2", "=SKEW(D1:D5)", 0.40479600891093687),
            ("G3", "=KURT(D1:D5)", -0.17751479289941052),
            ("G4", "=TRIMMEAN(E1:E5,0.4)", 3.0),
            ("G5", "=TRIMMEAN(E1:E5,0)", 22.0),
            ("G6", "=VAR.P(D1:D5)", 4.16),
            ("G7", "=VAR.S(D1:D5)", 5.2),
            ("G8", "=STDEV.P(D1:D5)", 2.039607805437114),
            ("G9", "=STDEV.S(D1:D5)", 2.280350850198276),
        ];
        for (addr, formula, want) in cases {
            s.set(CellAddr::parse(addr).unwrap(), *formula);
            assert!(
                (num(&s, addr) - want).abs() < 1e-9,
                "{formula}: got {} want {want}",
                num(&s, addr)
            );
        }
        // Perfect fit: STEYX is exactly zero, CORREL exactly one.
        s.set(CellAddr::parse("H1").unwrap(), "=STEYX(A1:A5,A1:A5)");
        s.set(CellAddr::parse("H2").unwrap(), "=CORREL(A1:A5,A1:A5)");
        assert_eq!(num(&s, "H1"), 0.0);
        assert_eq!(num(&s, "H2"), 1.0);
        // Honest errors.
        let errors: &[(&str, &str, &str)] = &[
            ("I1", "=CORREL(A1:A5,A1:A4)", "#N/A"),
            ("I2", "=SLOPE(A1:A5,A1:A4)", "#DIV/0!"),
            ("I3", "=COVARIANCE.S(1,2)", "#DIV/0!"),
            ("I4", "=SKEW(1,2)", "#DIV/0!"),
            ("I5", "=KURT(3,3,3,3)", "#DIV/0!"),
            ("I6", "=TRIMMEAN(E1:E5,1.5)", "#NUM!"),
            ("I7", "=FORECAST(6,B1:B5,D1:D5)", "#DIV/0!"),
            ("I8", "=RSQ(A1:A5,A1:A4)", "#N/A"),
        ];
        for (addr, formula, want) in errors {
            s.set(CellAddr::parse(addr).unwrap(), *formula);
            if *addr != "I7" {
                assert_eq!(
                    val(&s, addr),
                    CellValue::Error(want.to_string()),
                    "{formula}"
                );
            }
        }
        // Zero x-variance (constant known_x) refuses.
        s.set(CellAddr::parse("J1").unwrap(), "7");
        s.set(CellAddr::parse("J2").unwrap(), "7");
        s.set(CellAddr::parse("J3").unwrap(), "7");
        s.set(CellAddr::parse("I7").unwrap(), "=FORECAST(6,B1:B3,J1:J3)");
        assert_eq!(val(&s, "I7"), CellValue::Error("#DIV/0!".into()));
        s.set(CellAddr::parse("I9").unwrap(), "=CORREL(B1:B3,J1:J3)");
        assert_eq!(val(&s, "I9"), CellValue::Error("#DIV/0!".into()));
    }

    #[test]
    fn combinatorics_engineering_and_roman() {
        let mut s = Sheet::new("t");
        let cases = [
            ("A1", "=FACT(5)", 120.0),
            ("A2", "=FACTDOUBLE(7)", 105.0),
            ("A3", "=FACTDOUBLE(8)", 384.0),
            ("A4", "=COMBIN(10,3)", 120.0),
            ("A5", "=COMBIN(100,98)", 4950.0),
            ("A6", "=PERMUT(10,3)", 720.0),
            ("A7", "=MULTINOMIAL(2,3,4)", 1260.0),
            ("A8", "=DELTA(5,5)+GESTEP(5,5)+DELTA(5)", 2.0),
            ("A9", "=FISHERINV(FISHER(0.5))", 0.5),
            ("B1", "=SUMX2MY2(2,3)", -5.0),
        ];
        for (addr, formula, want) in cases {
            s.set(CellAddr::parse(addr).unwrap(), formula);
            let got = num(&s, addr);
            assert!((got - want).abs() < 1e-9, "{formula}: {got} != {want}");
        }
        // Paired-array forms over ranges, text pair skipped.
        s.set(CellAddr::parse("C1").unwrap(), "1");
        s.set(CellAddr::parse("C2").unwrap(), "2");
        s.set(CellAddr::parse("D1").unwrap(), "3");
        s.set(CellAddr::parse("D2").unwrap(), "x");
        s.set(CellAddr::parse("E1").unwrap(), "=SUMXMY2(C1:C2,D1:D2)");
        assert_eq!(num(&s, "E1"), 4.0);
        s.set(CellAddr::parse("E2").unwrap(), "=SUMX2PY2(C1:C2,D1:D1)");
        assert_eq!(val(&s, "E2"), CellValue::Error("#N/A".into()));
        s.set(CellAddr::parse("C3").unwrap(), "3");
        s.set(CellAddr::parse("E3").unwrap(), "=SERIESSUM(2,0,1,C1:C3)");
        assert_eq!(num(&s, "E3"), 17.0);
        for (formula, want) in [
            ("=ROMAN(499)", "CDXCIX"),
            ("=ROMAN(499,1)", "LDVLIV"),
            ("=ROMAN(499,2)", "XDIX"),
            ("=ROMAN(499,3)", "VDIV"),
            ("=ROMAN(499,4)", "ID"),
            ("=ROMAN(2026)", "MMXXVI"),
            ("=ROMAN(0)", ""),
        ] {
            s.set(CellAddr::parse("F1").unwrap(), formula);
            assert_eq!(val(&s, "F1"), CellValue::Text(want.into()), "{formula}");
        }
        for (formula, err) in [
            ("=FACT(-1)", "#NUM!"),
            ("=FACT(171)", "#NUM!"),
            ("=COMBIN(3,5)", "#NUM!"),
            ("=FISHER(1)", "#NUM!"),
            ("=ROMAN(4000)", "#VALUE!"),
            ("=ROMAN(10,5)", "#VALUE!"),
        ] {
            s.set(CellAddr::parse("F2").unwrap(), formula);
            assert_eq!(val(&s, "F2"), CellValue::Error(err.into()), "{formula}");
        }
    }

    #[test]
    fn depreciation_and_loan_split_family() {
        let mut s = Sheet::new("t");
        // Documented Excel examples.
        let cases = [
            ("A1", "=SLN(30000,7500,10)", 2250.0),
            ("A2", "=SYD(30000,7500,10,1)", 4090.909090909091),
            ("A3", "=DDB(2400,300,10,1)", 480.0),
            ("A4", "=DDB(2400,300,10,2)", 384.0),
            ("A5", "=DB(1000000,100000,6,1,7)", 186083.33333333334),
            ("A6", "=DB(1000000,100000,6,2,7)", 259639.41666666666),
            ("A7", "=VDB(2400,300,10,0,1)", 480.0),
            ("A8", "=EFFECT(0.0525,4)", 0.0535426673708241),
            ("A9", "=NOMINAL(0.0535426673708241,4)", 0.0525),
            ("B1", "=DOLLARDE(1.02,16)", 1.125),
            ("B2", "=DOLLARFR(1.125,16)", 1.02),
            ("B3", "=IPMT(0.1,1,2,1000)", -100.0),
            ("B4", "=PPMT(0.1,1,2,1000)", -476.1904761904762),
            ("B5", "=IPMT(0.1,1,2,1000,0,1)", 0.0),
            ("B6", "=CUMIPMT(0.1,2,1000,1,2,0)", -152.38095238095238),
            ("B7", "=CUMPRINC(0.1,2,1000,1,2,0)", -1000.0),
            // Bool type coerces to 1, not dropped/shifted.
            ("B8", "=IPMT(0.1,1,2,1000,0,TRUE)", 0.0),
        ];
        for (addr, formula, want) in cases {
            s.set(CellAddr::parse(addr).unwrap(), formula);
            let got = num(&s, addr);
            assert!((got - want).abs() < 1e-6, "{formula}: {got} != {want}");
        }
        // IPMT + PPMT is PMT in every period, both types.
        for ty in [0, 1] {
            for per in 1..=12 {
                s.set(
                    CellAddr::parse("C1").unwrap(),
                    &format!("=IPMT(0.01,{per},12,10000,0,{ty})+PPMT(0.01,{per},12,10000,0,{ty})-PMT(0.01,12,10000,0,{ty})"),
                );
                assert!(num(&s, "C1").abs() < 1e-9, "type {ty} per {per}");
            }
        }
        // VDB over the whole life reaches salvage exactly
        // (switch to straight line).
        s.set(CellAddr::parse("C2").unwrap(), "=VDB(2400,300,10,0,10)");
        assert!((num(&s, "C2") - 2100.0).abs() < 1e-9);
        // No-switch still caps each period at book-salvage
        // (Excel/Calc semantics): pure declining would end
        // at 2400*0.8^10 = 257.7, below the 300 salvage, so
        // the cap bites in year 10 and the total is also
        // exactly 2100 here.
        s.set(
            CellAddr::parse("C3").unwrap(),
            "=VDB(2400,300,10,0,10,2,TRUE)",
        );
        assert!((num(&s, "C3") - 2100.0).abs() < 1e-9);
        // With salvage below the declining end book value,
        // no-switch genuinely falls short of cost-salvage:
        // total is 2400 - 2400*0.8^10, not 2300.
        s.set(
            CellAddr::parse("C5").unwrap(),
            "=VDB(2400,100,10,0,10,2,TRUE)",
        );
        assert!((num(&s, "C5") - (2400.0 - 2400.0 * 0.8f64.powi(10))).abs() < 1e-9);
        assert!(num(&s, "C5") < 2300.0);
        for (formula, err) in [
            ("=SLN(100,10,0)", "#DIV/0!"),
            ("=SYD(100,10,5,6)", "#NUM!"),
            ("=DDB(100,10,5,1000000000)", "#NUM!"),
            ("=IPMT(0.1,3,2,1000)", "#NUM!"),
            ("=CUMIPMT(0,12,1000,1,2,0)", "#NUM!"),
            ("=EFFECT(0,4)", "#NUM!"),
            ("=DOLLARDE(1.02,0)", "#DIV/0!"),
        ] {
            s.set(CellAddr::parse("C4").unwrap(), formula);
            assert_eq!(val(&s, "C4"), CellValue::Error(err.into()), "{formula}");
        }
    }

    #[test]
    fn database_family() {
        let mut s = Sheet::new("t");
        // Database A1:C6, criteria blocks in E:F.
        for (addr, value) in [
            ("A1", "Name"),
            ("B1", "Dept"),
            ("C1", "Salary"),
            ("A2", "David"),
            ("B2", "Sales"),
            ("C2", "100"),
            ("A3", "Davina"),
            ("B3", "Sales"),
            ("C3", "200"),
            ("A4", "Dana"),
            ("B4", "Ops"),
            ("C4", "300"),
            ("A5", "David"),
            ("B5", "Ops"),
            ("C5", "400"),
            ("A6", "Eve"),
            ("B6", "Sales"),
            // Prefix criteria: Dav + Sales matches David and
            // Davina in Sales (database text is a prefix test,
            // unlike COUNTIF equality).
            ("E1", "Name"),
            ("F1", "Dept"),
            ("E2", "Dav"),
            ("F2", "Sales"),
            // AND across columns, comparison criteria.
            ("E4", "Name"),
            ("F4", "Salary"),
            ("E5", "David"),
            ("F5", ">150"),
            // Exact-text criteria via ="=David".
            ("E7", "Name"),
            ("E8", "=\"=David\""),
            // Repeated header: both conditions AND.
            ("E10", "Salary"),
            ("F10", "Salary"),
            ("E11", ">=200"),
            ("F11", "<=300"),
            // OR rows.
            ("E13", "Name"),
            ("E14", "Dana"),
            ("E15", "Eve"),
            // No-match criteria.
            ("E17", "Dept"),
            ("E18", "HR"),
            // Unknown criteria header (computed criteria).
            ("E20", "Nope"),
            ("E21", "x"),
            // Wildcard prefix criteria.
            ("E23", "Name"),
            ("E24", "D*v"),
            // Blank condition row matches every record.
            ("E26", "Name"),
            ("F26", "Dept"),
        ] {
            s.set(CellAddr::parse(addr).unwrap(), value);
        }
        let cases = [
            ("=DSUM(A1:C6,\"Salary\",E1:F2)", 300.0),
            ("=DSUM(A1:C6,3,E1:F2)", 300.0),
            ("=DSUM(A1:C6,\"salary\",E1:F2)", 300.0),
            ("=DCOUNT(A1:C6,\"Salary\",E1:F2)", 2.0),
            ("=DCOUNTA(A1:C6,\"Salary\",E1:F2)", 2.0),
            ("=DAVERAGE(A1:C6,\"Salary\",E1:F2)", 150.0),
            ("=DMAX(A1:C6,\"Salary\",E1:F2)", 200.0),
            ("=DMIN(A1:C6,\"Salary\",E1:F2)", 100.0),
            ("=DPRODUCT(A1:C6,\"Salary\",E1:F2)", 20000.0),
            ("=DSTDEV(A1:C6,\"Salary\",E1:F2)", 5000f64.sqrt()),
            ("=DSTDEVP(A1:C6,\"Salary\",E1:F2)", 50.0),
            ("=DVAR(A1:C6,\"Salary\",E1:F2)", 5000.0),
            ("=DVARP(A1:C6,\"Salary\",E1:F2)", 2500.0),
            ("=DGET(A1:C6,\"Salary\",E4:F5)", 400.0),
            ("=DSUM(A1:C6,\"Salary\",E7:E8)", 500.0),
            ("=DSUM(A1:C6,\"Salary\",E10:F11)", 500.0),
            // OR rows: Dana (300) and Eve (blank salary).
            ("=DSUM(A1:C6,\"Salary\",E13:E15)", 300.0),
            ("=DCOUNTA(A1:C6,\"Salary\",E13:E15)", 1.0),
            ("=DCOUNTA(A1:C6,\"Name\",E13:E15)", 2.0),
            // No matches: sums/counts/extremes are 0.
            ("=DSUM(A1:C6,\"Salary\",E17:E18)", 0.0),
            ("=DCOUNT(A1:C6,\"Salary\",E17:E18)", 0.0),
            ("=DMAX(A1:C6,\"Salary\",E17:E18)", 0.0),
            ("=DPRODUCT(A1:C6,\"Salary\",E17:E18)", 0.0),
            // Wildcard prefix: David + Davina + David.
            ("=DSUM(A1:C6,\"Salary\",E23:E24)", 700.0),
            // Blank condition row: all records, blank ignored.
            ("=DSUM(A1:C6,\"Salary\",E26:F27)", 1000.0),
            ("=DCOUNT(A1:C6,\"Salary\",E26:F27)", 4.0),
        ];
        for (formula, want) in cases {
            s.set(CellAddr::parse("A8").unwrap(), formula);
            let got = num(&s, "A8");
            assert!((got - want).abs() < 1e-9, "{formula}: {got} != {want}");
        }
        // DGET returns the field value itself, text included.
        s.set(
            CellAddr::parse("A8").unwrap(),
            "=DGET(A1:C6,\"Name\",E4:F5)",
        );
        assert_eq!(val(&s, "A8"), CellValue::Text("David".into()));
        for (formula, err) in [
            ("=DGET(A1:C6,\"Salary\",E17:E18)", "#VALUE!"),
            ("=DGET(A1:C6,\"Salary\",E7:E8)", "#NUM!"),
            ("=DAVERAGE(A1:C6,\"Salary\",E17:E18)", "#DIV/0!"),
            ("=DSTDEV(A1:C6,\"Salary\",E4:F5)", "#DIV/0!"),
            ("=DSUM(A1:C6,\"Nope\",E1:F2)", "#VALUE!"),
            ("=DSUM(A1:C6,9,E1:F2)", "#VALUE!"),
            ("=DSUM(A1:C6,0,E1:F2)", "#VALUE!"),
            ("=DSUM(A1:C6,\"Salary\",E20:E21)", "#VALUE!"),
            ("=DSUM(A1:C6,\"Salary\")", "#VALUE!"),
        ] {
            s.set(CellAddr::parse("A8").unwrap(), formula);
            assert_eq!(val(&s, "A8"), CellValue::Error(err.into()), "{formula}");
        }
    }

    #[test]
    fn mirr_xnpv_xirr_family() {
        let mut s = Sheet::new("t");
        // MIRR documented example: -120000, 39000, 30000,
        // 21000, 37000, 46000 at 10% / 12% = 12.61%.
        for (i, amount) in [-120000, 39000, 30000, 21000, 37000, 46000]
            .iter()
            .enumerate()
        {
            s.set(CellAddr::new(0, i as u32), &amount.to_string());
        }
        s.set(CellAddr::parse("B1").unwrap(), "=MIRR(A1:A6,0.1,0.12)");
        assert!((num(&s, "B1") - 0.12609413036590516).abs() < 1e-9);
        // XNPV/XIRR over serial dates one year apart.
        s.set(CellAddr::parse("C1").unwrap(), "-1000");
        s.set(CellAddr::parse("C2").unwrap(), "1100");
        s.set(CellAddr::parse("D1").unwrap(), "45000");
        s.set(CellAddr::parse("D2").unwrap(), "45365");
        s.set(CellAddr::parse("E1").unwrap(), "=XNPV(0.1,C1:C2,D1:D2)");
        assert!(num(&s, "E1").abs() < 1e-9);
        s.set(CellAddr::parse("E2").unwrap(), "=XIRR(C1:C2,D1:D2)");
        assert!((num(&s, "E2") - 0.1).abs() < 1e-9);
        // A date before the first date is #NUM! (explicit
        // cells, since a reversed range normalises).
        s.set(CellAddr::parse("F1").unwrap(), "45365");
        s.set(CellAddr::parse("F2").unwrap(), "45000");
        s.set(CellAddr::parse("E3").unwrap(), "=XNPV(0.1,C1:C2,F1:F2)");
        assert_eq!(val(&s, "E3"), CellValue::Error("#NUM!".into()));
        s.set(CellAddr::parse("E4").unwrap(), "=MIRR(C2:C2,0.1,0.12)");
        assert_eq!(val(&s, "E4"), CellValue::Error("#DIV/0!".into()));
    }

    #[test]
    fn leap7_financial_family() {
        let mut s = Sheet::new("t");
        for (i, v) in ["-1000", "300", "400", "500"].iter().enumerate() {
            s.set(CellAddr::new(0, i as u32), *v);
        }
        // Excel reference values (sign convention included).
        s.set(CellAddr::parse("C1").unwrap(), "=FV(0.01,10,-100)");
        s.set(CellAddr::parse("C2").unwrap(), "=PV(0.08,10,-1000)");
        s.set(CellAddr::parse("C3").unwrap(), "=PMT(0.08/12,120,-100000)");
        s.set(CellAddr::parse("C4").unwrap(), "=NPER(0.01,-100,1000)");
        s.set(CellAddr::parse("C5").unwrap(), "=RATE(10,-100,1000)");
        s.set(CellAddr::parse("C6").unwrap(), "=NPV(0.1,300,400,500)");
        s.set(CellAddr::parse("C7").unwrap(), "=IRR(A1:A4)");
        s.set(CellAddr::parse("C8").unwrap(), "=FV(0,10,-100,-500)");
        s.set(CellAddr::parse("C9").unwrap(), "=PMT(0,10,-1000)");
        assert!(
            (num(&s, "C1") - 1046.2212541217).abs() < 1e-6,
            "{}",
            num(&s, "C1")
        );
        assert!(
            (num(&s, "C2") - 6710.0813989414).abs() < 1e-6,
            "{}",
            num(&s, "C2")
        );
        assert!(
            (num(&s, "C3") - 1213.2759435536).abs() < 1e-4,
            "{}",
            num(&s, "C3")
        );
        assert!(
            (num(&s, "C4") - 10.5886444594).abs() < 1e-6,
            "{}",
            num(&s, "C4")
        );
        assert!(num(&s, "C5").abs() < 1e-9, "{}", num(&s, "C5"));
        assert!(
            (num(&s, "C6") - 978.9631855748).abs() < 1e-6,
            "{}",
            num(&s, "C6")
        );
        assert!((num(&s, "C7") - 0.088963).abs() < 1e-5, "{}", num(&s, "C7"));
        assert_eq!(num(&s, "C8"), 1500.0);
        assert_eq!(num(&s, "C9"), 100.0);
        // Round trip: PMT then FV returns the loan to ~zero.
        s.set(
            CellAddr::parse("D1").unwrap(),
            "=FV(0.08/12,120,-C3,100000)",
        );
        assert!(num(&s, "D1").abs() < 1e-6, "{}", num(&s, "D1"));
        // Honest errors.
        let errors: &[(&str, &str, &str)] = &[
            ("E1", "=IRR(100,200)", "#NUM!"),
            ("E2", "=NPV(-1,100)", "#NUM!"),
            ("E3", "=FV(0.01,10)", "#VALUE!"),
            ("E4", "=RATE(0,-100,1000)", "#NUM!"),
            ("E5", "=NPER(0,0,1000)", "#DIV/0!"),
            ("E6", "=PMT(0,0,-1000)", "#DIV/0!"),
        ];
        for (addr, formula, want) in errors {
            s.set(CellAddr::parse(addr).unwrap(), *formula);
            assert_eq!(
                val(&s, addr),
                CellValue::Error(want.to_string()),
                "{formula}"
            );
        }
    }

    #[test]
    fn freeze_and_filter_model_and_own_format() {
        let mut s = Sheet::new("Data");
        for (addr, v) in [
            ("A1", "Region"),
            ("B1", "Sales"),
            ("A2", "North"),
            ("B2", "10"),
            ("A3", "South"),
            ("B3", "20"),
            ("A4", "north"),
            ("B4", "30"),
            ("B5", "40"),
        ] {
            s.set(CellAddr::parse(addr).unwrap(), v);
        }
        assert!(s.set_freeze(1, 1));
        assert!(!s.set_freeze(99_999, 0));
        assert!(s.set_filter(AutoFilter {
            lo: CellAddr::parse("A1").unwrap(),
            hi: CellAddr::parse("B5").unwrap(),
            criteria: BTreeMap::new(),
        }));
        let (values, blank) = s.filter_values(0);
        assert_eq!(values, vec!["North".to_string(), "South".to_string()]);
        assert!(blank);
        assert!(s.set_filter_criterion(0, vec!["NORTH".into()], false));
        assert!(!s.row_hidden(0), "header never hidden");
        assert!(!s.row_hidden(1));
        assert!(s.row_hidden(2), "South filtered out");
        assert!(!s.row_hidden(3), "case-insensitive match");
        assert!(s.row_hidden(4), "blank excluded");
        assert_eq!(s.filter_counts(), (2, 4));
        // Own-format round trip keeps freeze + filter + criteria.
        let text = s.to_own_format();
        assert!(text.contains("freeze|1|1"), "{text}");
        let back = Sheet::from_own_format(&text).unwrap();
        assert_eq!(back.freeze, (1, 1));
        assert_eq!(back.filter, s.filter);
        assert_eq!(back.filter_counts(), (2, 4));
        assert!(s.clear_filter());
        assert_eq!(s.filter_counts(), (0, 0));
        assert!(!s.row_hidden(2));
    }

    #[test]
    fn custom_filter_criteria_model_and_own_format() {
        let mut s = Sheet::new("Data");
        for (addr, v) in [
            ("A1", "Region"),
            ("B1", "Sales"),
            ("A2", "North"),
            ("B2", "10"),
            ("A3", "South"),
            ("B3", "20"),
            ("A4", "Northwest"),
            ("B4", "many"),
            ("A5", "East"),
            ("B5", "30"),
        ] {
            s.set(CellAddr::parse(addr).unwrap(), v);
        }
        assert!(s.set_filter(AutoFilter {
            lo: CellAddr::parse("A1").unwrap(),
            hi: CellAddr::parse("B5").unwrap(),
            criteria: BTreeMap::new(),
        }));
        // Comparison: numeric only, text "many" never passes >15.
        assert!(s.set_filter_column_text(1, ">15"));
        assert!(s.row_hidden(1), "10 filtered out");
        assert!(!s.row_hidden(2), "20 passes");
        assert!(s.row_hidden(3), "text does not pass a numeric test");
        assert!(!s.row_hidden(4));
        assert_eq!(s.filter_counts(), (2, 4));
        // Two criteria joined by AND, via the prompt spelling.
        assert!(s.set_filter_column_text(1, ">=20 and <30"));
        assert_eq!(s.filter_counts(), (1, 4));
        assert!(!s.row_hidden(2));
        // Text test on the other column combines (both must pass).
        assert!(s.set_filter_column_text(0, "contains:north"));
        assert_eq!(s.filter_counts(), (0, 4), "South/20 fails contains");
        assert!(s.set_filter_column_text(1, ""));
        assert_eq!(s.filter_counts(), (2, 4), "North + Northwest");
        // Begins/ends/not-contains and label round trip.
        let col = ColumnFilter::parse("begins:nor").unwrap();
        assert_eq!(col.label(), "begins:nor");
        assert!(ColumnFilter::parse("").is_none());
        assert!(ColumnFilter::parse(">").is_none());
        assert!(ColumnFilter::parse(">1 and North,South").is_none());
        let values = ColumnFilter::parse("North,South,(blanks)").unwrap();
        assert_eq!(values.label(), "North,South,(blanks)");
        assert!(values.matches("", &CellValue::Empty));
        // Own-format round trip keeps custom criteria + join.
        assert!(s.set_filter_column_text(1, "<15 or >25"));
        let text = s.to_own_format();
        assert!(text.contains("filtercustom|0"), "{text}");
        assert!(text.contains("filtercrit|<|15"), "{text}");
        let back = Sheet::from_own_format(&text).unwrap();
        assert_eq!(back.filter, s.filter);
        assert_eq!(back.filter_counts(), s.filter_counts());
        // Bounds: too many criteria / outside column refused.
        assert!(!s.set_filter_custom(
            9,
            vec![CustomCriterion::new(FilterOp::GreaterThan, "1")],
            true
        ));
        assert!(!s.set_filter_custom(0, Vec::new(), true));
    }

    #[test]
    fn math_trig_text_info_family() {
        let mut s = Sheet::new("t");
        let cases: &[(&str, f64)] = &[
            ("=SIN(PI()/2)", 1.0),
            ("=COS(0)", 1.0),
            ("=TAN(0)", 0.0),
            ("=ASIN(1)", std::f64::consts::FRAC_PI_2),
            ("=ACOS(1)", 0.0),
            ("=ATAN(1)", std::f64::consts::FRAC_PI_4),
            ("=ATAN2(1,1)", std::f64::consts::FRAC_PI_4),
            ("=SINH(0)", 0.0),
            ("=COSH(0)", 1.0),
            ("=TANH(0)", 0.0),
            ("=ASINH(0)", 0.0),
            ("=ACOSH(1)", 0.0),
            ("=ATANH(0)", 0.0),
            ("=EXP(1)", std::f64::consts::E),
            ("=LN(EXP(2))", 2.0),
            ("=LOG(1000)", 3.0),
            ("=LOG(8,2)", 3.0),
            ("=LOG10(100)", 2.0),
            ("=SQRTPI(1)", std::f64::consts::PI.sqrt()),
            ("=DEGREES(PI())", 180.0),
            ("=RADIANS(180)", std::f64::consts::PI),
            ("=EVEN(1.5)", 2.0),
            ("=EVEN(-1)", -2.0),
            ("=EVEN(0)", 0.0),
            ("=ODD(2)", 3.0),
            ("=ODD(-2)", -3.0),
            ("=ODD(0)", 1.0),
            ("=MROUND(10,3)", 9.0),
            ("=MROUND(-10,-3)", -9.0),
            ("=QUOTIENT(-7,2)", -3.0),
            ("=CEILING.MATH(4.1)", 5.0),
            ("=CEILING.MATH(-4.1)", -4.0),
            ("=CEILING.MATH(-4.1,1,1)", -5.0),
            ("=FLOOR.MATH(4.9)", 4.0),
            ("=FLOOR.MATH(-4.1,1,1)", -4.0),
            ("=MOD(-3,2)", 1.0),
            ("=MOD(3,-2)", -1.0),
            ("=TYPE(1)", 1.0),
            ("=TYPE(\"x\")", 2.0),
            ("=TYPE(TRUE())", 4.0),
            ("=N(TRUE())", 1.0),
            ("=N(\"x\")", 0.0),
            ("=ROW(B5)", 5.0),
            ("=COLUMN(B5)", 2.0),
            ("=ROWS(A1:C4)", 4.0),
            ("=COLUMNS(A1:C4)", 3.0),
            ("=CHOOSE(2,10,20,30)", 20.0),
            ("=SWITCH(2,1,10,2,20,99)", 20.0),
            ("=SWITCH(7,1,10,99)", 99.0),
        ];
        for (i, (formula, want)) in cases.iter().enumerate() {
            let addr = CellAddr::new(0, i as u32);
            s.set(addr, *formula);
            match s.value(addr) {
                CellValue::Number(n) => {
                    assert!((n - want).abs() < 1e-9, "{formula} = {n}, want {want}")
                }
                other => panic!("{formula} = {other:?}"),
            }
        }
        // Lazy branches: untaken errors never surface.
        s.set(CellAddr::parse("B1").unwrap(), "=CHOOSE(1,5,1/0)");
        assert_eq!(num(&s, "B1"), 5.0);
        s.set(CellAddr::parse("B2").unwrap(), "=SWITCH(1,1,5,2,1/0)");
        assert_eq!(num(&s, "B2"), 5.0);
        s.set(
            CellAddr::parse("B3").unwrap(),
            "=XOR(TRUE(),FALSE(),TRUE())",
        );
        assert_eq!(val(&s, "B3"), CellValue::Bool(false));
        s.set(CellAddr::parse("B4").unwrap(), "=TRUE()");
        assert_eq!(val(&s, "B4"), CellValue::Bool(true));
        s.set(CellAddr::parse("B5").unwrap(), "=ISREF(A1)");
        assert_eq!(val(&s, "B5"), CellValue::Bool(true));
        s.set(CellAddr::parse("B6").unwrap(), "=ISREF(1+1)");
        assert_eq!(val(&s, "B6"), CellValue::Bool(false));
        s.set(CellAddr::parse("C1").unwrap(), "=1+2");
        s.set(CellAddr::parse("B7").unwrap(), "=ISFORMULA(C1)");
        assert_eq!(val(&s, "B7"), CellValue::Bool(true));
        s.set(CellAddr::parse("B8").unwrap(), "=FORMULATEXT(C1)");
        assert_eq!(val(&s, "B8"), CellValue::Text("=1+2".into()));
        s.set(CellAddr::parse("B9").unwrap(), "=FORMULATEXT(A100)");
        assert_eq!(val(&s, "B9"), CellValue::Error("#N/A".into()));
        let texts: &[(&str, &str)] = &[
            ("=CONCATENATE(\"a\",1,\"b\")", "a1b"),
            ("=T(\"x\")", "x"),
            ("=T(5)", ""),
            ("=ADDRESS(2,3)", "$C$2"),
            ("=ADDRESS(2,3,4)", "C2"),
            ("=ADDRESS(2,3,2)", "C$2"),
            ("=ADDRESS(2,3,1,FALSE(),\"My Sheet\")", "'My Sheet'!R2C3"),
            ("=FIXED(1234.567,2)", "1,234.57"),
            ("=FIXED(1234.567,2,TRUE())", "1234.57"),
            ("=FIXED(1234,-2)", "1,200"),
            ("=DOLLAR(-1234.5)", "($1,234.50)"),
            ("=DOLLAR(5,0)", "$5"),
            ("=TEXT(0.1234,\"0.0%\")", "12.3%"),
            ("=TEXT(1234.5,\"#,##0.00\")", "1,234.50"),
            ("=TEXT(-5,\"0;(0)\")", "(5)"),
            ("=TEXT(0,\"0;-0;\"\"zero\"\"\")", "zero"),
            ("=TEXT(5,\"000\")", "005"),
            ("=TEXT(DATE(2026,12,18),\"yyyy-mm-dd\")", "2026-12-18"),
            ("=TEXT(DATE(2026,1,5),\"d-mmm-yy\")", "5-Jan-26"),
            ("=TEXT(TIME(13,5,9),\"hh:mm:ss\")", "13:05:09"),
            ("=TEXT(TIME(13,5,0),\"h:mm AM/PM\")", "1:05 PM"),
            ("=TEXT(5,\"\"\"$\"\"0.00\")", "$5.00"),
        ];
        for (i, (formula, want)) in texts.iter().enumerate() {
            let addr = CellAddr::new(3, i as u32);
            s.set(addr, *formula);
            assert_eq!(
                s.value(addr),
                CellValue::Text(want.to_string()),
                "{formula}"
            );
        }
        let errors: &[(&str, &str)] = &[
            ("=ASIN(2)", "#NUM!"),
            ("=LN(0)", "#NUM!"),
            ("=LOG(10,1)", "#NUM!"),
            ("=ATAN2(0,0)", "#DIV/0!"),
            ("=MROUND(10,-3)", "#NUM!"),
            ("=QUOTIENT(1,0)", "#DIV/0!"),
            ("=CHOOSE(9,1)", "#VALUE!"),
            ("=SWITCH(9,1,10)", "#N/A"),
            ("=NA()", "#N/A"),
            ("=ROWS()", "#VALUE!"),
            ("=TEXT(5,\"bogus\")", "#VALUE!"),
            ("=ADDRESS(0,1)", "#VALUE!"),
        ];
        for (i, (formula, want)) in errors.iter().enumerate() {
            let addr = CellAddr::new(4, i as u32);
            s.set(addr, *formula);
            assert_eq!(
                s.value(addr),
                CellValue::Error(want.to_string()),
                "{formula}"
            );
        }
    }

    #[test]
    fn text_information_completion_sheet_level() {
        // Chief lane 4, 2026-12-23: ASC/DBCS/JIS,
        // BAHTTEXT, NUMBERVALUE, PHONETIC, CELL,
        // ERROR.TYPE, INFO, ISERR, ISEVEN, ISODD, SHEET,
        // SHEETS through the formula engine.
        let mut s = Sheet::new("Data");
        s.set(CellAddr::parse("A1").unwrap(), "42");
        s.set(CellAddr::parse("A2").unwrap(), "hello");
        s.set_format(
            CellAddr::parse("A1").unwrap(),
            CellFormat {
                num_fmt: NumFmt::Fixed2,
                ..Default::default()
            },
        );
        let cases: &[(&str, CellValue)] = &[
            ("=ASC(\"Ｅｘｃｅｌ\")", CellValue::Text("Excel".into())),
            ("=JIS(\"Excel\")", CellValue::Text("Ｅｘｃｅｌ".into())),
            ("=DBCS(\"ｶﾀｶﾅ\")", CellValue::Text("カタカナ".into())),
            (
                "=BAHTTEXT(1234)",
                CellValue::Text("หนึ่งพันสองร้อยสามสิบสี่บาทถ้วน".into()),
            ),
            ("=NUMBERVALUE(\"2.500,27\",\",\",\".\")", CellValue::Number(2500.27)),
            ("=PHONETIC(A2)", CellValue::Text("hello".into())),
            ("=ISERR(1/0)", CellValue::Bool(true)),
            ("=ISERR(NA())", CellValue::Bool(false)),
            ("=ISERR(5)", CellValue::Bool(false)),
            ("=ISEVEN(4)", CellValue::Bool(true)),
            ("=ISODD(4)", CellValue::Bool(false)),
            ("=ERROR.TYPE(1/0)", CellValue::Number(2.0)),
            ("=ERROR.TYPE(NA())", CellValue::Number(7.0)),
            ("=ERROR.TYPE(5)", CellValue::Error("#N/A".into())),
            ("=CELL(\"address\",B3)", CellValue::Text("$B$3".into())),
            ("=CELL(\"col\",B3)", CellValue::Number(2.0)),
            ("=CELL(\"row\",B3)", CellValue::Number(3.0)),
            ("=CELL(\"contents\",A1)", CellValue::Number(42.0)),
            ("=CELL(\"type\",A1)", CellValue::Text("v".into())),
            ("=CELL(\"type\",A2)", CellValue::Text("l".into())),
            ("=CELL(\"type\",Z9)", CellValue::Text("b".into())),
            ("=CELL(\"format\",A1)", CellValue::Text("F2".into())),
            ("=CELL(\"format\",A2)", CellValue::Text("G".into())),
            ("=CELL(\"filename\",A1)", CellValue::Text(String::new())),
            ("=CELL(\"protect\",A1)", CellValue::Number(0.0)),
            ("=CELL(\"bogus\",A1)", CellValue::Error("#VALUE!".into())),
            ("=INFO(\"recalc\")", CellValue::Text("Automatic".into())),
            ("=INFO(\"numfile\")", CellValue::Number(1.0)),
            ("=INFO(\"origin\")", CellValue::Text("$A:$A$1".into())),
            ("=INFO(\"memavail\")", CellValue::Error("#N/A".into())),
            ("=INFO(\"bogus\")", CellValue::Error("#VALUE!".into())),
            ("=SHEET()", CellValue::Number(1.0)),
            ("=SHEET(\"Data\")", CellValue::Number(1.0)),
            ("=SHEET(\"Nope\")", CellValue::Error("#N/A".into())),
            ("=SHEETS()", CellValue::Number(1.0)),
            ("=SHEETS(A1:B2)", CellValue::Number(1.0)),
        ];
        for (i, (formula, want)) in cases.iter().enumerate() {
            let addr = CellAddr::new(3, i as u32);
            s.set(addr, *formula);
            assert_eq!(&s.value(addr), want, "{formula}");
        }
        // CELL with omitted reference is the host cell.
        s.set(CellAddr::parse("E7").unwrap(), "=CELL(\"address\")");
        assert_eq!(val(&s, "E7"), CellValue::Text("$E$7".into()));
        // Workbook tab order drives SHEET/SHEETS/INFO.
        s.workbook_order = vec!["Cover".into(), "Data".into(), "Calc".into()];
        s.set(CellAddr::parse("F1").unwrap(), "=SHEET()");
        s.set(CellAddr::parse("F2").unwrap(), "=SHEET(\"Calc\")");
        s.set(CellAddr::parse("F3").unwrap(), "=SHEETS()");
        s.set(CellAddr::parse("F4").unwrap(), "=SHEETS(Cover:Calc!A1)");
        s.set(CellAddr::parse("F5").unwrap(), "=INFO(\"numfile\")");
        assert_eq!(num(&s, "F1"), 2.0);
        assert_eq!(num(&s, "F2"), 3.0);
        assert_eq!(num(&s, "F3"), 3.0);
        assert_eq!(num(&s, "F4"), 3.0);
        assert_eq!(num(&s, "F5"), 3.0);
        // Elementwise broadcast with an error cell.
        s.set(CellAddr::parse("G1").unwrap(), "2");
        s.set(CellAddr::parse("G2").unwrap(), "=1/0");
        s.set(CellAddr::parse("G3").unwrap(), "3");
        s.set(CellAddr::parse("H1").unwrap(), "=ISEVEN(G1:G3)");
        assert_eq!(val(&s, "H1"), CellValue::Bool(true));
        assert_eq!(val(&s, "H2"), CellValue::Error("#DIV/0!".into()));
        assert_eq!(val(&s, "H3"), CellValue::Bool(false));
        s.set(CellAddr::parse("I1").unwrap(), "=ERROR.TYPE(G1:G3)");
        assert_eq!(val(&s, "I1"), CellValue::Error("#N/A".into()));
        assert_eq!(val(&s, "I2"), CellValue::Number(2.0));
    }
    #[test]
    fn top_colour_dynamic_filters_model_and_own_format() {
        let mut s = Sheet::new("Data");
        // B: 10,20,20,40,text ; C: ISO dates; A fills vary.
        for (addr, v) in [
            ("A1", "Region"),
            ("B1", "Sales"),
            ("C1", "When"),
            ("A2", "North"),
            ("B2", "10"),
            ("C2", "2026-12-18"),
            ("A3", "South"),
            ("B3", "20"),
            ("C3", "2026-12-17"),
            ("A4", "East"),
            ("B4", "20"),
            ("C4", "2026-11-30"),
            ("A5", "West"),
            ("B5", "40"),
            ("C5", "2027-01-05"),
            ("A6", "Central"),
            ("B6", "many"),
            ("C6", "not a date"),
        ] {
            s.set(CellAddr::parse(addr).unwrap(), v);
        }
        let mut fmt = CellFormat::default();
        fmt.fill = Some(0xFF0000);
        s.set_format(CellAddr::parse("A2").unwrap(), fmt);
        s.set_format(CellAddr::parse("A4").unwrap(), fmt);
        fmt.fill = None;
        fmt.ink = Some(0x0000FF);
        s.set_format(CellAddr::parse("A3").unwrap(), fmt);
        assert!(s.set_filter(AutoFilter {
            lo: CellAddr::parse("A1").unwrap(),
            hi: CellAddr::parse("C6").unwrap(),
            criteria: BTreeMap::new(),
        }));
        // Top 2 items: threshold 20, ties expand to 3 rows;
        // text never passes.
        assert!(s.set_filter_column_text(1, "top:2"));
        assert_eq!(s.filter_counts(), (3, 5));
        assert!(s.row_hidden(1) && s.row_hidden(5));
        assert_eq!(s.hidden_rows(), vec![1, 5]);
        // Bottom 50% of 4 numbers selects 2 (10 and one 20;
        // tie at 20 expands to 3).
        assert!(s.set_filter_column_text(1, "bottom:50%"));
        assert_eq!(s.filter_counts(), (3, 5));
        assert!(!s.row_hidden(1) && s.row_hidden(4));
        // Bounds refused, prompt label round-trips.
        assert!(ColumnFilter::parse("top:0").is_none());
        assert!(ColumnFilter::parse("top:501").is_none());
        assert!(ColumnFilter::parse("bottom:101%").is_none());
        assert_eq!(ColumnFilter::parse("top:10%").unwrap().label(), "top:10%");
        // Above average (avg 22.5): only 40. Below: 10,20,20.
        assert!(s.set_filter_column_text(1, "above-average"));
        assert_eq!(s.filter_counts(), (1, 5));
        assert!(!s.row_hidden(4));
        assert!(s.set_filter_column_text(1, "below-average"));
        assert_eq!(s.filter_counts(), (3, 5));
        assert!(s.set_filter_column_text(1, ""));
        // Colour: fill red rows 2 and 4 (1-based data rows
        // North/East); font blue is South; no-fill is rest.
        assert_eq!(s.filter_colours(0, false), (vec![0xFF0000], true));
        assert!(s.set_filter_column_text(0, "colour:FF0000"));
        assert_eq!(s.filter_counts(), (2, 5));
        assert!(s.set_filter_column_text(0, "fontcolour:0000FF"));
        assert_eq!(s.filter_counts(), (1, 5));
        assert!(!s.row_hidden(2), "South font blue");
        assert!(s.set_filter_column_text(0, "colour:none"));
        assert_eq!(s.filter_counts(), (3, 5));
        assert!(ColumnFilter::parse("colour:XYZ").is_none());
        assert!(s.set_filter_column_text(0, ""));
        // Dynamic date kinds need an explicit reference.
        assert!(ColumnFilter::parse("dynamic:today").is_none());
        assert!(s.set_filter_column_text(2, "dynamic:today@2026-12-18"));
        assert_eq!(s.filter_counts(), (1, 5));
        assert!(!s.row_hidden(1));
        assert!(s.set_filter_column_text(2, "dynamic:this-month@2026-12-18"));
        assert_eq!(s.filter_counts(), (2, 5), "Dec 17+18");
        assert!(s.set_filter_column_text(2, "dynamic:last-month@2026-12-18"));
        assert_eq!(s.filter_counts(), (1, 5), "Nov 30");
        assert!(s.set_filter_column_text(2, "dynamic:this-quarter@2026-12-18"));
        assert_eq!(s.filter_counts(), (3, 5), "Q4: Nov+Dec");
        assert!(s.set_filter_column_text(2, "dynamic:q1"));
        assert_eq!(s.filter_counts(), (1, 5), "Jan 2027");
        assert!(s.set_filter_column_text(2, "dynamic:m12"));
        assert_eq!(s.filter_counts(), (2, 5));
        assert!(s.set_filter_column_text(2, "dynamic:year-to-date@2026-12-18"));
        assert_eq!(s.filter_counts(), (3, 5));
        // Week bounds: 2026-12-18 is a Friday; Sun..Sat is
        // Dec 13..19, so Dec 17+18 pass, Nov 30 does not.
        assert!(s.set_filter_column_text(2, "dynamic:this-week@2026-12-18"));
        assert_eq!(s.filter_counts(), (2, 5));
        // Own-format round trip for all three forms at once.
        assert!(s.set_filter_column_text(0, "colour:FF0000"));
        assert!(s.set_filter_column_text(1, "top:2"));
        assert!(s.set_filter_column_text(2, "dynamic:this-month@2026-12-18"));
        let text = s.to_own_format();
        assert!(text.contains("filtertop|2|0|0"), "{text}");
        assert!(text.contains("filtercolour|ff0000|0"), "{text}");
        assert!(text.contains("filterdynamic|this-month|"), "{text}");
        let back = Sheet::from_own_format(&text).unwrap();
        assert_eq!(back.filter, s.filter);
        assert_eq!(back.filter_counts(), s.filter_counts());
        assert_eq!(
            back.filter.as_ref().unwrap().criteria[&2].label(),
            "dynamic:this-month@2026-12-18"
        );
    }

    #[test]
    fn dynamic_filter_clock_reanchor() {
        // Unix 2026-12-18T15:58:59Z -> serial for 2026-12-18;
        // offset shifts the local day honestly.
        let serial = unix_to_excel_serial(1_797_609_539, 0).unwrap();
        assert_eq!(excel_serial_ymd(serial), (2026, 12, 18));
        assert_eq!(
            unix_to_excel_serial(1_797_609_539, 330).map(excel_serial_ymd),
            Some((2026, 12, 18))
        );
        assert_eq!(unix_to_excel_serial(-2_600_000_000, 0), None);
        // Bare dynamic:today needs the host anchor; explicit wins.
        assert!(ColumnFilter::parse("dynamic:today").is_none());
        let f = ColumnFilter::parse_at("dynamic:today", Some(serial)).unwrap();
        assert_eq!(f.label(), "dynamic:today@2026-12-18");
        let f = ColumnFilter::parse_at("dynamic:today@2026-01-01", Some(serial)).unwrap();
        assert_eq!(f.label(), "dynamic:today@2026-01-01");
        // Average kinds ignore a supplied anchor.
        let f = ColumnFilter::parse_at("dynamic:above-average", Some(serial)).unwrap();
        assert_eq!(f.label(), "dynamic:above-average");

        let mut s = Sheet::new("Data");
        for (addr, v) in [
            ("A1", "When"),
            ("B1", "Sales"),
            ("A2", "2026-12-18"),
            ("B2", "10"),
            ("A3", "2026-11-30"),
            ("B3", "20"),
            ("A4", "2027-01-05"),
            ("B4", "30"),
        ] {
            s.set(CellAddr::parse(addr).unwrap(), v);
        }
        assert!(s.set_filter(AutoFilter {
            lo: CellAddr::parse("A1").unwrap(),
            hi: CellAddr::parse("B4").unwrap(),
            criteria: BTreeMap::new(),
        }));
        // Stale November anchor: this-month shows Nov row only.
        assert!(s.set_filter_column_text(0, "dynamic:this-month@2026-11-15"));
        assert_eq!(s.filter_counts(), (1, 3));
        assert_eq!(s.stale_dynamic_filters(serial).len(), 1);
        // Imported-bounds filter on B is stale too, then the
        // re-anchor moves both; counts follow the new window.
        assert!(s.set_filter_dynamic(
            1,
            DynamicFilter {
                kind: DynamicFilterKind::ThisMonth,
                reference_serial: None,
                val: Some(1.0),
                max_val: Some(2.0),
            }
        ));
        let report = s.reanchor_dynamic_filters(serial);
        assert_eq!(report.changed, 2);
        assert_eq!(report.from_imported_bounds, 1);
        assert!(s.stale_dynamic_filters(serial).is_empty());
        // A=this-month Dec (row2), B=this-month over numbers
        // 10/20/30 as serials in 1900: no row passes both.
        assert_eq!(s.filter_counts(), (0, 3));
        // Second re-anchor is a no-op and says so.
        let report = s.reanchor_dynamic_filters(serial);
        assert_eq!((report.changed, report.already_current), (0, 2));
        // Clear B: December row visible again.
        assert!(s.set_filter_column_text(1, ""));
        assert_eq!(s.filter_counts(), (1, 3));
        assert_eq!(
            s.filter.as_ref().unwrap().criteria[&0].label(),
            "dynamic:this-month@2026-12-18"
        );
        // Anchor age / stale primitives.
        let d = s.filter.as_ref().unwrap().criteria[&0].dynamic.unwrap();
        assert_eq!(d.anchor_age_days(serial + 31), Some(31));
        assert!(d.is_stale(serial + 1));
        assert!(!d.is_stale(serial));
        assert!(d.reanchored(0).is_none());
    }
    #[test]
    fn leap20_conditional_formatting_kinds_and_priority() {
        let mut s = Sheet::new("CF");
        for (addr, input) in [
            ("A1", "10"),
            ("A2", "200"),
            ("A3", "200"),
            ("A4", "5"),
            ("B1", "done"),
            ("B2", "pending"),
        ] {
            s.set(CellAddr::parse(addr).unwrap(), input);
        }
        let a = |x: &str| CellAddr::parse(x).unwrap();
        // CellIs + duplicate + text + top + average + formula.
        assert!(s.add_cf_rule(
            CfRule::parse(">100 fill:FFC7CE ink:9C0006 bold", a("A1"), a("A4")).unwrap()
        ));
        assert!(s.add_cf_rule(CfRule::parse("duplicate fill:FFEB9C", a("A1"), a("A4")).unwrap()));
        assert!(s.add_cf_rule(
            CfRule::parse("contains:done fill:C6EFCE ink:006100", a("B1"), a("B2")).unwrap()
        ));
        assert!(s.add_cf_rule(CfRule::parse("top:1 fill:DDEBF7", a("A1"), a("A4")).unwrap()));
        assert!(
            s.add_cf_rule(CfRule::parse("formula:$A1>50 fill:FFF2CC", a("A1"), a("A4")).unwrap())
        );
        // A2: >100 wins fill/ink/bold; duplicate/top/formula
        // also match but contribute nothing already set.
        let fmt = s.effective_format(a("A2"));
        assert_eq!(fmt.fill, Some(0xFFC7CE));
        assert_eq!(fmt.ink, Some(0x9C0006));
        assert!(fmt.bold);
        assert_eq!(s.cf_matching_rules(a("A2")).len(), 4);
        // A1 matches none; B1 matches text; B2 none.
        assert_eq!(s.effective_format(a("A1")).fill, None);
        assert_eq!(s.effective_format(a("B1")).fill, Some(0xC6EFCE));
        assert_eq!(s.effective_format(a("B2")).fill, None);
        // Between / average / unique on a fresh sheet.
        let mut t = Sheet::new("T");
        for (i, v) in ["1", "2", "3", "100"].iter().enumerate() {
            t.set(CellAddr::new(0, i as u32), *v);
        }
        assert!(t.add_cf_rule(CfRule::parse("between 2 3 fill:111111", a("A1"), a("A4")).unwrap()));
        assert!(
            t.add_cf_rule(CfRule::parse("above-average fill:222222", a("A1"), a("A4")).unwrap())
        );
        assert!(t.add_cf_rule(CfRule::parse("unique ink:333333", a("A1"), a("A4")).unwrap()));
        assert_eq!(t.effective_format(a("A2")).fill, Some(0x111111));
        assert_eq!(t.effective_format(a("A4")).fill, Some(0x222222));
        assert_eq!(t.effective_format(a("A1")).ink, Some(0x333333));
        // Stop-if-true ends the cascade.
        let mut u = Sheet::new("U");
        u.set(a("A1"), "50");
        assert!(u.add_cf_rule(CfRule::parse(">10 fill:AAAAAA stop", a("A1"), a("A1")).unwrap()));
        assert!(u.add_cf_rule(CfRule::parse(">10 ink:BBBBBB", a("A1"), a("A1")).unwrap()));
        assert_eq!(u.cf_matching_rules(a("A1")).len(), 1);
        assert_eq!(u.effective_format(a("A1")).ink, None);
        // Undo removes the last rule; clear-in-range counts.
        assert!(u.undo());
        assert_eq!(u.cf_rules.len(), 1);
        assert_eq!(u.clear_cf_rules_in(a("A1"), a("A1")), 1);
        assert!(u.cf_rules.is_empty());
        // Own-format round trip keeps every kind + style.
        let text = s.to_own_format();
        assert!(text.contains("cf|"), "{text}");
        let back = Sheet::from_own_format(&text).unwrap();
        assert_eq!(back.cf_rules, s.cf_rules);
        assert_eq!(back.effective_format(a("A2")).fill, Some(0xFFC7CE));
        // Insert/delete row shifts rule ranges.
        let mut v = Sheet::new("V");
        v.set(a("A2"), "9");
        assert!(v.add_cf_rule(CfRule::parse(">5 fill:123456", a("A2"), a("A3")).unwrap()));
        v.insert_row(0);
        assert_eq!(v.cf_rules[0].lo, a("A3"));
        assert_eq!(v.effective_format(a("A3")).fill, Some(0x123456));
        v.delete_row(0);
        assert_eq!(v.cf_rules[0].lo, a("A2"));
        // Bad prompt forms refuse.
        assert!(CfRule::parse("frobnicate", a("A1"), a("A2")).is_none());
        assert!(CfRule::parse("> fill:ZZZZZZ", a("A1"), a("A2")).is_none());
        assert!(CfRule::parse("top:9999", a("A1"), a("A2")).is_none());
    }

    #[test]
    fn leap21_visual_and_time_conditional_formatting() {
        let a = |x: &str| CellAddr::parse(x).unwrap();
        let mut s = Sheet::new("Visual");
        for (i, v) in ["0", "50", "100"].iter().enumerate() {
            s.set(CellAddr::new(0, i as u32), *v);
        }
        // 2-stop scale: endpoints exact, midpoint interpolated.
        assert!(s.add_cf_rule(CfRule::parse("scale:000000-FFFFFF", a("A1"), a("A3")).unwrap()));
        assert_eq!(s.effective_format(a("A1")).fill, Some(0x000000));
        assert_eq!(s.effective_format(a("A3")).fill, Some(0xFFFFFF));
        assert_eq!(s.effective_format(a("A2")).fill, Some(0x808080));
        // 3-stop scale with percentile midpoint.
        let mut t = Sheet::new("T3");
        for (i, v) in ["0", "10", "20", "30", "100"].iter().enumerate() {
            t.set(CellAddr::new(0, i as u32), *v);
        }
        assert!(
            t.add_cf_rule(CfRule::parse("scale:FF0000-FFFF00-00FF00", a("A1"), a("A5")).unwrap())
        );
        assert_eq!(t.effective_format(a("A3")).fill, Some(0xFFFF00));
        // Data bar fractions + hidevalue.
        assert!(s.add_cf_rule(CfRule::parse("bar:638EC6", a("A1"), a("A3")).unwrap()));
        assert_eq!(s.cf_visual(a("A1")).bar, Some((0.0, 0x638EC6, true)));
        assert_eq!(s.cf_visual(a("A2")).bar.map(|b| b.0), Some(0.5));
        assert_eq!(s.cf_visual(a("A3")).bar.map(|b| b.0), Some(1.0));
        // Icon buckets by percent thresholds; reverse flips.
        assert!(s.add_cf_rule(CfRule::parse("icons:3traffic", a("A1"), a("A3")).unwrap()));
        assert_eq!(s.cf_visual(a("A1")).icon.as_ref().map(|i| i.1), Some(0));
        assert_eq!(s.cf_visual(a("A2")).icon.as_ref().map(|i| i.1), Some(1));
        assert_eq!(s.cf_visual(a("A3")).icon.as_ref().map(|i| i.1), Some(2));
        assert!(s.cf_visual(a("A2")).label().contains("data bar 50%"));
        let mut r = Sheet::new("R");
        for (i, v) in ["0", "100"].iter().enumerate() {
            r.set(CellAddr::new(0, i as u32), *v);
        }
        assert!(r.add_cf_rule(
            CfRule::parse("icons:5quarters reverse hidevalue", a("A1"), a("A2")).unwrap()
        ));
        assert_eq!(
            r.cf_visual(a("A2")).icon,
            Some(("5Quarters".into(), 0, 5, false))
        );
        // Priority: an earlier CellIs fill beats the scale.
        let mut p = Sheet::new("P");
        for (i, v) in ["0", "100"].iter().enumerate() {
            p.set(CellAddr::new(0, i as u32), *v);
        }
        assert!(p.add_cf_rule(CfRule::parse(">50 fill:123456", a("A1"), a("A2")).unwrap()));
        assert!(p.add_cf_rule(CfRule::parse("scale:000000-FFFFFF", a("A1"), a("A2")).unwrap()));
        assert_eq!(p.effective_format(a("A2")).fill, Some(0x123456));
        assert_eq!(p.effective_format(a("A1")).fill, Some(0x000000));
        // Time period: explicit anchor, ISO text + serials.
        let mut d = Sheet::new("Dates");
        d.set(a("A1"), "2026-12-18");
        d.set(a("A2"), "2026-11-30");
        d.set(a("A3"), "2026-12-25");
        assert!(
            CfRule::parse("time:today", a("A1"), a("A3")).is_none(),
            "no anchor, no guess"
        );
        assert!(d.add_cf_rule(
            CfRule::parse("time:this-month@2026-12-18 fill:C6EFCE", a("A1"), a("A3")).unwrap()
        ));
        assert_eq!(d.effective_format(a("A1")).fill, Some(0xC6EFCE));
        assert_eq!(d.effective_format(a("A2")).fill, None);
        assert_eq!(d.effective_format(a("A3")).fill, Some(0xC6EFCE));
        // last7Days bounds + re-anchor moves the window.
        let serial = cell_serial_day(&CellValue::Text("2026-12-18".into())).unwrap();
        assert_eq!(
            cf_time_period_bounds("last7Days", Some(serial)),
            Some((serial - 6, serial))
        );
        assert_eq!(cf_time_period_bounds("today", None), None);
        assert_eq!(d.reanchor_time_period_rules(serial + 40), 1);
        assert_eq!(d.effective_format(a("A1")).fill, None);
        // Own-format round trip for every new kind.
        let text = s.to_own_format();
        let back = Sheet::from_own_format(&text).unwrap();
        assert_eq!(back.cf_rules, s.cf_rules);
        assert_eq!(back.cf_visual(a("A2")), s.cf_visual(a("A2")));
        let dtext = d.to_own_format();
        assert_eq!(Sheet::from_own_format(&dtext).unwrap().cf_rules, d.cf_rules);
        // Bad forms refuse.
        assert!(CfRule::parse("scale:FF0000", a("A1"), a("A2")).is_none());
        assert!(CfRule::parse("bar:ZZZZZZ", a("A1"), a("A2")).is_none());
        assert!(CfRule::parse("icons:9bogus", a("A1"), a("A2")).is_none());
        assert!(CfRule::parse("time:someday@2026-12-18", a("A1"), a("A2")).is_none());
        // Threshold encode/decode.
        for th in [
            CfThreshold::min(),
            CfThreshold::percent(33.5),
            CfThreshold::num(-2.0),
        ] {
            assert_eq!(CfThreshold::decode(&th.encode()), Some(th));
        }
        assert!(CfThreshold::decode("percent:101").is_none());
    }

    #[test]
    fn leap22_data_validation_kinds_and_entry_check() {
        let mut sheet = Sheet::new("Data");
        let a1 = CellAddr::parse("A1").unwrap();
        let a3 = CellAddr::parse("A3").unwrap();
        assert!(sheet.add_dv_rule(DvRule::parse("whole between 1 10", a1, a3).unwrap()));
        sheet.set(a1, "5");
        sheet.set(CellAddr::parse("A2").unwrap(), "11");
        sheet.set(a3, "2.5");
        // A2 out of range, A3 not whole.
        let (invalid, total) = sheet.dv_invalid_cells(10);
        assert_eq!(total, 2);
        assert_eq!(invalid.len(), 2);
        // Entry check: literal judged, formula not, blank passes.
        assert!(sheet.dv_check_input(a1, "7").is_none());
        assert!(sheet.dv_check_input(a1, "70").is_some());
        assert!(sheet.dv_check_input(a1, "=70").is_none());
        assert!(sheet.dv_check_input(a1, "").is_none());
        assert!(sheet.dv_check_input(a1, "text").is_some());

        // List + no-blank + warning style.
        let b1 = CellAddr::parse("B1").unwrap();
        let rule = DvRule::parse(
            "list:Red,Green,Blue no-blank warn msg:Pick_a_colour",
            b1,
            b1,
        )
        .unwrap();
        assert_eq!(rule.error_style, DvErrorStyle::Warning);
        assert_eq!(rule.error_message, "Pick a colour");
        assert!(sheet.add_dv_rule(rule));
        assert!(sheet.dv_check_input(b1, "green").is_none());
        assert!(sheet.dv_check_input(b1, "Purple").is_some());
        assert!(
            sheet.dv_check_input(b1, "").is_some(),
            "no-blank rejects blank"
        );

        // List range source, date, text length, custom.
        sheet.set(CellAddr::parse("F1").unwrap(), "North");
        sheet.set(CellAddr::parse("F2").unwrap(), "South");
        let c1 = CellAddr::parse("C1").unwrap();
        assert!(sheet.add_dv_rule(DvRule::parse("list:$F$1:$F$2", c1, c1).unwrap()));
        assert!(sheet.dv_check_input(c1, "South").is_none());
        assert!(sheet.dv_check_input(c1, "East").is_some());
        let d1 = CellAddr::parse("D1").unwrap();
        assert!(sheet.add_dv_rule(DvRule::parse("date >=2026-01-01", d1, d1).unwrap()));
        assert!(sheet.dv_check_input(d1, "2026-12-18").is_none());
        assert!(sheet.dv_check_input(d1, "2025-12-31").is_some());
        let e1 = CellAddr::parse("E1").unwrap();
        assert!(sheet.add_dv_rule(DvRule::parse("textlen <=3", e1, e1).unwrap()));
        assert!(sheet.dv_check_input(e1, "abc").is_none());
        assert!(sheet.dv_check_input(e1, "abcd").is_some());
        let g1 = CellAddr::parse("G1").unwrap();
        assert!(sheet.add_dv_rule(DvRule::parse("custom:$A1>0", g1, g1).unwrap()));
        assert!(sheet
            .dv_violation(g1, Some(&CellValue::Number(1.0)))
            .is_none());
        // Bad prompts refuse.
        assert!(DvRule::parse("whole between 1", a1, a1).is_none());
        assert!(DvRule::parse("bogus >1", a1, a1).is_none());
        assert!(DvRule::parse("list:", a1, a1).is_none());
    }

    #[test]
    fn leap22_dv_own_format_undo_and_row_shift() {
        let mut sheet = Sheet::new("Data");
        let a2 = CellAddr::parse("A2").unwrap();
        let a4 = CellAddr::parse("A4").unwrap();
        assert!(sheet.add_dv_rule(
            DvRule::parse("decimal >0 no-blank info msg:Positive_only", a2, a4).unwrap()
        ));
        assert!(sheet.add_dv_rule(
            DvRule::parse(
                "list:Yes,No",
                CellAddr::parse("B2").unwrap(),
                CellAddr::parse("B2").unwrap()
            )
            .unwrap()
        ));
        let back = Sheet::from_own_format(&sheet.to_own_format()).unwrap();
        assert_eq!(back.dv_rules, sheet.dv_rules);
        // Undo removes the last rule, redo restores it.
        assert!(sheet.undo());
        assert_eq!(sheet.dv_rules.len(), 1);
        assert!(sheet.redo());
        assert_eq!(sheet.dv_rules.len(), 2);
        // Insert row above shifts rule ranges.
        sheet.insert_row(0);
        assert_eq!(sheet.dv_rules[0].lo, CellAddr::parse("A3").unwrap());
        assert_eq!(sheet.dv_rules[0].hi, CellAddr::parse("A5").unwrap());
        // Delete the rule's only row removes a single-row rule.
        sheet.delete_row(2);
        assert_eq!(sheet.dv_rules.len(), 1, "{:?}", sheet.dv_rules);
        // Clear intersecting.
        assert_eq!(
            sheet.clear_dv_rules_in(CellAddr::new(0, 0), CellAddr::new(9, 9)),
            1
        );
        assert!(sheet.dv_rules.is_empty());
    }

    fn addr(s: &str) -> CellAddr {
        CellAddr::parse(s).unwrap()
    }

    #[test]
    fn leap23_cross_sheet_refs_ranges_and_names() {
        let mut data = Sheet::new("Data");
        data.set(addr("A1"), "10");
        data.set(addr("A2"), "20");
        data.set(addr("A3"), "30");
        data.define_name("Amounts", addr("A1"), addr("A3")).unwrap();
        let mut calc = Sheet::new("Calc");
        calc.set(addr("A1"), "=Data!A1+Data!A2");
        calc.set(addr("A2"), "=SUM(Data!A1:A3)");
        calc.set(addr("A3"), "=SUM(Data!Amounts)");
        calc.set(addr("A4"), "=SUM(Data!A1:Data!A3)");
        calc.set(addr("A5"), "=VLOOKUP(20,Data!A1:A3,1,FALSE)");
        calc.set(addr("A6"), "=INDEX(Data!A1:A3,3)");
        calc.set(addr("A7"), "=Calc!A1*2");
        // Unlinked single-sheet recalc: honest #REF!, not zero.
        assert_eq!(calc.display(addr("A1")), "#REF!");
        let mut sheets = vec![data, calc];
        let report = recalc_workbook(&mut sheets);
        assert!(report.missing_sheets.is_empty(), "{report:?}");
        assert!(report.cycle_cells.is_empty(), "{report:?}");
        let calc = &sheets[1];
        assert_eq!(calc.display(addr("A1")), "30");
        assert_eq!(calc.display(addr("A2")), "60");
        assert_eq!(calc.display(addr("A3")), "60");
        assert_eq!(calc.display(addr("A4")), "60");
        assert_eq!(calc.display(addr("A5")), "20");
        assert_eq!(calc.display(addr("A6")), "30");
        assert_eq!(calc.display(addr("A7")), "60");
        // Edit the source sheet: dependents refresh on recalc.
        sheets[0].set(addr("A1"), "100");
        recalc_workbook(&mut sheets);
        assert_eq!(sheets[1].display(addr("A1")), "120");
        assert_eq!(sheets[1].display(addr("A2")), "150");
    }

    #[test]
    fn leap23_quoted_sheet_and_3d_range() {
        let mut jan = Sheet::new("Jan");
        jan.set(addr("A1"), "1");
        let mut feb = Sheet::new("Feb");
        feb.set(addr("A1"), "2");
        let mut my = Sheet::new("My Sheet");
        my.set(addr("A1"), "40");
        let mut total = Sheet::new("Total");
        total.set(addr("A1"), "=SUM(Jan:Feb!A1)");
        total.set(addr("A2"), "='My Sheet'!A1+2");
        total.set(addr("A3"), "=SUM(Feb:Jan!A1)");
        total.set(addr("A4"), "=SUM(Jan:Nope!A1)");
        let mut sheets = vec![jan, feb, my, total];
        let report = recalc_workbook(&mut sheets);
        assert_eq!(report.missing_sheets, vec!["Nope".to_string()]);
        let total = &sheets[3];
        assert_eq!(total.display(addr("A1")), "3");
        assert_eq!(total.display(addr("A2")), "42");
        assert_eq!(total.display(addr("A3")), "3");
        assert_eq!(total.display(addr("A4")), "#REF!");
    }

    #[test]
    fn leap23_cross_sheet_cycle_and_missing_sheet() {
        let mut a = Sheet::new("A");
        a.set(addr("A1"), "=B!A1+1");
        a.set(addr("A2"), "=Ghost!A1");
        let mut b = Sheet::new("B");
        b.set(addr("A1"), "=A!A1+1");
        b.set(addr("A2"), "=A!A1*2");
        let mut sheets = vec![a, b];
        let report = recalc_workbook(&mut sheets);
        assert_eq!(report.cycle_cells.len(), 2, "{report:?}");
        assert_eq!(report.missing_sheets, vec!["Ghost".to_string()]);
        assert_eq!(sheets[0].display(addr("A1")), "#CYCLE!");
        assert_eq!(sheets[1].display(addr("A1")), "#CYCLE!");
        // Dependent of a cycle cell propagates the error.
        assert_eq!(sheets[1].display(addr("A2")), "#CYCLE!");
        assert_eq!(sheets[0].display(addr("A2")), "#REF!");
    }

    #[test]
    fn leap23_chain_across_three_sheets_converges() {
        let mut a = Sheet::new("A");
        a.set(addr("A1"), "5");
        let mut b = Sheet::new("B");
        b.set(addr("A1"), "=A!A1*2");
        let mut c = Sheet::new("C");
        c.set(addr("A1"), "=B!A1+1");
        // Reverse order: fixpoint rounds must still converge.
        let mut sheets = vec![c, b, a];
        let report = recalc_workbook(&mut sheets);
        assert!(report.rounds >= 2, "{report:?}");
        assert_eq!(sheets[0].display(addr("A1")), "11");
        assert_eq!(sheets[1].display(addr("A1")), "10");
    }

    #[test]
    fn leap23_insert_row_does_not_move_cross_sheet_refs() {
        let mut s = Sheet::new("Calc");
        s.set(addr("A5"), "=Data!A1+A1");
        s.set(addr("A6"), "=SUM(Sheet1:Sheet3!A1)");
        s.insert_row(0);
        assert_eq!(s.input(addr("A6")), "=Data!A1+A2");
        assert_eq!(s.input(addr("A7")), "=SUM(Sheet1:Sheet3!A1)");
        // Copy translation shifts relative cross-sheet refs.
        assert_eq!(
            translate_formula("Data!A1+'My Sheet'!B2", 1, 1),
            "Data!B2+'My Sheet'!C3"
        );
        assert_eq!(
            translate_formula("SUM(Jan:Feb!A1)", 0, 1),
            "SUM(Jan:Feb!A2)"
        );
    }

    #[test]
    fn leap23_own_format_round_trips_cross_sheet_formulas() {
        let mut data = Sheet::new("Data");
        data.set(addr("A1"), "7");
        let mut calc = Sheet::new("Calc");
        calc.set(addr("A1"), "=Data!A1*3");
        let text = Sheet::workbook_to_own_format(&[data, calc], 1);
        let (mut sheets, active) = Sheet::workbook_from_own_format(&text).unwrap();
        assert_eq!(active, 1);
        recalc_workbook(&mut sheets);
        assert_eq!(sheets[1].display(addr("A1")), "21");
    }

    fn spill_sheet() -> Sheet {
        let mut s = Sheet::new("Data");
        for (addr, input) in [
            ("A1", "30"),
            ("A2", "10"),
            ("A3", "20"),
            ("A4", "10"),
            ("B1", "East"),
            ("B2", "West"),
            ("B3", "East"),
            ("B4", "West"),
        ] {
            s.set(CellAddr::parse(addr).unwrap(), input);
        }
        s
    }

    #[test]
    fn spill_sort_unique_filter_land_as_ghosts() {
        let mut s = spill_sheet();
        s.set(CellAddr::parse("D1").unwrap(), "=SORT(A1:A4)");
        assert_eq!(s.display(CellAddr::parse("D1").unwrap()), "10");
        assert_eq!(s.display(CellAddr::parse("D2").unwrap()), "10");
        assert_eq!(s.display(CellAddr::parse("D4").unwrap()), "30");
        assert!(s.is_spill_ghost(CellAddr::parse("D2").unwrap()));
        assert_eq!(s.input(CellAddr::parse("D2").unwrap()), "");
        let info = s.spill_at(CellAddr::parse("D3").unwrap()).unwrap();
        assert!(info.landed() && info.rows == 4 && info.cols == 1);
        s.set(CellAddr::parse("E1").unwrap(), "=UNIQUE(B1:B4)");
        assert_eq!(s.display(CellAddr::parse("E1").unwrap()), "East");
        assert_eq!(s.display(CellAddr::parse("E2").unwrap()), "West");
        s.set(
            CellAddr::parse("F1").unwrap(),
            "=FILTER(A1:A4,B1:B4=\"East\")",
        );
        assert_eq!(s.display(CellAddr::parse("F1").unwrap()), "30");
        assert_eq!(s.display(CellAddr::parse("F2").unwrap()), "20");
        // No match is #CALC! at the anchor, if_empty rescues.
        s.set(
            CellAddr::parse("G1").unwrap(),
            "=FILTER(A1:A4,B1:B4=\"North\")",
        );
        assert_eq!(s.display(CellAddr::parse("G1").unwrap()), "#CALC!");
        s.set(
            CellAddr::parse("G1").unwrap(),
            "=FILTER(A1:A4,B1:B4=\"North\",\"none\")",
        );
        assert_eq!(s.display(CellAddr::parse("G1").unwrap()), "none");
        // Editing source data re-spills.
        s.set(CellAddr::parse("A2").unwrap(), "5");
        assert_eq!(s.display(CellAddr::parse("D1").unwrap()), "5");
    }

    #[test]
    fn spill_obstruction_is_spill_error_and_recovers() {
        let mut s = spill_sheet();
        s.set(CellAddr::parse("D2").unwrap(), "blocker");
        s.set(CellAddr::parse("D1").unwrap(), "=SORT(A1:A4)");
        assert_eq!(s.display(CellAddr::parse("D1").unwrap()), "#SPILL!");
        let info = s.spill_at(CellAddr::parse("D1").unwrap()).unwrap();
        assert_eq!(info.obstructed_by, vec![CellAddr::parse("D2").unwrap()]);
        assert!(!s.is_spill_ghost(CellAddr::parse("D3").unwrap()));
        // Clearing the blocker lands the spill again.
        s.set(CellAddr::parse("D2").unwrap(), "");
        assert_eq!(s.display(CellAddr::parse("D1").unwrap()), "10");
        assert_eq!(s.display(CellAddr::parse("D2").unwrap()), "10");
        // Typing into a ghost obstructs.
        s.set(CellAddr::parse("D3").unwrap(), "mine");
        assert_eq!(s.display(CellAddr::parse("D1").unwrap()), "#SPILL!");
        assert_eq!(s.display(CellAddr::parse("D3").unwrap()), "mine");
        // A stored formula inside another spill's rectangle
        // obstructs it (Excel semantics); its own spill lands.
        let mut s = spill_sheet();
        s.set(CellAddr::parse("D1").unwrap(), "=SEQUENCE(3)");
        s.set(CellAddr::parse("D2").unwrap(), "=SEQUENCE(3)");
        assert_eq!(s.display(CellAddr::parse("D1").unwrap()), "#SPILL!");
        assert_eq!(s.display(CellAddr::parse("D2").unwrap()), "1");
        assert_eq!(s.display(CellAddr::parse("D4").unwrap()), "3");
    }

    #[test]
    fn spill_ref_and_composition() {
        let mut s = spill_sheet();
        s.set(CellAddr::parse("D1").unwrap(), "=SORT(A1:A4)");
        s.set(CellAddr::parse("F1").unwrap(), "=SUM(D1#)");
        assert_eq!(s.display(CellAddr::parse("F1").unwrap()), "70");
        s.set(CellAddr::parse("F2").unwrap(), "=ROWS(D1#)");
        assert_eq!(s.display(CellAddr::parse("F2").unwrap()), "4");
        s.set(CellAddr::parse("F3").unwrap(), "=SUM(SORT(A1:A4))");
        assert_eq!(s.display(CellAddr::parse("F3").unwrap()), "70");
        s.set(CellAddr::parse("F4").unwrap(), "=SUM(UNIQUE(A1:A4))");
        assert_eq!(s.display(CellAddr::parse("F4").unwrap()), "60");
        // A spill feeding a spill.
        s.set(CellAddr::parse("H1").unwrap(), "=TAKE(D1#,2)");
        assert_eq!(s.display(CellAddr::parse("H1").unwrap()), "10");
        assert_eq!(s.display(CellAddr::parse("H2").unwrap()), "10");
        // No spill at the anchor is #REF!.
        s.set(CellAddr::parse("F5").unwrap(), "=SUM(A1#)");
        assert_eq!(s.display(CellAddr::parse("F5").unwrap()), "#REF!");
        // Ghost cells read as values in ordinary formulas.
        s.set(CellAddr::parse("F6").unwrap(), "=D4+1");
        assert_eq!(s.display(CellAddr::parse("F6").unwrap()), "31");
    }

    #[test]
    fn spill_broadcast_and_elementwise() {
        let mut s = spill_sheet();
        s.set(CellAddr::parse("D1").unwrap(), "=A1:A4*2");
        assert_eq!(s.display(CellAddr::parse("D1").unwrap()), "60");
        assert_eq!(s.display(CellAddr::parse("D4").unwrap()), "20");
        s.set(
            CellAddr::parse("E1").unwrap(),
            "=IF(A1:A4>=20,\"big\",\"small\")",
        );
        assert_eq!(s.display(CellAddr::parse("E1").unwrap()), "big");
        assert_eq!(s.display(CellAddr::parse("E2").unwrap()), "small");
        s.set(CellAddr::parse("F1").unwrap(), "=ABS(A1:A4-15)");
        assert_eq!(s.display(CellAddr::parse("F1").unwrap()), "15");
        assert_eq!(s.display(CellAddr::parse("F2").unwrap()), "5");
        // Arithmetic over a spill result broadcasts and spills.
        s.set(CellAddr::parse("G1").unwrap(), "=SORT(A1:A4)+1");
        assert_eq!(s.display(CellAddr::parse("G1").unwrap()), "11");
        assert_eq!(s.display(CellAddr::parse("G4").unwrap()), "31");
        // Text functions broadcast elementwise too.
        s.set(CellAddr::parse("H1").unwrap(), "=LEFT(SORT(A1:A4),1)");
        assert_eq!(s.display(CellAddr::parse("H1").unwrap()), "1");
        assert_eq!(s.display(CellAddr::parse("H4").unwrap()), "3");
        // A lazy branch returning an array spills (Leap-26).
        s.set(CellAddr::parse("I1").unwrap(), "=CHOOSE(1,SORT(A1:A4))");
        assert_eq!(s.display(CellAddr::parse("I1").unwrap()), "10");
        assert_eq!(s.display(CellAddr::parse("I4").unwrap()), "30");
        // Mismatched broadcast pads #N/A (Leap-26): text
        // operands error per-cell, the padded rows are #N/A.
        s.set(CellAddr::parse("J1").unwrap(), "=A1:A4+A1:A2");
        assert_eq!(s.display(CellAddr::parse("J1").unwrap()), "60");
        assert_eq!(s.display(CellAddr::parse("J2").unwrap()), "20");
        assert_eq!(s.display(CellAddr::parse("J3").unwrap()), "#N/A");
        assert_eq!(s.display(CellAddr::parse("J4").unwrap()), "#N/A");
    }

    #[test]
    fn textbefore_textafter_family() {
        let mut s = Sheet::new("Sheet1");
        let put = |s: &mut Sheet, addr: &str, formula: &str| {
            s.set(CellAddr::parse(addr).unwrap(), formula);
            s.display(CellAddr::parse(addr).unwrap())
        };
        // Basics, instance from front and back, multi-char.
        assert_eq!(
            put(&mut s, "A1", "=TEXTBEFORE(\"Red-Blue-Green\",\"-\")"),
            "Red"
        );
        assert_eq!(
            put(&mut s, "A2", "=TEXTAFTER(\"Red-Blue-Green\",\"-\")"),
            "Blue-Green"
        );
        assert_eq!(
            put(&mut s, "A3", "=TEXTBEFORE(\"Red-Blue-Green\",\"-\",2)"),
            "Red-Blue"
        );
        assert_eq!(
            put(&mut s, "A4", "=TEXTAFTER(\"Red-Blue-Green\",\"-\",-1)"),
            "Green"
        );
        assert_eq!(
            put(&mut s, "A5", "=TEXTBEFORE(\"a::b::c\",\"::\",-1)"),
            "a::b"
        );
        // Delimiter list (array constant and range).
        assert_eq!(
            put(&mut s, "A6", "=TEXTBEFORE(\"a.b-c\",{\".\",\"-\"},2)"),
            "a.b"
        );
        s.set(CellAddr::parse("H1").unwrap(), ".");
        s.set(CellAddr::parse("H2").unwrap(), "-");
        assert_eq!(put(&mut s, "A7", "=TEXTAFTER(\"a.b-c\",H1:H2,-1)"), "c");
        // Longest delimiter wins at one position.
        assert_eq!(
            put(&mut s, "A8", "=TEXTAFTER(\"a--b\",{\"-\";\"--\"})"),
            "b"
        );
        // Overlapping delimiters segment in scan direction.
        assert_eq!(put(&mut s, "A9", "=TEXTAFTER(\"a---b\",\"--\")"), "-b");
        assert_eq!(put(&mut s, "A10", "=TEXTBEFORE(\"a---b\",\"--\",-1)"), "a-");
        // Case sensitivity: default sensitive, match_mode 1 folds.
        assert_eq!(put(&mut s, "A11", "=TEXTBEFORE(\"aXbXc\",\"x\")"), "#N/A");
        assert_eq!(put(&mut s, "A12", "=TEXTBEFORE(\"aXbXc\",\"x\",1,1)"), "a");
        // match_end: end of text is a virtual occurrence.
        assert_eq!(
            put(&mut s, "A13", "=TEXTBEFORE(\"a-b\",\"-\",2,0,1)"),
            "a-b"
        );
        assert_eq!(put(&mut s, "A14", "=TEXTAFTER(\"a-b\",\"-\",2,0,1)"), "");
        assert_eq!(
            put(&mut s, "A15", "=TEXTBEFORE(\"a-b\",\"-\",-1,0,1)"),
            "a-b"
        );
        assert_eq!(
            put(&mut s, "A16", "=TEXTBEFORE(\"abc\",\"|\",1,0,1)"),
            "abc"
        );
        // Not found: #N/A, lazy if_not_found of any type.
        assert_eq!(put(&mut s, "A17", "=TEXTAFTER(\"abc\",\"|\")"), "#N/A");
        assert_eq!(
            put(&mut s, "A18", "=TEXTAFTER(\"abc\",\"|\",1,0,0,\"none\")"),
            "none"
        );
        assert_eq!(
            put(&mut s, "A19", "=TEXTAFTER(\"a|b\",\"|\",1,0,0,1/0)"),
            "b"
        );
        assert_eq!(
            put(&mut s, "A20", "=TEXTBEFORE(\"abc\",\"|\",,,,\"whole\")"),
            "whole"
        );
        // Empty delimiter matches immediately, both directions.
        assert_eq!(put(&mut s, "A21", "=TEXTBEFORE(\"abc\",\"\")"), "");
        assert_eq!(put(&mut s, "A22", "=TEXTAFTER(\"abc\",\"\")"), "abc");
        assert_eq!(put(&mut s, "A23", "=TEXTBEFORE(\"abc\",\"\",-1)"), "abc");
        assert_eq!(put(&mut s, "A24", "=TEXTAFTER(\"abc\",\"\",-1)"), "");
        // Empty text, wildcards are literal, errors propagate.
        assert_eq!(put(&mut s, "A25", "=TEXTBEFORE(\"\",\"-\")"), "");
        assert_eq!(put(&mut s, "A26", "=TEXTAFTER(\"a*b\",\"*\")"), "b");
        assert_eq!(put(&mut s, "A27", "=TEXTBEFORE(1/0,\"-\")"), "#DIV/0!");
        // Invalid instance / modes.
        assert_eq!(
            put(&mut s, "A28", "=TEXTBEFORE(\"a-b\",\"-\",0)"),
            "#VALUE!"
        );
        assert_eq!(
            put(&mut s, "A29", "=TEXTBEFORE(\"a-b\",\"-\",99)"),
            "#VALUE!"
        );
        assert_eq!(
            put(&mut s, "A30", "=TEXTBEFORE(\"a-b\",\"-\",1,2)"),
            "#VALUE!"
        );
        assert_eq!(
            put(&mut s, "A31", "=TEXTBEFORE(\"a-b\",\"-\",1,0,2)"),
            "#VALUE!"
        );
        assert_eq!(put(&mut s, "A32", "=TEXTBEFORE(\"a-b\")"), "#VALUE!");
        // Unicode text/delimiter never split a scalar.
        assert_eq!(
            put(&mut s, "A33", "=TEXTAFTER(\"caf\\u{e9}-x\",\"-\")"),
            "x"
        );
    }

    #[test]
    fn valuetotext_arraytotext_family() {
        let mut s = Sheet::new("Sheet1");
        let put = |s: &mut Sheet, addr: &str, formula: &str| {
            s.set(CellAddr::parse(addr).unwrap(), formula);
            s.display(CellAddr::parse(addr).unwrap())
        };
        s.set(CellAddr::parse("A1").unwrap(), "Hello");
        s.set(CellAddr::parse("A2").unwrap(), "1234.5");
        s.set(CellAddr::parse("B1").unwrap(), "TRUE");
        // Concise passes text through, converts the rest.
        assert_eq!(put(&mut s, "C1", "=VALUETOTEXT(A1)"), "Hello");
        assert_eq!(put(&mut s, "C2", "=VALUETOTEXT(A2)"), "1234.5");
        assert_eq!(put(&mut s, "C3", "=VALUETOTEXT(B1)"), "TRUE");
        assert_eq!(put(&mut s, "C4", "=VALUETOTEXT(Z9)"), "0");
        // Strict quotes text only, doubling embedded quotes.
        assert_eq!(put(&mut s, "C5", "=VALUETOTEXT(A1,1)"), "\"Hello\"");
        assert_eq!(put(&mut s, "C6", "=VALUETOTEXT(A2,1)"), "1234.5");
        assert_eq!(
            put(&mut s, "C7", "=VALUETOTEXT(\"say \"\"hi\"\"\",1)"),
            "\"say \"\"hi\"\"\""
        );
        // An error value becomes its code as text.
        assert_eq!(put(&mut s, "C8", "=VALUETOTEXT(1/0)"), "#DIV/0!");
        assert_eq!(put(&mut s, "C9", "=VALUETOTEXT(NA(),1)"), "#N/A");
        // Bad format / arity.
        assert_eq!(put(&mut s, "C10", "=VALUETOTEXT(A1,2)"), "#VALUE!");
        assert_eq!(put(&mut s, "C11", "=VALUETOTEXT()"), "#VALUE!");
        // ARRAYTOTEXT concise joins row-major; strict is the
        // array-constant spelling with row delimiters.
        assert_eq!(
            put(&mut s, "C12", "=ARRAYTOTEXT(A1:B2)"),
            "Hello, TRUE, 1234.5, 0"
        );
        assert_eq!(
            put(&mut s, "C13", "=ARRAYTOTEXT(A1:B2,1)"),
            "{\"Hello\",TRUE;1234.5,0}"
        );
        assert_eq!(put(&mut s, "C14", "=ARRAYTOTEXT(A1,1)"), "{\"Hello\"}");
        assert_eq!(
            put(&mut s, "C15", "=ARRAYTOTEXT(SEQUENCE(2,2))"),
            "1, 2, 3, 4"
        );
        assert_eq!(
            put(&mut s, "C16", "=ARRAYTOTEXT({1,\"x\";TRUE,#N/A},1)"),
            "{1,\"x\";TRUE,#N/A}"
        );
        assert_eq!(put(&mut s, "C17", "=ARRAYTOTEXT(A1:B2,7)"), "#VALUE!");
        // VALUETOTEXT broadcasts elementwise over a range.
        s.set(CellAddr::parse("E1").unwrap(), "=VALUETOTEXT(A1:A2,1)");
        assert_eq!(s.display(CellAddr::parse("E1").unwrap()), "\"Hello\"");
        assert_eq!(s.display(CellAddr::parse("E2").unwrap()), "1234.5");
    }

    #[test]
    fn complex_number_family() {
        let mut s = Sheet::new("t");
        let put = |s: &mut Sheet, addr_: &str, formula: &str| {
            s.set(CellAddr::parse(addr_).unwrap(), formula);
            s.display(CellAddr::parse(addr_).unwrap())
        };
        s.set(addr("H1"), "3+4i");
        s.set(addr("H2"), "1-2j");
        // Constructor, parts, magnitude, conjugate compose.
        assert_eq!(put(&mut s, "A1", "=COMPLEX(3,4)"), "3+4i");
        assert_eq!(put(&mut s, "A2", "=COMPLEX(3,4,\"j\")"), "3+4j");
        assert_eq!(put(&mut s, "A3", "=IMABS(H1)"), "5");
        assert_eq!(put(&mut s, "A4", "=IMREAL(H1)+IMAGINARY(H1)"), "7");
        assert_eq!(put(&mut s, "A5", "=IMCONJUGATE(H2)"), "1+2j");
        assert_eq!(put(&mut s, "A6", "=IMPRODUCT(H1,IMCONJUGATE(H1))"), "25");
        assert_eq!(put(&mut s, "A7", "=IMSUM(\"1+i\",\"2-i\")"), "3");
        assert_eq!(put(&mut s, "A8", "=IMSUM(\"1+i\",\"1+j\")"), "#VALUE!");
        assert_eq!(put(&mut s, "A9", "=IMDIV(\"1+i\",\"1-i\")"), "i");
        assert_eq!(put(&mut s, "A10", "=IMDIV(H1,0)"), "#NUM!");
        assert_eq!(put(&mut s, "A11", "=IMSQRT(-1)"), "i");
        assert_eq!(put(&mut s, "A12", "=IMPOWER(\"1+i\",2)"), "2i");
        assert_eq!(put(&mut s, "A13", "=IMARGUMENT(0)"), "#DIV/0!");
        assert_eq!(put(&mut s, "A14", "=IMLN(0)"), "#NUM!");
        assert_eq!(put(&mut s, "A15", "=IMABS(\"not complex\")"), "#VALUE!");
        assert_eq!(put(&mut s, "A16", "=COMPLEX(1,,\"i\")"), "#VALUE!");
        // Broadcast: IMABS over a column spills magnitudes,
        // error elements stay error cells in the spill.
        s.set(addr("H3"), "junk");
        s.set(addr("C1"), "=IMABS(H1:H3)");
        assert_eq!(s.display(addr("C1")), "5");
        assert_eq!(s.display(addr("C2")), "2.2360679775");
        assert_eq!(s.display(addr("C3")), "#VALUE!");
        // Nested composition: exp(ln(z)) round-trips.
        assert_eq!(put(&mut s, "D1", "=IMEXP(IMLN(\"2+3i\"))"), "2+3i");
    }

    #[test]
    fn engineering_convert_family() {
        let mut s = Sheet::new("t");
        let put = |s: &mut Sheet, addr_: &str, formula: &str| {
            s.set(CellAddr::parse(addr_).unwrap(), formula);
            s.display(CellAddr::parse(addr_).unwrap())
        };
        assert_eq!(put(&mut s, "A1", "=BIN2DEC(1110)"), "14");
        assert_eq!(put(&mut s, "A2", "=DEC2HEX(255,4)"), "00FF");
        assert_eq!(put(&mut s, "A3", "=HEX2DEC(\"FFFFFFFFFF\")"), "-1");
        assert_eq!(put(&mut s, "A4", "=OCT2BIN(\"777\")"), "111111111");
        assert_eq!(put(&mut s, "A5", "=HEX2BIN(\"200\")"), "#NUM!");
        assert_eq!(put(&mut s, "A6", "=DEC2BIN(9,,4)"), "#VALUE!");
        assert_eq!(put(&mut s, "A7", "=CONVERT(1,\"mi\",\"km\")"), "1.609344");
        assert_eq!(put(&mut s, "A8", "=CONVERT(32,\"F\",\"C\")"), "0");
        assert_eq!(put(&mut s, "A9", "=CONVERT(1,\"m\",\"kg\")"), "#N/A");
        assert_eq!(
            put(&mut s, "A10", "=CONVERT(1,\"kibyte\",\"byte\")"),
            "1024"
        );
        // Broadcast: DEC2BIN over a column spills spellings,
        // out-of-range elements stay error cells in the spill.
        s.set(addr("H1"), "9");
        s.set(addr("H2"), "-100");
        s.set(addr("H3"), "512");
        s.set(addr("C1"), "=DEC2BIN(H1:H3)");
        assert_eq!(s.display(addr("C1")), "1001");
        assert_eq!(s.display(addr("C2")), "1110011100");
        assert_eq!(s.display(addr("C3")), "#NUM!");
        // Nested composition round-trips.
        assert_eq!(put(&mut s, "D1", "=BIN2DEC(DEC2BIN(-100))"), "-100");
    }

    #[test]
    fn probability_distribution_family() {
        let mut s = Sheet::new("t");
        let put = |s: &mut Sheet, addr_: &str, formula: &str| {
            s.set(CellAddr::parse(addr_).unwrap(), formula);
            s.display(CellAddr::parse(addr_).unwrap())
        };
        assert_eq!(
            put(&mut s, "A1", "=ROUND(NORM.DIST(42,40,1.5,TRUE),7)"),
            "0.9087888"
        );
        assert_eq!(
            put(&mut s, "A2", "=ROUND(NORMSINV(0.9087888),6)"),
            "1.333333"
        );
        assert_eq!(put(&mut s, "A3", "=BINOM.DIST.RANGE(10,0.5,3,5)"), "0.568359375");
        assert_eq!(put(&mut s, "A4", "=ROUND(T.DIST.2T(1.96,60),6)"), "0.054645");
        assert_eq!(put(&mut s, "A5", "=NORMSINV(1)"), "#NUM!");
        assert_eq!(put(&mut s, "A6", "=NORM.DIST(42,,1.5,TRUE)"), "#VALUE!");
        // Broadcast: CHIDIST over a column of x values
        // spills right-tail probabilities, a negative
        // element stays an error cell in the spill.
        s.set(addr("H1"), "18.307");
        s.set(addr("H2"), "3.94");
        s.set(addr("H3"), "-1");
        s.set(addr("C1"), "=ROUND(CHIDIST(H1:H3,10),4)");
        assert_eq!(s.display(addr("C1")), "0.05");
        assert_eq!(s.display(addr("C2")), "0.95");
        assert_eq!(s.display(addr("C3")), "#NUM!");
        // Nested composition: NORM.S.INV inverts NORM.S.DIST.
        assert_eq!(
            put(&mut s, "D1", "=ROUND(NORM.S.INV(NORM.S.DIST(1.5,TRUE)),10)"),
            "1.5"
        );
    }

    #[test]
    fn hypothesis_test_family() {
        let mut s = Sheet::new("t");
        let put = |s: &mut Sheet, addr_: &str, formula: &str| {
            s.set(CellAddr::parse(addr_).unwrap(), formula);
            s.display(CellAddr::parse(addr_).unwrap())
        };
        // Microsoft's documented example arrays in columns.
        for (i, (x, y)) in [
            (3, 6),
            (4, 19),
            (5, 3),
            (8, 2),
            (9, 14),
            (1, 4),
            (2, 5),
            (4, 17),
            (5, 1),
        ]
        .iter()
        .enumerate()
        {
            s.set(addr(&format!("H{}", i + 1)), &x.to_string());
            s.set(addr(&format!("I{}", i + 1)), &y.to_string());
        }
        assert_eq!(
            put(&mut s, "A1", "=ROUND(T.TEST(H1:H9,I1:I9,2,1),6)"),
            "0.196016"
        );
        assert_eq!(
            put(&mut s, "A2", "=ROUND(TTEST(H1:H9,I1:I9,1,3),6)"),
            "0.101147"
        );
        assert_eq!(put(&mut s, "A3", "=T.TEST(H1:H9,I1:I8,2,1)"), "#N/A");
        assert_eq!(put(&mut s, "A4", "=T.TEST(H1:H9,I1:I9,2,4)"), "#NUM!");
        assert_eq!(put(&mut s, "A5", "=T.TEST(H1:H9,I1:I9,,1)"), "#VALUE!");
        assert_eq!(
            put(
                &mut s,
                "A6",
                "=ROUND(F.TEST({6,7,9,15,21},{20,28,31,38,40}),6)"
            ),
            "0.648318"
        );
        // CHISQ.TEST grid shape fixes df: 2x4 table.
        for (i, (x, y)) in [
            (58, 45),
            (35, 55),
            (14, 17),
            (5, 5),
            (62, 70),
            (45, 35),
            (20, 23),
            (10, 11),
        ]
        .iter()
        .enumerate()
        {
            let row = i / 4 + 1;
            let col = (b'K' + (i % 4) as u8) as char;
            s.set(addr(&format!("{col}{row}")), &x.to_string());
            let col = (b'O' + (i % 4) as u8) as char;
            s.set(addr(&format!("{col}{row}")), &y.to_string());
        }
        assert_eq!(
            put(&mut s, "A7", "=ROUND(CHISQ.TEST(K1:N2,O1:R2),6)"),
            "0.00124"
        );
        assert_eq!(
            put(&mut s, "A8", "=ROUND(CHITEST(K1:N1,O1:R1),6)"),
            "0.009063"
        );
        assert_eq!(
            put(&mut s, "A9", "=ROUND(Z.TEST({3,6,7,8,6,5,4,2,1,9},4),6)"),
            "0.090574"
        );
        assert_eq!(
            put(&mut s, "B1", "=ROUND(ZTEST({3,6,7,8,6,5,4,2,1,9},4,1.9),6)"),
            "0.033566"
        );
        assert_eq!(put(&mut s, "B2", "=Z.TEST(H1:H9,4,0)"), "#NUM!");
        assert_eq!(put(&mut s, "B3", "=F.TEST(H1:H9)"), "#VALUE!");
    }

    #[test]
    fn securities_bond_family() {
        let mut s = Sheet::new("t");
        let put = |s: &mut Sheet, addr_: &str, formula: &str| {
            s.set(CellAddr::parse(addr_).unwrap(), formula);
            s.display(CellAddr::parse(addr_).unwrap())
        };
        assert_eq!(
            put(&mut s, "A1", "=DAYS360(DATE(2011,1,30),DATE(2011,2,1))"),
            "1"
        );
        assert_eq!(
            put(
                &mut s,
                "A2",
                "=COUPNUM(DATE(2007,1,25),DATE(2007,11,15),2,1)"
            ),
            "2"
        );
        assert_eq!(
            put(
                &mut s,
                "A3",
                "=ROUND(PRICE(DATE(2008,2,15),DATE(2017,11,15),0.0575,0.065,100,2,0),6)"
            ),
            "94.634362"
        );
        assert_eq!(
            put(
                &mut s,
                "A4",
                "=TBILLPRICE(DATE(2008,3,31),DATE(2008,6,1),0.09)"
            ),
            "98.45"
        );
        assert_eq!(
            put(
                &mut s,
                "A5",
                "=PRICE(DATE(2008,2,15),DATE(2017,11,15),0.0575,-0.065,100,2)"
            ),
            "#NUM!"
        );
        assert_eq!(put(&mut s, "A6", "=YEARFRAC(DATE(2012,1,1),,1)"), "#VALUE!");
        // Broadcast: COUPNUM over a column of settlements
        // spills counts, an invalid element stays an error
        // cell in the spill.
        s.set(addr("H1"), "=DATE(2007,1,25)");
        s.set(addr("H2"), "=DATE(2007,6,1)");
        s.set(addr("H3"), "=DATE(2008,1,1)");
        s.set(addr("C1"), "=COUPNUM(H1:H3,DATE(2007,11,15),2,1)");
        assert_eq!(s.display(addr("C1")), "2");
        assert_eq!(s.display(addr("C2")), "1");
        assert_eq!(s.display(addr("C3")), "#NUM!");
        // Nested composition: YIELD inverts PRICE.
        assert_eq!(
            put(
                &mut s,
                "D1",
                "=ROUND(YIELD(DATE(2008,2,15),DATE(2017,11,15),0.0575,PRICE(DATE(2008,2,15),DATE(2017,11,15),0.0575,0.065,100,2,0),100,2,0),6)"
            ),
            "0.065"
        );
        // Odd-coupon family + AMORDEGRC (chief lane 4,
        // 2026-12-22): Microsoft's documented examples.
        assert_eq!(
            put(
                &mut s,
                "E1",
                "=ROUND(ODDFPRICE(DATE(2008,11,11),DATE(2021,3,1),DATE(2008,10,15),DATE(2009,3,1),0.0785,0.0625,100,2,1),2)"
            ),
            "113.6"
        );
        assert_eq!(
            put(
                &mut s,
                "E2",
                "=ROUND(ODDLPRICE(DATE(2008,2,7),DATE(2008,6,15),DATE(2007,10,15),0.0375,0.0405,100,2,0),2)"
            ),
            "99.88"
        );
        assert_eq!(
            put(
                &mut s,
                "E3",
                "=AMORDEGRC(2400,DATE(2008,8,19),DATE(2008,12,31),300,1,0.15,1)"
            ),
            "776"
        );
        assert_eq!(
            put(
                &mut s,
                "E4",
                "=AMORDEGRC(2400,DATE(2008,8,19),DATE(2008,12,31),300,1,0.15,2)"
            ),
            "#NUM!"
        );
        // Broadcast: AMORDEGRC over a column of periods
        // spills the schedule.
        s.set(addr("H5"), "0");
        s.set(addr("H6"), "1");
        s.set(addr("H7"), "20");
        s.set(
            addr("F1"),
            "=AMORDEGRC(2400,DATE(2008,8,19),DATE(2008,12,31),300,H5:H7,0.15,1)",
        );
        assert_eq!(s.display(addr("F1")), "330");
        assert_eq!(s.display(addr("F2")), "776");
        assert_eq!(s.display(addr("F3")), "0");
    }

    #[test]
    fn bessel_bitwise_engineering_family() {
        let mut s = Sheet::new("t");
        let put = |s: &mut Sheet, addr: &str, formula: &str| {
            s.set(CellAddr::parse(addr).unwrap(), formula);
            s.display(CellAddr::parse(addr).unwrap())
        };
        // Microsoft's documented examples (chief lane 4,
        // 2026-12-23).
        assert_eq!(put(&mut s, "A1", "=ROUND(BESSELI(1.5,1),9)"), "0.981666429");
        assert_eq!(put(&mut s, "A2", "=ROUND(BESSELJ(1.9,2),9)"), "0.329925728");
        assert_eq!(put(&mut s, "A3", "=ROUND(BESSELK(1.5,1),9)"), "0.2773878");
        assert_eq!(put(&mut s, "A4", "=ROUND(BESSELY(2.5,1),9)"), "0.145918138");
        assert_eq!(
            put(&mut s, "A5", "=BITAND(1,5)+BITOR(23,10)+BITXOR(5,3)"),
            "38"
        );
        assert_eq!(put(&mut s, "A6", "=BITLSHIFT(4,2)+BITRSHIFT(13,2)"), "19");
        assert_eq!(put(&mut s, "A7", "=BESSELK(0,0)"), "#NUM!");
        assert_eq!(put(&mut s, "A8", "=BITLSHIFT(1,48)"), "#NUM!");
        // Broadcast over a column of orders spills, error
        // cells included.
        s.set(addr("H1"), "0");
        s.set(addr("H2"), "1");
        s.set(addr("H3"), "-1");
        s.set(addr("C1"), "=ROUND(BESSELJ(1,H1:H3),6)");
        assert_eq!(s.display(addr("C1")), "0.765198");
        assert_eq!(s.display(addr("C2")), "0.440051");
        assert_eq!(s.display(addr("C3")), "#NUM!");
    }

    #[test]
    fn regex_test_extract_replace_family() {
        let mut s = Sheet::new("t");
        let put = |s: &mut Sheet, addr: &str, formula: &str| {
            s.set(CellAddr::parse(addr).unwrap(), formula);
            s.display(CellAddr::parse(addr).unwrap())
        };
        s.set(addr("H1"), "Order 1234 shipped 2026-12-22");
        s.set(addr("H2"), "no digits here");
        s.set(addr("H3"), "ABC-123");
        // REGEXTEST: match, no match, case sensitivity flag.
        assert_eq!(put(&mut s, "A1", r#"=REGEXTEST(H1,"\d+")"#), "TRUE");
        assert_eq!(put(&mut s, "A2", r#"=REGEXTEST(H2,"\d+")"#), "FALSE");
        assert_eq!(put(&mut s, "A3", r#"=REGEXTEST(H3,"abc")"#), "FALSE");
        assert_eq!(put(&mut s, "A4", r#"=REGEXTEST(H3,"abc",1)"#), "TRUE");
        assert_eq!(put(&mut s, "A5", r#"=REGEXTEST(H3,"(?i)abc")"#), "TRUE");
        // Invalid pattern / option / arity are #VALUE!.
        assert_eq!(put(&mut s, "A6", r#"=REGEXTEST(H1,"(")"#), "#VALUE!");
        assert_eq!(put(&mut s, "A7", r#"=REGEXTEST(H1,"a",2)"#), "#VALUE!");
        assert_eq!(put(&mut s, "A8", r#"=REGEXTEST(H1)"#), "#VALUE!");
        // REGEXEXTRACT mode 0 (default): first match, #N/A
        // when absent, composes inside other functions.
        assert_eq!(put(&mut s, "B1", r#"=REGEXEXTRACT(H1,"\d+")"#), "1234");
        assert_eq!(put(&mut s, "B2", r#"=REGEXEXTRACT(H2,"\d+")"#), "#N/A");
        assert_eq!(
            put(
                &mut s,
                "B3",
                r#"=LEN(REGEXEXTRACT(H1,"\d{4}-\d{2}-\d{2}"))"#
            ),
            "10"
        );
        assert_eq!(
            put(&mut s, "B4", r#"=IFERROR(REGEXEXTRACT(H2,"\d+"),"none")"#),
            "none"
        );
        // Mode 1 spills every match down a column.
        s.set(addr("C1"), r#"=REGEXEXTRACT(H1,"\d+",1)"#);
        assert_eq!(s.display(addr("C1")), "1234");
        assert_eq!(s.display(addr("C2")), "2026");
        assert_eq!(s.display(addr("C4")), "22");
        assert_eq!(
            put(&mut s, "C6", r#"=SUM(--REGEXEXTRACT(H1,"\d+",1))"#),
            "3294"
        );
        // Mode 2 spills capture groups across a row; a group
        // that did not participate is #N/A, and mode 2 with no
        // groups is #VALUE!.
        s.set(
            addr("D1"),
            r#"=REGEXEXTRACT(H1,"(\d{4})-(\d{2})-(\d{2})",2)"#,
        );
        assert_eq!(s.display(addr("D1")), "2026");
        assert_eq!(s.display(addr("E1")), "12");
        assert_eq!(s.display(addr("F1")), "22");
        s.set(addr("D3"), r#"=REGEXEXTRACT("b","(a)|(b)",2)"#);
        assert_eq!(s.display(addr("D3")), "#N/A");
        assert_eq!(s.display(addr("E3")), "b");
        assert_eq!(put(&mut s, "D5", r#"=REGEXEXTRACT(H1,"\d+",2)"#), "#VALUE!");
        assert_eq!(put(&mut s, "D6", r#"=REGEXEXTRACT(H1,"\d+",3)"#), "#VALUE!");
        // REGEXREPLACE: all, nth, from-the-end, group refs.
        assert_eq!(
            put(&mut s, "E5", r##"=REGEXREPLACE(H1,"\d","#")"##),
            "Order #### shipped ####-##-##"
        );
        assert_eq!(
            put(&mut s, "E6", r#"=REGEXREPLACE("a1 b2 c3","\d","X",2)"#),
            "a1 bX c3"
        );
        assert_eq!(
            put(&mut s, "E7", r#"=REGEXREPLACE("a1 b2 c3","\d","X",-1)"#),
            "a1 b2 cX"
        );
        assert_eq!(
            put(
                &mut s,
                "E8",
                r#"=REGEXREPLACE("2026-12-22","(\d{4})-(\d{2})-(\d{2})","$3/$2/$1")"#
            ),
            "22/12/2026"
        );
        assert_eq!(
            put(&mut s, "E9", r#"=REGEXREPLACE(H2,"\d","X",9)"#),
            "no digits here"
        );
        assert_eq!(
            put(&mut s, "E10", r#"=REGEXREPLACE("AaA","a","x",0,1)"#),
            "xxx"
        );
        // Broadcast: REGEXTEST/REGEXREPLACE elementwise over a
        // range, REGEXEXTRACT mode 0 over array text.
        s.set(addr("G1"), r#"=REGEXTEST(H1:H3,"\d")"#);
        assert_eq!(s.display(addr("G1")), "TRUE");
        assert_eq!(s.display(addr("G2")), "FALSE");
        assert_eq!(s.display(addr("G3")), "TRUE");
        s.set(addr("G5"), r#"=REGEXEXTRACT(H1:H3,"[A-Z]+")"#);
        assert_eq!(s.display(addr("G5")), "O");
        assert_eq!(s.display(addr("G6")), "#N/A");
        assert_eq!(s.display(addr("G7")), "ABC");
    }

    #[test]
    fn groupby_pivotby_spill_and_percentof() {
        let mut s = Sheet::new("Sheet1");
        fn put(s: &mut Sheet, cell: &str, formula: &str) -> String {
            s.set(addr(cell), formula);
            s.display(addr(cell))
        }
        // A region, B product, C amount (header row 1).
        for (cell, v) in [
            ("A1", "Region"),
            ("B1", "Product"),
            ("C1", "Amount"),
            ("A2", "North"),
            ("B2", "Pen"),
            ("C2", "10"),
            ("A3", "South"),
            ("B3", "Pen"),
            ("C3", "5"),
            ("A4", "North"),
            ("B4", "Book"),
            ("C4", "2"),
            ("A5", "South"),
            ("B5", "Book"),
            ("C5", "8"),
            ("A6", "North"),
            ("B6", "Pen"),
            ("C6", "3"),
        ] {
            s.set(addr(cell), v);
        }
        // GROUPBY with headers shown spills groups + Total.
        s.set(addr("E1"), "=GROUPBY(A1:A6,C1:C6,SUM,3)");
        assert_eq!(s.display(addr("E1")), "Region");
        assert_eq!(s.display(addr("F1")), "Amount");
        assert_eq!(s.display(addr("E2")), "North");
        assert_eq!(s.display(addr("F2")), "15");
        assert_eq!(s.display(addr("E4")), "Total");
        assert_eq!(s.display(addr("F4")), "28");
        // Automatic headers, HSTACK of aggregators, sort by
        // value descending, no totals.
        s.set(
            addr("E6"),
            "=GROUPBY(A1:A6,C1:C6,HSTACK(SUM,AVERAGE),,0,-2)",
        );
        assert_eq!(s.display(addr("F6")), "SUM of Amount");
        assert_eq!(s.display(addr("G6")), "AVERAGE of Amount");
        assert_eq!(s.display(addr("E7")), "North");
        assert_eq!(s.display(addr("G7")), "5");
        // Filter array from a comparison.
        s.set(addr("E10"), "=GROUPBY(A2:A6,C2:C6,SUM,0,0,,B2:B6=\"Pen\")");
        assert_eq!(s.display(addr("E10")), "North");
        assert_eq!(s.display(addr("F10")), "13");
        assert_eq!(s.display(addr("F11")), "5");
        // PIVOTBY cross-tab with totals.
        s.set(addr("H1"), "=PIVOTBY(A2:A6,B2:B6,C2:C6,SUM,0)");
        assert_eq!(s.display(addr("I1")), "Book");
        assert_eq!(s.display(addr("J1")), "Pen");
        assert_eq!(s.display(addr("K1")), "Total");
        assert_eq!(s.display(addr("H2")), "North");
        assert_eq!(s.display(addr("J2")), "13");
        assert_eq!(s.display(addr("K4")), "28");
        // Omitted col_fields degenerates to GROUPBY layout.
        s.set(addr("H6"), "=PIVOTBY(A2:A6,,C2:C6,SUM,0,0)");
        assert_eq!(s.display(addr("H6")), "North");
        assert_eq!(s.display(addr("I6")), "15");
        // PERCENTOF standalone and as an aggregator.
        assert_eq!(put(&mut s, "H9", "=PERCENTOF(C2:C3,C2:C6)"), "0.5357142857");
        assert_eq!(put(&mut s, "H10", "=PERCENTOF(C2,C2:C6)"), "0.3571428571");
        // LAMBDA / unknown aggregators refuse honestly.
        assert_eq!(
            put(&mut s, "H11", "=GROUPBY(A2:A6,C2:C6,LAMBDA(x,SUM(x)))"),
            "#VALUE!"
        );
        assert_eq!(put(&mut s, "H12", "=GROUPBY(A2:A6,C2:C6,NOPE)"), "#VALUE!");
        // Mismatched heights refuse.
        assert_eq!(put(&mut s, "H13", "=GROUPBY(A2:A6,C2:C3,SUM)"), "#VALUE!");
    }

    #[test]
    fn textbefore_broadcasts_over_text_array() {
        let mut s = Sheet::new("Sheet1");
        s.set(CellAddr::parse("A1").unwrap(), "red-blue");
        s.set(CellAddr::parse("A2").unwrap(), "green.gold");
        s.set(CellAddr::parse("A3").unwrap(), "plain");
        // Text array spills; delimiter list stays a list.
        s.set(
            CellAddr::parse("C1").unwrap(),
            "=TEXTBEFORE(A1:A3,{\"-\",\".\"},1,0,0,\"none\")",
        );
        assert_eq!(s.display(CellAddr::parse("C1").unwrap()), "red");
        assert_eq!(s.display(CellAddr::parse("C2").unwrap()), "green");
        assert_eq!(s.display(CellAddr::parse("C3").unwrap()), "none");
        // A delimiter array alone is scalar, not a spill.
        s.set(
            CellAddr::parse("D1").unwrap(),
            "=TEXTAFTER(\"a.b-c\",{\".\",\"-\"},-1)",
        );
        assert_eq!(s.display(CellAddr::parse("D1").unwrap()), "c");
        assert_eq!(s.display(CellAddr::parse("D2").unwrap()), "");
        // Nested inside an aggregate the broadcast flattens.
        s.set(
            CellAddr::parse("D3").unwrap(),
            "=SUM(LEN(TEXTBEFORE(A1:A2,\"-\")))",
        );
        // A2 has no '-': #N/A propagates through LEN/SUM.
        assert_eq!(s.display(CellAddr::parse("D3").unwrap()), "#N/A");
    }

    #[test]
    fn spill_index_xlookup_mode_mult_textsplit() {
        let mut s = spill_sheet();
        s.set(CellAddr::parse("D1").unwrap(), "=INDEX(A1:B4,0,2)");
        assert_eq!(s.display(CellAddr::parse("D1").unwrap()), "East");
        assert_eq!(s.display(CellAddr::parse("D4").unwrap()), "West");
        s.set(CellAddr::parse("E1").unwrap(), "=INDEX(A1:B4,2)");
        assert_eq!(s.display(CellAddr::parse("E1").unwrap()), "10");
        assert_eq!(s.display(CellAddr::parse("F1").unwrap()), "West");
        // Multi-column XLOOKUP return spills the matched row.
        s.set(CellAddr::parse("D6").unwrap(), "=XLOOKUP(20,A1:A4,A1:B4)");
        assert_eq!(s.display(CellAddr::parse("D6").unwrap()), "20");
        assert_eq!(s.display(CellAddr::parse("E6").unwrap()), "East");
        s.set(CellAddr::parse("D7").unwrap(), "=MODE.MULT(A1:A4)");
        assert_eq!(s.display(CellAddr::parse("D7").unwrap()), "10");
        s.set(
            CellAddr::parse("D9").unwrap(),
            "=TEXTSPLIT(\"a,b;c,d\",\",\",\";\")",
        );
        assert_eq!(s.display(CellAddr::parse("D9").unwrap()), "a");
        assert_eq!(s.display(CellAddr::parse("E10").unwrap()), "d");
        s.set(CellAddr::parse("D12").unwrap(), "=SEQUENCE(2,3,10,5)");
        assert_eq!(s.display(CellAddr::parse("F13").unwrap()), "35");
        s.set(
            CellAddr::parse("D15").unwrap(),
            "=HSTACK(UNIQUE(B1:B4),SEQUENCE(2))",
        );
        assert_eq!(s.display(CellAddr::parse("E16").unwrap()), "2");
    }

    #[test]
    fn implicit_intersection_at_and_legacy_scalar() {
        let mut s = spill_sheet(); // A:30,10,20,10 B:East,West,East,West
                                   // @ over a vertical range picks the host row.
        s.set(addr("D2"), "=@A1:A4");
        assert_eq!(s.display(addr("D2")), "10");
        s.set(addr("D3"), "=@A1:A4");
        assert_eq!(s.display(addr("D3")), "20");
        // Host row outside the range is #VALUE!.
        s.set(addr("D6"), "=@A1:A4");
        assert_eq!(s.display(addr("D6")), "#VALUE!");
        // @ over a horizontal range picks the host column.
        s.set(addr("B6"), "=@A1:B1");
        assert_eq!(s.display(addr("B6")), "East");
        // @ over a 2-D array needs both coordinates inside
        // (a same-sheet 2-D range would contain the host
        // cell itself, so this uses a pure array result).
        s.set(addr("B2"), "=@SEQUENCE(2,3)");
        assert_eq!(s.display(addr("B2")), "5");
        s.set(addr("B8"), "=@SEQUENCE(2,3)");
        assert_eq!(s.display(addr("B8")), "#VALUE!");
        s.set(addr("D3"), "=@A1:B4");
        assert_eq!(s.display(addr("D3")), "#VALUE!");
        // @ over a spill function indexes by host row.
        s.set(addr("E2"), "=@SORT(A1:A4)");
        assert_eq!(s.display(addr("E2")), "10");
        s.set(addr("E4"), "=@SORT(A1:A4)");
        assert_eq!(s.display(addr("E4")), "30");
        // @ over a spill reference uses the anchor origin.
        s.set(addr("F1"), "=SORT(A1:A4)");
        s.set(addr("G3"), "=@F1#");
        assert_eq!(s.display(addr("G3")), "20");
        s.set(addr("G6"), "=@F1#");
        assert_eq!(s.display(addr("G6")), "#VALUE!");
        // Legacy scalar context intersects the same way.
        s.set(addr("H2"), "=A1:A4+1");
        // (broadcast: H2:H5 spill 31,11,21,11)
        assert_eq!(s.display(addr("H3")), "11");
        s.set(addr("I1"), "=ROUND(A1:A4,0)");
        assert_eq!(s.display(addr("I3")), "20");
        // A scalar function argument intersects.
        s.set(addr("J2"), "=ABS(A1:A4-15)");
        assert_eq!(s.display(addr("J2")), "15");
        // Defined name intersection.
        assert!(s.define_name("Amounts", addr("A1"), addr("A4")).is_ok());
        s.set(addr("K4"), "=@Amounts");
        assert_eq!(s.display(addr("K4")), "10");
        // Bare range spills its rectangle.
        s.set(addr("L1"), "=A1:A4");
        assert_eq!(s.display(addr("L1")), "30");
        assert_eq!(s.display(addr("L4")), "10");
        assert!(s.is_spill_ghost(addr("L2")));
        // ROW()/COLUMN() with no argument are the host cell.
        s.set(addr("M5"), "=ROW()+COLUMN()");
        assert_eq!(s.display(addr("M5")), "18");
    }

    #[test]
    fn omitted_arguments_take_defaults() {
        let mut s = spill_sheet();
        s.set(addr("D1"), "=SEQUENCE(3,,5)");
        assert_eq!(s.display(addr("D1")), "5");
        assert_eq!(s.display(addr("D3")), "7");
        s.set(addr("E1"), "=SORT(A1:A4,,-1)");
        assert_eq!(s.display(addr("E1")), "30");
        s.set(addr("F1"), "=XLOOKUP(20,A1:A4,B1:B4,,0)");
        assert_eq!(s.display(addr("F1")), "East");
        s.set(addr("F2"), "=XLOOKUP(99,A1:A4,B1:B4)");
        assert_eq!(s.display(addr("F2")), "#N/A");
        s.set(addr("F3"), "=SUM(1,,2)");
        assert_eq!(s.display(addr("F3")), "3");
        s.set(addr("F4"), "=COUNT(1,,2)");
        assert_eq!(s.display(addr("F4")), "2");
        s.set(addr("F5"), "=IF(TRUE,,5)");
        assert_eq!(s.display(addr("F5")), "0");
        s.set(addr("G1"), "=TAKE(A1:A4,2,)");
        assert_eq!(s.display(addr("G2")), "10");
        s.set(addr("H1"), "=TEXTSPLIT(\"a,b\",\",\")");
        assert_eq!(s.display(addr("I1")), "b");
        s.set(addr("H3"), "=TREND(A1:A4,,A1)");
        assert_eq!(s.display(addr("H3")), "-120");
        s.set(addr("H5"), "=RANDARRAY(2,,1,1,TRUE)");
        assert_eq!(s.display(addr("H5")), "1");
        assert_eq!(s.display(addr("H6")), "1");
        // 1x1 spill still owns A1#.
        s.set(addr("J5"), "=SUM(H5#)");
        assert_eq!(s.display(addr("J5")), "2");
    }

    #[test]
    fn randarray_and_rand_are_volatile_but_coherent() {
        let mut s = Sheet::new("t");
        s.set(addr("A1"), "=RANDARRAY(3,2,10,20,TRUE)");
        let first: Vec<String> = ["A1", "B1", "A2", "B2", "A3", "B3"]
            .iter()
            .map(|a| s.display(addr(a)))
            .collect();
        for v in &first {
            let n: f64 = v.parse().unwrap();
            assert_eq!(n, n.trunc());
            assert!((10.0..=20.0).contains(&n), "{n}");
        }
        // Dependents agree with the landed ghosts.
        s.set(addr("D1"), "=SUM(A1#)");
        let sum: f64 = first.iter().map(|v| v.parse::<f64>().unwrap()).sum();
        // (set() recalced, so the draw may have moved; the
        // invariant is D1 == sum of the current rectangle.)
        let now: f64 = ["A1", "B1", "A2", "B2", "A3", "B3"]
            .iter()
            .map(|a| s.display(addr(a)).parse::<f64>().unwrap())
            .sum();
        assert_eq!(s.display(addr("D1")), format_number(now));
        let _ = sum;
        s.set(addr("D2"), "=RAND()");
        let r: f64 = s.display(addr("D2")).parse().unwrap();
        assert!((0.0..1.0).contains(&r));
        s.set(addr("D3"), "=RANDBETWEEN(5,5)");
        assert_eq!(s.display(addr("D3")), "5");
        s.set(addr("D4"), "=RANDBETWEEN(6,5)");
        assert_eq!(s.display(addr("D4")), "#NUM!");
        s.set(addr("D5"), "=RANDARRAY(0)");
        assert_eq!(s.display(addr("D5")), "#VALUE!");
    }

    #[test]
    fn linest_spills_coefficients_and_stats() {
        let mut s = Sheet::new("t");
        for (a, v) in [
            ("A1", "1"),
            ("A2", "2"),
            ("A3", "3"),
            ("A4", "4"),
            ("A5", "5"),
            ("B1", "2"),
            ("B2", "4"),
            ("B3", "5"),
            ("B4", "4"),
            ("B5", "5"),
        ] {
            s.set(addr(a), v);
        }
        s.set(addr("D1"), "=LINEST(B1:B5,A1:A5)");
        assert_eq!(s.display(addr("D1")), "0.6");
        assert_eq!(s.display(addr("E1")), "2.2");
        s.set(addr("D3"), "=LINEST(B1:B5,A1:A5,TRUE,TRUE)");
        assert_eq!(s.display(addr("D5")), "0.6"); // R2 row
        assert_eq!(s.display(addr("D6")), "4.5"); // F
        assert_eq!(s.display(addr("E6")), "3"); // df
        assert_eq!(s.display(addr("D7")), "3.6"); // ss_reg
        assert_eq!(s.display(addr("E7")), "2.4"); // ss_res
                                                  // Omitted known_x defaults to 1..=n.
        s.set(addr("D9"), "=LINEST(B1:B5,,TRUE,FALSE)");
        assert_eq!(s.display(addr("D9")), "0.6");
    }

    #[test]
    fn cross_sheet_spill_ref_resolves() {
        let mut data = Sheet::new("Data");
        for (a, v) in [("A1", "30"), ("A2", "10"), ("A3", "20")] {
            data.set(addr(a), v);
        }
        data.set(addr("B1"), "=SORT(A1:A3)");
        let mut calc = Sheet::new("Calc");
        calc.set(addr("A1"), "=SUM(Data!B1#)");
        calc.set(addr("A2"), "=ROWS(Data!B1#)");
        calc.set(addr("A3"), "=Data!B1#");
        calc.set(addr("C3"), "=@Data!B1#");
        calc.set(addr("A6"), "=SUM(Data!A1#)");
        calc.set(addr("A7"), "=SUM(Nope!B1#)");
        let mut sheets = vec![data, calc];
        recalc_workbook(&mut sheets);
        assert_eq!(sheets[1].display(addr("A1")), "60");
        assert_eq!(sheets[1].display(addr("A2")), "3");
        // Bare cross-sheet spill ref spills the rectangle.
        assert_eq!(sheets[1].display(addr("A3")), "10");
        assert_eq!(sheets[1].display(addr("A4")), "20");
        assert_eq!(sheets[1].display(addr("A5")), "30");
        // @ cross-sheet intersects by host row.
        assert_eq!(sheets[1].display(addr("C3")), "30");
        // No spill at the anchor / missing sheet: #REF!.
        assert_eq!(sheets[1].display(addr("A6")), "#REF!");
        assert_eq!(sheets[1].display(addr("A7")), "#REF!");
    }

    #[test]
    fn swoop_d_linest_logest_growth_matrix_spills() {
        let mut s = Sheet::new("Reg");
        // y = 2*x1 + 3*x2 + 1 in A:C; exponential in E:F.
        for (addr, v) in [
            ("A1", "3"),
            ("A2", "4"),
            ("A3", "6"),
            ("A4", "8"),
            ("A5", "9"),
            ("B1", "1"),
            ("B2", "0"),
            ("B3", "1"),
            ("B4", "2"),
            ("B5", "1"),
            ("C1", "0"),
            ("C2", "1"),
            ("C3", "1"),
            ("C4", "1"),
            ("C5", "2"),
            ("E1", "2"),
            ("E2", "6"),
            ("E3", "18"),
            ("E4", "54"),
            ("F1", "0"),
            ("F2", "1"),
            ("F3", "2"),
            ("F4", "3"),
        ] {
            s.set(CellAddr::parse(addr).unwrap(), v);
        }
        // LINEST stats block spills 5x3: m2, m1, b / se / r2...
        s.set(
            CellAddr::parse("H1").unwrap(),
            "=LINEST(A1:A5,B1:C5,TRUE,TRUE)",
        );
        assert_eq!(s.display(CellAddr::parse("H1").unwrap()), "3");
        assert_eq!(s.display(CellAddr::parse("I1").unwrap()), "2");
        assert_eq!(s.display(CellAddr::parse("J1").unwrap()), "1");
        assert_eq!(s.display(CellAddr::parse("H3").unwrap()), "1");
        assert_eq!(s.display(CellAddr::parse("J3").unwrap()), "#N/A");
        assert!(s.is_spill_ghost(CellAddr::parse("H2").unwrap()));
        // INDEX over LINEST picks one coefficient.
        s.set(
            CellAddr::parse("H7").unwrap(),
            "=INDEX(LINEST(A1:A5,B1:C5),1,2)",
        );
        assert_eq!(s.display(CellAddr::parse("H7").unwrap()), "2");
        // Multi-variable TREND + LOGEST/GROWTH.
        s.set(CellAddr::parse("H8").unwrap(), "=TREND(A1:A5,B1:C5,B3:C3)");
        assert_eq!(s.display(CellAddr::parse("H8").unwrap()), "6");
        s.set(CellAddr::parse("H9").unwrap(), "=LOGEST(E1:E4,F1:F4)");
        assert_eq!(s.display(CellAddr::parse("H9").unwrap()), "3");
        assert_eq!(s.display(CellAddr::parse("I9").unwrap()), "2");
        s.set(CellAddr::parse("H10").unwrap(), "=GROWTH(E1:E4,F1:F4,4)");
        assert_eq!(s.display(CellAddr::parse("H10").unwrap()), "162");
        // Matrix family.
        s.set(
            CellAddr::parse("H12").unwrap(),
            "=MMULT(SEQUENCE(2,2),SEQUENCE(2,2))",
        );
        assert_eq!(s.display(CellAddr::parse("H12").unwrap()), "7");
        assert_eq!(s.display(CellAddr::parse("I13").unwrap()), "22");
        s.set(CellAddr::parse("H14").unwrap(), "=MDETERM(SEQUENCE(2,2))");
        assert_eq!(s.display(CellAddr::parse("H14").unwrap()), "-2");
        s.set(CellAddr::parse("H15").unwrap(), "=MINVERSE(SEQUENCE(2,2))");
        assert_eq!(s.display(CellAddr::parse("H15").unwrap()), "-2");
        assert_eq!(s.display(CellAddr::parse("H16").unwrap()), "1.5");
        // Errors stay honest in-cell.
        s.set(CellAddr::parse("H18").unwrap(), "=LINEST(A1:A5,B1:B4)");
        assert_eq!(s.display(CellAddr::parse("H18").unwrap()), "#REF!");
        s.set(CellAddr::parse("H19").unwrap(), "=LOGEST(A1:A5,B1:B5)");
        assert_ne!(s.display(CellAddr::parse("H19").unwrap()), "#NUM!");
    }

    #[test]
    fn spill_own_format_round_trip_rebuilds() {
        let mut s = spill_sheet();
        s.set(CellAddr::parse("D1").unwrap(), "=SORT(A1:A4)");
        let text = s.to_own_format();
        // Ghosts are not persisted; the anchor formula is.
        assert!(text.contains("=SORT(A1:A4)"), "{text}");
        let back = Sheet::from_own_format(&text).unwrap();
        assert_eq!(back.display(CellAddr::parse("D4").unwrap()), "30");
        assert!(back.is_spill_ghost(CellAddr::parse("D2").unwrap()));
    }

    #[test]
    fn array_constants_aggregate_and_paired() {
        let mut s = Sheet::new("t");
        for (addr, formula, want) in [
            ("A1", "=SUM({1,2;3,4})", 10.0),
            ("A2", "=SUM({1;2;3})", 6.0),
            ("A3", "=AVERAGE({2,4;6,8})", 5.0),
            ("A4", "=SUMPRODUCT({1,2},{3,4})", 11.0),
            ("A5", "=SUMXMY2({1,2},{3,4})", 8.0),
            ("A6", "=SUM({-1,50%,+2})", 1.5),
            // Semicolon still separates arguments outside braces.
            ("A7", "=SUM(1;2)", 3.0),
            ("A8", "=SUM({1;2};10)", 13.0),
            ("A9", "=COUNT({1,\"x\",TRUE})", 1.0),
            ("A10", "=ROWS({1,2;3,4})+COLUMNS({1,2;3,4})", 4.0),
            ("A11", "=COUNTIFS({1,2;3,4},\">2\")", 2.0),
            ("A12", "=MDETERM({1,2;3,4})", -2.0),
            (
                "A13",
                "=DSUM({\"k\",\"v\";\"a\",1;\"a\",2;\"b\",4},\"v\",{\"k\";\"a\"})",
                3.0,
            ),
        ] {
            s.set(CellAddr::parse(addr).unwrap(), formula);
            assert_eq!(num(&s, addr), want, "{formula}");
        }
    }

    #[test]
    fn array_constants_spill_and_broadcast() {
        let mut s = Sheet::new("t");
        s.set(CellAddr::parse("A1").unwrap(), "={1,2;3,4}");
        assert_eq!(num(&s, "A1"), 1.0);
        assert_eq!(num(&s, "B1"), 2.0);
        assert_eq!(num(&s, "A2"), 3.0);
        assert_eq!(num(&s, "B2"), 4.0);
        assert!(s.is_spill_ghost(CellAddr::parse("B2").unwrap()));
        // Broadcast: column + row makes a 2x2 grid.
        s.set(CellAddr::parse("D1").unwrap(), "={1;2}+{10,20}");
        assert_eq!(num(&s, "D1"), 11.0);
        assert_eq!(num(&s, "E1"), 21.0);
        assert_eq!(num(&s, "D2"), 12.0);
        assert_eq!(num(&s, "E2"), 22.0);
        // Mismatched broadcast pads #N/A, as in Excel and as
        // range broadcast already does (Leap-26): the anchor
        // shows the first sum, the padded cell is #N/A, not a
        // whole-formula #VALUE!.
        s.set(CellAddr::parse("A12").unwrap(), "={1,2}+{1,2,3}");
        assert_eq!(num(&s, "A12"), 2.0);
        assert_eq!(num(&s, "B12"), 4.0);
        assert_eq!(val(&s, "C12"), CellValue::Error("#N/A".into()));
        // Elementwise function and comparison spill.
        s.set(CellAddr::parse("A4").unwrap(), "=ABS({-1,2})");
        assert_eq!(num(&s, "A4"), 1.0);
        assert_eq!(num(&s, "B4"), 2.0);
        s.set(CellAddr::parse("A6").unwrap(), "=IF({1,2}>1,\"y\",\"n\")");
        assert_eq!(val(&s, "A6"), CellValue::Text("n".into()));
        assert_eq!(val(&s, "B6"), CellValue::Text("y".into()));
        // Matrix product over constants spills.
        s.set(
            CellAddr::parse("D4").unwrap(),
            "=MMULT({1,2;3,4},{5,6;7,8})",
        );
        assert_eq!(num(&s, "D4"), 19.0);
        assert_eq!(num(&s, "E5"), 50.0);
        // Obstructed bare array is #SPILL!, like any spill.
        s.set(CellAddr::parse("A9").unwrap(), "={1,2}");
        s.set(CellAddr::parse("B9").unwrap(), "taken");
        assert_eq!(val(&s, "A9"), CellValue::Error("#SPILL!".into()));
        // Own format keeps the anchor formula; ghosts rebuild.
        let text = s.to_own_format();
        assert!(text.contains("={1,2;3,4}"), "{text}");
        let back = Sheet::from_own_format(&text).unwrap();
        assert_eq!(num(&back, "B2"), 4.0);
    }

    #[test]
    fn array_constants_lookups_and_scalar_index() {
        let mut s = Sheet::new("t");
        s.set(
            CellAddr::parse("A1").unwrap(),
            "=VLOOKUP(7,{0,\"low\";5,\"mid\";10,\"high\"},2,TRUE)",
        );
        assert_eq!(val(&s, "A1"), CellValue::Text("mid".into()));
        s.set(
            CellAddr::parse("A2").unwrap(),
            "=VLOOKUP(\"b\",{\"a\",1;\"b\",2},2,FALSE)",
        );
        assert_eq!(num(&s, "A2"), 2.0);
        s.set(
            CellAddr::parse("A3").unwrap(),
            "=HLOOKUP(\"b\",{\"a\",\"b\";1,2},2,FALSE)",
        );
        assert_eq!(num(&s, "A3"), 2.0);
        s.set(CellAddr::parse("A4").unwrap(), "=MATCH(3,{1,2,3},0)");
        assert_eq!(num(&s, "A4"), 3.0);
        s.set(
            CellAddr::parse("A5").unwrap(),
            "=XLOOKUP(\"b\",{\"a\",\"b\"},{10,20})",
        );
        assert_eq!(num(&s, "A5"), 20.0);
        // Scalar INDEX nested in a scalar function.
        s.set(
            CellAddr::parse("A6").unwrap(),
            "=DATE(INDEX({2026,2027},1,2),1,1)",
        );
        s.set(CellAddr::parse("A7").unwrap(), "=DATE(2027,1,1)");
        assert_eq!(num(&s, "A6"), num(&s, "A7"));
        s.set(
            CellAddr::parse("A8").unwrap(),
            "=INDEX({\"a\",\"b\";\"c\",\"d\"},2,1)",
        );
        assert_eq!(val(&s, "A8"), CellValue::Text("c".into()));
        // Error and boolean elements ride along.
        s.set(CellAddr::parse("A9").unwrap(), "=INDEX({#N/A,TRUE},1,2)");
        assert_eq!(val(&s, "A9"), CellValue::Bool(true));
        s.set(CellAddr::parse("A10").unwrap(), "=INDEX({#N/A,TRUE},1,1)");
        assert_eq!(val(&s, "A10"), CellValue::Error("#N/A".into()));
    }

    #[test]
    fn array_constants_refuse_non_constants_and_ragged() {
        let mut s = Sheet::new("t");
        for (addr, formula) in [
            ("A1", "=SUM({1,2;3})"),     // ragged rows
            ("A2", "=SUM({})"),          // empty
            ("A3", "=SUM({1,,2})"),      // empty element
            ("A4", "=SUM({B1,2})"),      // ref element
            ("A5", "=SUM({SUM(1),2})"),  // call element
            ("A6", "=SUM({{1},2})"),     // nested array
            ("A7", "=SUM({1,2)"),        // unclosed
            ("A8", "=SUM({1,2,})"),      // trailing separator
            ("A9", "=ROW({1,2})"),       // no host row for a constant
            ("A10", "=SUM({Totals,2})"), // name element
        ] {
            s.set(CellAddr::parse(addr).unwrap(), formula);
            assert_eq!(
                val(&s, addr),
                CellValue::Error("#VALUE!".into()),
                "{formula}"
            );
        }
    }

    #[test]
    fn array_constants_survive_formula_rewrites() {
        // Copy/fill translation, insert-row shifting and
        // defined-name rename must not touch the constant,
        // including a ref-shaped string element.
        assert_eq!(translate_formula("SUM({1,2})+A1", 1, 1), "SUM({1,2})+B2");
        assert_eq!(
            translate_formula("INDEX({\"A1\",\"B2\"},1,1)+A1", 1, 1),
            "INDEX({\"A1\",\"B2\"},1,1)+B2"
        );
        assert_eq!(
            shift_formula_refs("SUM({1;2})+A5", 0, 0, 1),
            "SUM({1;2})+A6"
        );
        assert_eq!(
            rename_in_formula("SUM({TRUE,FALSE})+Totals", "Totals", "Sums"),
            "SUM({TRUE,FALSE})+Sums"
        );
    }

    #[test]
    fn leap26_dropdown_choices_and_apply() {
        let mut sheet = Sheet::new("Data");
        sheet.set(CellAddr::parse("F1").unwrap(), "Red");
        sheet.set(CellAddr::parse("F2").unwrap(), "green");
        sheet.set(CellAddr::parse("F3").unwrap(), "RED");
        assert!(sheet.add_dv_rule(
            DvRule::parse(
                "list:$F$1:$F$3",
                CellAddr::parse("A1").unwrap(),
                CellAddr::parse("A2").unwrap(),
            )
            .unwrap()
        ));
        assert!(sheet.add_dv_rule(
            DvRule::parse(
                "list:Yes,No no-dropdown",
                CellAddr::parse("B1").unwrap(),
                CellAddr::parse("B1").unwrap(),
            )
            .unwrap()
        ));
        // Range choices: live values, dedup case-insensitive.
        assert_eq!(
            sheet.dv_dropdown_choices(CellAddr::parse("A1").unwrap()),
            Some(vec!["Red".to_string(), "green".to_string()])
        );
        // show_dropdown=false and uncovered cells: no picker.
        assert_eq!(
            sheet.dv_dropdown_choices(CellAddr::parse("B1").unwrap()),
            None
        );
        assert_eq!(
            sheet.dv_dropdown_choices(CellAddr::parse("Z9").unwrap()),
            None
        );
        // Apply exact choice; unlisted refused, nothing changes.
        assert!(sheet.dv_apply_choice(CellAddr::parse("A1").unwrap(), "green"));
        assert_eq!(sheet.input(CellAddr::parse("A1").unwrap()), "green");
        assert!(!sheet.dv_apply_choice(CellAddr::parse("A1").unwrap(), "Blue"));
        assert_eq!(sheet.input(CellAddr::parse("A1").unwrap()), "green");
        // One undo step back.
        assert!(sheet.undo());
        assert_eq!(sheet.input(CellAddr::parse("A1").unwrap()), "");
    }

    #[test]
    fn proof54_cell_addr_and_text_number_strict() {
        for bad in ["B01", "$$B12", "B$1$2", "$B12$", "B12$", " B12x"] {
            assert_eq!(CellAddr::parse(bad), None, "{bad:?}");
        }
        assert!(CellAddr::parse("$B$12").is_some());
        assert!(CellAddr::parse("b12").is_some());
        for bad in ["NaN", "inf", "-inf", "1e999"] {
            assert!(CellValue::Text(bad.into()).as_number().is_err(), "{bad}");
        }
        assert_eq!(CellValue::Text("1.5".into()).as_number().unwrap(), 1.5);
    }

    // ---- Issue #848: text/date formula corpus ----
    // Reference behaviour is Microsoft Excel's documented
    // function semantics (support.microsoft.com function
    // reference) unless a case is marked as a pinned
    // divergence. Locale is pinned to en-US / ISO forms:
    // DATEVALUE("13/01/2024") is #VALUE! here, not a
    // day-first guess. String indexing counts Unicode scalar
    // values, not UTF-16 code units (Excel) and not grapheme
    // clusters: LEN of an astral character is 1 here where
    // Excel says 2, and a combining mark counts separately
    // in both. That divergence is deliberate (a scalar can
    // never split a surrogate pair) and listed in GAPS.md.
    fn corpus(cases: &[(&str, CellValue)]) {
        for (formula, expected) in cases {
            let mut s = Sheet::new("t");
            s.set(CellAddr::new(0, 0), *formula);
            assert_eq!(&val(&s, "A1"), expected, "{formula}");
        }
    }
    fn txt(s: &str) -> CellValue {
        CellValue::Text(s.into())
    }
    fn err(s: &str) -> CellValue {
        CellValue::Error(s.into())
    }

    #[test]
    fn issue848_text_function_corpus() {
        corpus(&[
            // LEFT/RIGHT/MID/LEN (Excel LEFT/RIGHT/MID/LEN docs:
            // counts truncate, negative counts and MID start
            // below 1 are #VALUE!, overlong counts clamp).
            ("=LEFT(\"harbor\")", txt("h")),
            ("=LEFT(\"harbor\",0)", txt("")),
            ("=LEFT(\"harbor\",99)", txt("harbor")),
            ("=LEFT(\"abc\",-1)", err("#VALUE!")),
            ("=LEFT(\"abc\",1.9)", txt("a")),
            ("=RIGHT(\"harbor\",2)", txt("or")),
            ("=RIGHT(\"abc\",-1)", err("#VALUE!")),
            ("=RIGHT(\"abc\",0)", txt("")),
            ("=MID(\"harbor\",2,3)", txt("arb")),
            ("=MID(\"abc\",5,2)", txt("")),
            ("=MID(\"abc\",0,2)", err("#VALUE!")),
            ("=MID(\"abc\",2,-1)", err("#VALUE!")),
            ("=MID(\"abc\",2.9,1.9)", txt("b")),
            // Unicode scalar semantics (pinned divergence, see
            // header): combining mark counts, astral is one.
            ("=LEN(\"e\u{301}\")", CellValue::Number(2.0)),
            ("=LEFT(\"e\u{301}\",1)", txt("e")),
            ("=LEN(\"\u{1f600}x\")", CellValue::Number(2.0)),
            ("=MID(\"a\u{1f600}b\",2,1)", txt("\u{1f600}")),
            ("=LEN(\"\")", CellValue::Number(0.0)),
            ("=LEN(12345)", CellValue::Number(5.0)),
            ("=LEN(TRUE)", CellValue::Number(4.0)),
            // UPPER/LOWER/PROPER/TRIM (Excel docs; TRIM removes
            // only the ASCII space character, collapsing runs).
            ("=UPPER(\"stra\u{df}e\")", txt("STRASSE")),
            ("=LOWER(\"ABC\")", txt("abc")),
            ("=PROPER(\"they're bill\")", txt("They'Re Bill")),
            ("=PROPER(\"2-way street\")", txt("2-Way Street")),
            ("=PROPER(\"e.e. cummings\")", txt("E.E. Cummings")),
            ("=TRIM(\"  a   b  c \")", txt("a b c")),
            ("=TRIM(\"\u{a0}a\u{a0}\")", txt("\u{a0}a\u{a0}")),
            ("=UPPER(1/0)", err("#DIV/0!")),
            // SUBSTITUTE/REPLACE/REPT (Excel docs examples and
            // the 32,767-character cell limit).
            ("=SUBSTITUTE(\"aaa\",\"aa\",\"b\")", txt("ba")),
            ("=SUBSTITUTE(\"a-a-a\",\"a\",\"x\",0)", err("#VALUE!")),
            ("=SUBSTITUTE(\"abc\",\"\",\"x\")", txt("abc")),
            ("=SUBSTITUTE(\"abc\",\"z\",\"x\",5)", txt("abc")),
            (
                "=SUBSTITUTE(REPT(\"a\",20000),\"a\",REPT(\"b\",100))",
                err("#VALUE!"),
            ),
            ("=REPLACE(\"abcdefghijk\",6,5,\"*\")", txt("abcde*k")),
            ("=REPLACE(\"2009\",3,2,\"10\")", txt("2010")),
            ("=REPLACE(\"abc\",5,2,\"x\")", txt("abcx")),
            ("=REPLACE(\"abc\",2,0,\"x\")", txt("axbc")),
            ("=REPLACE(\"abc\",0,1,\"x\")", err("#VALUE!")),
            ("=REPLACE(\"abc\",2,-1,\"x\")", err("#VALUE!")),
            ("=REPLACE(\"a\u{1f600}c\",2,1,\"b\")", txt("abc")),
            ("=REPT(\"ab\",0)", txt("")),
            ("=REPT(\"ab\",2.9)", txt("abab")),
            ("=REPT(\"ab\",-1)", err("#VALUE!")),
            ("=LEN(REPT(\"x\",32767))", CellValue::Number(32767.0)),
            ("=REPT(\"x\",32768)", err("#VALUE!")),
            ("=REPT(\"\",1000000000)", txt("")),
            // FIND/SEARCH (Excel docs: FIND case-sensitive and
            // literal, SEARCH case-insensitive with * ? ~;
            // start truncates, start past the end is #VALUE!).
            ("=FIND(\"b\",\"abcabc\",3)", CellValue::Number(5.0)),
            ("=FIND(\"B\",\"abc\")", err("#VALUE!")),
            ("=FIND(\"\",\"abc\")", CellValue::Number(1.0)),
            ("=FIND(\"\",\"abc\",2)", CellValue::Number(2.0)),
            ("=FIND(\"a\",\"abc\",4)", err("#VALUE!")),
            ("=FIND(\"a\",\"abc\",0)", err("#VALUE!")),
            ("=FIND(\"b\",\"abc\",1.9)", CellValue::Number(2.0)),
            ("=SEARCH(\"B\",\"abc\")", CellValue::Number(2.0)),
            ("=SEARCH(\"b?d\",\"abcd\")", CellValue::Number(2.0)),
            ("=SEARCH(\"a*c\",\"abcabc\")", CellValue::Number(1.0)),
            ("=SEARCH(\"~*\",\"a*b\")", CellValue::Number(2.0)),
            ("=SEARCH(\"~?\",\"a?b\")", CellValue::Number(2.0)),
            ("=SEARCH(\"~~\",\"a~b\")", CellValue::Number(2.0)),
            ("=SEARCH(\"\u{c4}\",\"x\u{e4}y\")", CellValue::Number(2.0)),
            ("=SEARCH(\"*\",\"\")", CellValue::Number(1.0)),
            ("=SEARCH(\"?\",\"\")", err("#VALUE!")),
            ("=SEARCH(\"z\",\"abc\")", err("#VALUE!")),
            ("=SEARCH(\"*a*a*a*a*a*b\",REPT(\"a\",45))", err("#VALUE!")),
            // VALUE (Excel docs: recognises number, currency,
            // percent, date and time text).
            ("=VALUE(\"$1,000\")", CellValue::Number(1000.0)),
            ("=VALUE(\" -$2,500.50 \")", CellValue::Number(-2500.5)),
            ("=VALUE(\"1e3\")", CellValue::Number(1000.0)),
            ("=VALUE(\".5\")", CellValue::Number(0.5)),
            ("=VALUE(\"50%\")", CellValue::Number(0.5)),
            ("=VALUE(\"(1,234)\")", CellValue::Number(-1234.0)),
            ("=VALUE(\"\")", err("#VALUE!")),
            ("=VALUE(\"abc\")", err("#VALUE!")),
            ("=VALUE(\"16:48:00\")", CellValue::Number(0.7)),
            ("=VALUE(\"1/1/2024\")", CellValue::Number(45292.0)),
            ("=VALUE(\"12:00 PM\")", CellValue::Number(0.5)),
            ("=VALUE(TRUE)", err("#VALUE!")),
            ("=VALUE(5)", CellValue::Number(5.0)),
            // CHAR/CODE/UNICHAR/UNICODE (Excel docs; CODE is
            // the ANSI/Latin-1 subset, UNICODE is scalar).
            ("=CODE(\"A\")", CellValue::Number(65.0)),
            ("=LEN(CHAR(10))", CellValue::Number(1.0)),
            ("=UNICHAR(128512)", txt("\u{1f600}")),
            ("=UNICODE(\"\u{1f600}x\")", CellValue::Number(128512.0)),
            ("=UNICHAR(0)", err("#VALUE!")),
            ("=UNICHAR(1114112)", err("#VALUE!")),
            ("=UNICODE(\"\")", err("#VALUE!")),
            ("=LEFT(1/0,2)", err("#DIV/0!")),
        ]);
    }

    #[test]
    fn issue848_date_function_corpus() {
        corpus(&[
            // DATEVALUE (Excel docs; invalid calendar dates are
            // #VALUE!, two-digit years use the 1930-2029
            // window, a trailing time part is ignored, and
            // Excel's fictitious 1900-02-29 is serial 60).
            ("=DATEVALUE(\"2024-02-29\")", CellValue::Number(45351.0)),
            ("=DATEVALUE(\"2023-02-29\")", err("#VALUE!")),
            ("=DATEVALUE(\"2/30/2024\")", err("#VALUE!")),
            ("=DATEVALUE(\"13/01/2024\")", err("#VALUE!")),
            (
                "=DATEVALUE(\"1/1/29\")-DATE(2029,1,1)",
                CellValue::Number(0.0),
            ),
            (
                "=DATEVALUE(\"1/1/30\")-DATE(1930,1,1)",
                CellValue::Number(0.0),
            ),
            (
                "=DATEVALUE(\"22-Aug-2008\")-DATE(2008,8,22)",
                CellValue::Number(0.0),
            ),
            (
                "=DATEVALUE(\"August 22, 2008\")-DATE(2008,8,22)",
                CellValue::Number(0.0),
            ),
            (
                "=DATEVALUE(\"22 August 2008\")-DATE(2008,8,22)",
                CellValue::Number(0.0),
            ),
            (
                "=DATEVALUE(\"8/22/2008 6:35\")-DATE(2008,8,22)",
                CellValue::Number(0.0),
            ),
            ("=DATEVALUE(\"2/29/1900\")", CellValue::Number(60.0)),
            ("=DATEVALUE(\"12/31/1899\")", err("#VALUE!")),
            ("=DATEVALUE(\"\")", err("#VALUE!")),
            ("=DATEVALUE(\"Marx 1, 2024\")", err("#VALUE!")),
            ("=DATEVALUE(1/0)", err("#DIV/0!")),
            // TIMEVALUE (Excel docs; a leading date part is
            // ignored, fractional seconds count).
            (
                "=ROUND(TIMEVALUE(\"6:35 PM\")-TIME(18,35,0),9)",
                CellValue::Number(0.0),
            ),
            ("=TIMEVALUE(\"12:00 AM\")", CellValue::Number(0.0)),
            ("=TIMEVALUE(\"12:00 PM\")", CellValue::Number(0.5)),
            ("=TIMEVALUE(\"23:59:60\")", err("#VALUE!")),
            ("=TIMEVALUE(\"25:00\")", err("#VALUE!")),
            ("=TIMEVALUE(\"6:75\")", err("#VALUE!")),
            (
                "=ROUND(TIMEVALUE(\"0:00:00.5\")*86400,6)",
                CellValue::Number(0.5),
            ),
            (
                "=ROUND(TIMEVALUE(\"22-Aug-2008 6:35 AM\")-TIME(6,35,0),9)",
                CellValue::Number(0.0),
            ),
            ("=TIMEVALUE(\"\")", err("#VALUE!")),
            // EDATE/EOMONTH (Excel docs: month-end clamping,
            // time fraction preserved, before 1900 is #NUM!;
            // Feb 1900 ends at the fictitious serial 60).
            (
                "=EDATE(DATE(2024,1,31),1)-DATE(2024,2,29)",
                CellValue::Number(0.0),
            ),
            (
                "=EDATE(DATE(2024,3,31),-1)-DATE(2024,2,29)",
                CellValue::Number(0.0),
            ),
            (
                "=EOMONTH(DATE(2024,2,3),0)-DATE(2024,2,29)",
                CellValue::Number(0.0),
            ),
            ("=EOMONTH(DATE(1900,2,1),0)", CellValue::Number(60.0)),
            ("=EDATE(DATE(1900,1,31),1)", CellValue::Number(60.0)),
            ("=EDATE(DATE(1900,1,15),-1)", err("#NUM!")),
            (
                "=EDATE(\"2024-01-31\",1)-DATE(2024,2,29)",
                CellValue::Number(0.0),
            ),
            (
                "=EDATE(DATE(2024,1,15),1.9)-DATE(2024,2,15)",
                CellValue::Number(0.0),
            ),
            (
                "=EOMONTH(DATE(2024,1,31),-1)-DATE(2023,12,31)",
                CellValue::Number(0.0),
            ),
            (
                "=ROUND(EDATE(DATE(2024,1,31)+0.5,1)-DATE(2024,2,29),9)",
                CellValue::Number(0.5),
            ),
            // DATEDIF (Excel docs: complete units; invalid
            // unit or end before start is #NUM!). Month-end
            // clamping matches EDATE: Jan 31 -> Feb 29 is one
            // complete month, Feb 29 -> Feb 28 one year.
            (
                "=DATEDIF(DATE(2020,2,29),DATE(2021,2,28),\"Y\")",
                CellValue::Number(1.0),
            ),
            (
                "=DATEDIF(DATE(2024,1,31),DATE(2024,3,30),\"MD\")",
                CellValue::Number(30.0),
            ),
            (
                "=DATEDIF(DATE(2024,1,1),DATE(2024,1,1),\"D\")",
                CellValue::Number(0.0),
            ),
            (
                "=DATEDIF(\"2020-01-15\",\"2024-03-20\",\"y\")",
                CellValue::Number(4.0),
            ),
            (
                "=DATEDIF(DATE(2020,1,1),DATE(2024,1,1),\"W\")",
                err("#NUM!"),
            ),
            (
                "=DATEDIF(DATE(2024,1,1),DATE(2020,1,1),\"Y\")",
                err("#NUM!"),
            ),
        ]);
    }

    #[test]
    fn issue848_text_format_corpus() {
        corpus(&[
            // TEXT date/time codes (Excel number-format docs:
            // ddd/dddd weekday, mmm/mmmm/mmmmm month, m after
            // h or before s is minutes, A/P, elapsed [h]/[m]/[s]).
            (
                "=TEXT(DATE(2026,12,18),\"dddd, mmmm d, yyyy\")",
                txt("Friday, December 18, 2026"),
            ),
            ("=TEXT(DATE(2026,12,18),\"ddd mmm\")", txt("Fri Dec")),
            ("=TEXT(DATE(2026,12,18),\"mmmmm\")", txt("D")),
            ("=TEXT(TIME(0,5,30),\"mm:ss\")", txt("05:30")),
            ("=TEXT(TIME(13,5,0),\"h:mm A/P\")", txt("1:05 P")),
            ("=TEXT(1.5,\"[h]:mm\")", txt("36:00")),
            ("=TEXT(1.5,\"[m]\")", txt("2160")),
            ("=TEXT(0.5,\"[s]\")", txt("43200")),
            ("=TEXT(DATE(1900,2,29),\"yyyy-mm-dd\")", txt("1900-02-29")),
            // TEXT numeric codes: scientific, trailing-comma
            // scaling, conditionals, colour codes (ignored),
            // sections, General.
            ("=TEXT(12345,\"0.00E+00\")", txt("1.23E+04")),
            ("=TEXT(0.000123,\"0.0E+00\")", txt("1.2E-04")),
            ("=TEXT(1234567,\"#,##0,\")", txt("1,235")),
            ("=TEXT(1234567890,\"#,##0,,\")", txt("1,235")),
            (
                "=TEXT(150,\"[>100]\"\"big\"\" 0;[<=100]\"\"small\"\" 0\")",
                txt("big 150"),
            ),
            (
                "=TEXT(50,\"[>100]\"\"big\"\" 0;[<=100]\"\"small\"\" 0\")",
                txt("small 50"),
            ),
            ("=TEXT(-5,\"[Red]0\")", txt("-5")),
            ("=TEXT(5,\"[Blue]0.0\")", txt("5.0")),
            ("=TEXT(0.5,\"0%\")", txt("50%")),
            ("=TEXT(-0.5,\"0%;(0%)\")", txt("(50%)")),
            ("=TEXT(5,\"General\")", txt("5")),
            ("=TEXT(5,\"\"\"x\"\"\")", txt("x")),
            ("=TEXT(\"abc\",\"0.00\")", txt("abc")),
            ("=TEXT(TRUE,\"0\")", txt("TRUE")),
            ("=TEXT(1/0,\"0\")", err("#DIV/0!")),
        ]);
    }
    #[test]
    fn let_lambda_basics_closures_and_recursion() {
        let mut s = Sheet::new("t");
        let put = |s: &mut Sheet, addr: &str, formula: &str| {
            s.set(CellAddr::parse(addr).unwrap(), formula);
            s.display(CellAddr::parse(addr).unwrap())
        };
        for (a, v) in [("A1", "1"), ("A2", "2"), ("A3", "3")] {
            s.set(addr(a), v);
        }
        // LET: sequential bindings, shadowing, array and
        // error values bound (not propagated when unused or
        // caught), invalid names/arity refused.
        assert_eq!(put(&mut s, "H1", "=LET(x,5,x*2)"), "10");
        assert_eq!(put(&mut s, "H2", "=LET(x,5,y,x+1,y*2)"), "12");
        assert_eq!(put(&mut s, "H3", "=LET(x,1,x,x+1,x)"), "2");
        assert_eq!(put(&mut s, "H4", "=LET(x,A1:A3,SUM(x))"), "6");
        assert_eq!(put(&mut s, "H5", "=LET(x,1/0,IFERROR(x,9))"), "9");
        assert_eq!(put(&mut s, "H6", "=LET(x,1/0,5)"), "5");
        assert_eq!(put(&mut s, "H7", "=LET(A1,1,A1)"), "#VALUE!");
        assert_eq!(put(&mut s, "H8", "=LET(x,1)"), "#VALUE!");
        assert_eq!(put(&mut s, "H9", "=LET(1,2,3)"), "#VALUE!");
        assert_eq!(put(&mut s, "H10", "=LET(x,{1,2;3,4},INDEX(x,2,2))"), "4");
        assert_eq!(put(&mut s, "H11", "=ROWS(LET(x,A1:B3,x))"), "3");
        // A LET-bound name shadows a defined name of the
        // same spelling inside the LET only.
        s.define_name("Rate", addr("A1"), addr("A1")).unwrap();
        assert_eq!(put(&mut s, "H12", "=LET(Rate,7,Rate)"), "7");
        assert_eq!(put(&mut s, "H13", "=Rate"), "1");
        // LAMBDA invocation, closures, currying, branch
        // selection returning a lambda, uncalled #CALC!.
        assert_eq!(put(&mut s, "I1", "=LAMBDA(x,x+1)(5)"), "6");
        assert_eq!(put(&mut s, "I2", "=LAMBDA(x,y,x+y)(2,3)"), "5");
        assert_eq!(put(&mut s, "I3", "=LAMBDA(42)()"), "42");
        assert_eq!(put(&mut s, "I4", "=LAMBDA(x,x+1)"), "#CALC!");
        assert_eq!(put(&mut s, "I5", "=LAMBDA(x,x+1)()"), "#VALUE!");
        assert_eq!(put(&mut s, "I6", "=LAMBDA(x,x+1)(1,2)"), "#VALUE!");
        assert_eq!(put(&mut s, "I7", "=(5)(1)"), "#VALUE!");
        assert_eq!(put(&mut s, "I8", "=LET(f,LAMBDA(x,x*3),f(4))"), "12");
        assert_eq!(put(&mut s, "I9", "=LET(y,10,f,LAMBDA(x,x+y),f(5))"), "15");
        assert_eq!(put(&mut s, "I10", "=LAMBDA(x,LAMBDA(y,x+y))(3)(4)"), "7");
        assert_eq!(
            put(&mut s, "I11", "=IF(TRUE,LAMBDA(x,x+1),LAMBDA(x,x-1))(5)"),
            "6"
        );
        assert_eq!(
            put(
                &mut s,
                "I12",
                "=LET(f,IF(FALSE,LAMBDA(x,0),LAMBDA(x,x*2)),f(21))"
            ),
            "42"
        );
        // Inner parameters shadow outer bindings, and an
        // inner LET value still sees the outer binding.
        assert_eq!(
            put(&mut s, "I13", "=LET(x,100,f,LAMBDA(x,x+1),f(1)+x)"),
            "102"
        );
        assert_eq!(put(&mut s, "I14", "=LET(x,3,LET(x,x+1,x*10))"), "40");
        // Optional parameters and ISOMITTED.
        assert_eq!(
            put(&mut s, "J1", "=LAMBDA(x,[y],IF(ISOMITTED(y),x,x+y))(5)"),
            "5"
        );
        assert_eq!(
            put(&mut s, "J2", "=LAMBDA(x,[y],IF(ISOMITTED(y),x,x+y))(5,7)"),
            "12"
        );
        assert_eq!(put(&mut s, "J3", "=LAMBDA([x],ISOMITTED(x))()"), "TRUE");
        assert_eq!(put(&mut s, "J4", "=LAMBDA([x],ISOMITTED(x))(3)"), "FALSE");
        assert_eq!(put(&mut s, "J5", "=ISOMITTED(x)"), "#VALUE!");
        assert_eq!(put(&mut s, "J6", "=LAMBDA([x],y,x+y)(1,2)"), "#VALUE!");
        assert_eq!(put(&mut s, "J7", "=LAMBDA(x,x,x)(1,2)"), "#VALUE!");
        assert_eq!(put(&mut s, "J8", "=LAMBDA(a1,a1+1)(1)"), "#VALUE!");
        assert_eq!(put(&mut s, "J9", "=[x]"), "#VALUE!");
        // Recursive LET-bound lambdas, and hostile recursion
        // refused by the depth/total-call caps, never a hang.
        assert_eq!(
            put(
                &mut s,
                "K1",
                "=LET(fact,LAMBDA(n,IF(n<=1,1,n*fact(n-1))),fact(6))"
            ),
            "720"
        );
        assert_eq!(
            put(
                &mut s,
                "K2",
                "=LET(f,LAMBDA(n,IF(n<2,n,f(n-1)+f(n-2))),f(10))"
            ),
            "55"
        );
        assert_eq!(
            put(&mut s, "K3", "=LAMBDA(x,x(x))(LAMBDA(x,x(x)))"),
            "#NUM!"
        );
        assert_eq!(
            put(
                &mut s,
                "K4",
                "=LET(f,LAMBDA(n,IF(n<=0,0,f(n-1)+1)),f(1000))"
            ),
            "#NUM!"
        );
        // LET returning an array spills; aggregates flatten it.
        s.set(addr("D1"), "=LET(x,A1:A3,x*10)");
        assert_eq!(s.display(addr("D1")), "10");
        assert_eq!(s.display(addr("D3")), "30");
        assert!(s.is_spill_ghost(addr("D2")));
        assert_eq!(put(&mut s, "K5", "=SUM(LET(x,A1:A3,x*10))"), "60");
        assert_eq!(put(&mut s, "K6", "=SUM(D1#)"), "60");
    }

    #[test]
    fn map_reduce_scan_byrow_bycol_makearray_family() {
        let mut s = Sheet::new("t");
        let put = |s: &mut Sheet, addr: &str, formula: &str| {
            s.set(CellAddr::parse(addr).unwrap(), formula);
            s.display(CellAddr::parse(addr).unwrap())
        };
        for (a, v) in [
            ("A1", "1"),
            ("A2", "2"),
            ("A3", "3"),
            ("B1", "10"),
            ("B2", "20"),
            ("B3", "30"),
            ("A5", "1"),
            ("B5", "2"),
            ("A6", "3"),
            ("B6", "4"),
        ] {
            s.set(addr(a), v);
        }
        // MAP one and several arrays; shape/parameter/lambda
        // mismatches refuse whole; an element error is an
        // error cell inside a landed spill.
        s.set(addr("D1"), "=MAP(A1:A3,LAMBDA(x,x*x))");
        assert_eq!(s.display(addr("D1")), "1");
        assert_eq!(s.display(addr("D2")), "4");
        assert_eq!(s.display(addr("D3")), "9");
        s.set(addr("E1"), "=MAP(A1:A3,B1:B3,LAMBDA(a,b,a+b))");
        assert_eq!(s.display(addr("E1")), "11");
        assert_eq!(s.display(addr("E3")), "33");
        assert_eq!(
            put(&mut s, "H1", "=MAP(A1:A3,B1:B2,LAMBDA(a,b,a+b))"),
            "#VALUE!"
        );
        assert_eq!(put(&mut s, "H2", "=MAP(A1:A3,LAMBDA(a,b,a+b))"), "#VALUE!");
        assert_eq!(put(&mut s, "H3", "=MAP(A1:A3,5)"), "#VALUE!");
        s.set(addr("F8"), "=MAP({1,0,2},LAMBDA(x,10/x))");
        assert_eq!(s.display(addr("F8")), "10");
        assert_eq!(s.display(addr("G8")), "#DIV/0!");
        assert_eq!(s.display(addr("H8")), "5");
        // LET-bound lambda as the MAP callable; blanks read
        // as 0 through the lambda, as in Excel.
        assert_eq!(
            put(&mut s, "H4", "=SUM(LET(f,LAMBDA(x,x+100),MAP(A1:A3,f)))"),
            "306"
        );
        assert_eq!(put(&mut s, "H5", "=SUM(MAP(A1:A4,LAMBDA(x,x+1)))"), "10");
        assert_eq!(put(&mut s, "H6", "=SUM(MAP(A1:A3,LAMBDA(x,x*x)))"), "14");
        // BYROW spills a column of row results, BYCOL a row
        // of column results; an array result is a #CALC! cell.
        s.set(addr("D5"), "=BYROW(A5:B6,LAMBDA(rw,SUM(rw)))");
        assert_eq!(s.display(addr("D5")), "3");
        assert_eq!(s.display(addr("D6")), "7");
        s.set(addr("E5"), "=BYCOL(A5:B6,LAMBDA(cl,SUM(cl)))");
        assert_eq!(s.display(addr("E5")), "4");
        assert_eq!(s.display(addr("F5")), "6");
        s.set(addr("D8"), "=BYROW(A5:B6,LAMBDA(rw,rw))");
        assert_eq!(s.display(addr("D8")), "#CALC!");
        assert_eq!(put(&mut s, "H7", "=BYROW(A5:B6,LAMBDA(a,b,a))"), "#VALUE!");
        // MAKEARRAY 1-based (row,column), truncation, caps.
        s.set(addr("D10"), "=MAKEARRAY(2,3,LAMBDA(rw,cl,rw*10+cl))");
        assert_eq!(s.display(addr("D10")), "11");
        assert_eq!(s.display(addr("F11")), "23");
        assert_eq!(
            put(&mut s, "H11", "=MAKEARRAY(0,3,LAMBDA(rw,cl,rw))"),
            "#VALUE!"
        );
        assert_eq!(
            put(&mut s, "H9", "=SUM(MAKEARRAY(2.9,1,LAMBDA(rw,cl,rw)))"),
            "3"
        );
        assert_eq!(
            put(&mut s, "H10", "=MAKEARRAY(100000,100000,LAMBDA(rw,cl,rw))"),
            "#VALUE!"
        );
        // REDUCE with and without an initial value, array
        // accumulator, error recovery through the lambda.
        assert_eq!(put(&mut s, "I1", "=REDUCE(0,A1:A3,LAMBDA(a,v,a+v))"), "6");
        assert_eq!(put(&mut s, "I2", "=REDUCE(A1:A3,LAMBDA(a,v,a+v))"), "6");
        assert_eq!(put(&mut s, "I3", "=REDUCE(,A1:A3,LAMBDA(a,v,a+v))"), "6");
        assert_eq!(put(&mut s, "I4", "=REDUCE(1,A1:A3,LAMBDA(a,v,a*v))"), "6");
        assert_eq!(
            put(
                &mut s,
                "I5",
                "=SUM(REDUCE({0},A1:A3,LAMBDA(a,v,VSTACK(a,v*2))))"
            ),
            "12"
        );
        assert_eq!(
            put(
                &mut s,
                "I6",
                "=REDUCE(0,{1,0,2},LAMBDA(a,v,IFERROR(a+10/v,a)))"
            ),
            "15"
        );
        assert_eq!(put(&mut s, "I7", "=REDUCE(0,A1:A3,LAMBDA(a,a))"), "#VALUE!");
        // SCAN running totals, omitted initial, 2-D shape.
        s.set(addr("J1"), "=SCAN(0,A1:A3,LAMBDA(a,v,a+v))");
        assert_eq!(s.display(addr("J1")), "1");
        assert_eq!(s.display(addr("J2")), "3");
        assert_eq!(s.display(addr("J3")), "6");
        s.set(addr("K1"), "=SCAN(A1:A3,LAMBDA(a,v,a+v))");
        assert_eq!(s.display(addr("K1")), "1");
        assert_eq!(s.display(addr("K3")), "6");
        s.set(addr("J5"), "=SCAN(0,A5:B6,LAMBDA(a,v,a+v))");
        assert_eq!(s.display(addr("J5")), "1");
        assert_eq!(s.display(addr("K5")), "3");
        assert_eq!(s.display(addr("J6")), "6");
        assert_eq!(s.display(addr("K6")), "10");
        // Composition across the family.
        assert_eq!(
            put(
                &mut s,
                "I8",
                "=LET(data,A1:A3,REDUCE(0,MAP(data,LAMBDA(x,x*2)),LAMBDA(a,v,a+v)))"
            ),
            "12"
        );
        // An obstructed MAP spill is #SPILL!, like any spill.
        let mut blocked = Sheet::new("b");
        blocked.set(addr("A1"), "1");
        blocked.set(addr("A2"), "2");
        blocked.set(addr("C2"), "stored");
        blocked.set(addr("C1"), "=MAP(A1:A2,LAMBDA(x,x+1))");
        assert_eq!(blocked.display(addr("C1")), "#SPILL!");
    }

    #[test]
    fn lambda_family_seeded_and_hostile() {
        // Seeded values: MAP/REDUCE/SCAN agree with the
        // plain arithmetic over the same numbers.
        let mut state = 0x1234_5678u64;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((state >> 33) % 50) as i64 - 25
        };
        let values: Vec<i64> = (0..40).map(|_| next()).collect();
        let mut s = Sheet::new("t");
        for (i, v) in values.iter().enumerate() {
            s.set(CellAddr::new(0, i as u32), v.to_string());
        }
        let sum: i64 = values.iter().sum();
        let squares: i64 = values.iter().map(|v| v * v).sum();
        s.set(addr("C1"), "=SUM(MAP(A1:A40,LAMBDA(x,x*x)))");
        assert_eq!(s.display(addr("C1")), squares.to_string());
        s.set(addr("C2"), "=REDUCE(0,A1:A40,LAMBDA(a,v,a+v))");
        assert_eq!(s.display(addr("C2")), sum.to_string());
        s.set(addr("C3"), "=INDEX(SCAN(0,A1:A40,LAMBDA(a,v,a+v)),40)");
        assert_eq!(s.display(addr("C3")), sum.to_string());
        s.set(addr("C4"), "=SUM(MAP(SEQUENCE(400),LAMBDA(x,x)))");
        assert_eq!(s.display(addr("C4")), "80200");
        // LET pair cap: 126 pairs evaluate, 127 refuse.
        let let_formula = |pairs: usize| {
            let mut f = String::from("=LET(var_1,1");
            for i in 2..=pairs {
                f.push_str(&format!(",var_{i},var_{}+1", i - 1));
            }
            f.push_str(&format!(",var_{pairs})"));
            f
        };
        s.set(addr("C5"), let_formula(126));
        assert_eq!(s.display(addr("C5")), "126");
        s.set(addr("C6"), let_formula(127));
        assert_eq!(s.display(addr("C6")), "#VALUE!");
        // Exponential recursion hits the total-call cap
        // (#NUM!) instead of hanging the recalc.
        s.set(
            addr("C7"),
            "=LET(f,LAMBDA(n,IF(n<2,n,f(n-1)+f(n-2))),f(30))",
        );
        assert_eq!(s.display(addr("C7")), "#NUM!");
    }

    #[test]
    fn math_trig_remainder_subtotal_aggregate_munit() {
        // Chief lane 4, 2026-12-23: Math & Trig completion.
        let mut s = Sheet::new("t");
        let put = |s: &mut Sheet, addr_: &str, formula: &str| {
            s.set(CellAddr::parse(addr_).unwrap(), formula);
            s.display(CellAddr::parse(addr_).unwrap())
        };
        assert_eq!(put(&mut s, "A1", "=ACOT(2)"), "0.463647609");
        assert_eq!(put(&mut s, "A2", "=BASE(255,16)"), "FF");
        assert_eq!(put(&mut s, "A3", "=DECIMAL(\"FF\",16)+ARABIC(\"LVII\")"), "312");
        assert_eq!(put(&mut s, "A4", "=COMBINA(4,3)+PERMUTATIONA(3,2)"), "29");
        assert_eq!(put(&mut s, "A5", "=FLOOR.PRECISE(-3.7,2)+CEILING.PRECISE(-3.7,2)"), "-6");
        assert_eq!(put(&mut s, "A6", "=COT(0)"), "#DIV/0!");
        assert_eq!(put(&mut s, "A7", "=ACOTH(1)"), "#NUM!");
        // Elementwise broadcast over a range.
        s.set(CellAddr::parse("J1").unwrap(), "5");
        s.set(CellAddr::parse("J2").unwrap(), "6");
        assert_eq!(put(&mut s, "K1", "=BASE(J1:J2,2)"), "101");
        assert_eq!(s.display(CellAddr::parse("K2").unwrap()), "110");
        // MUNIT spills the identity matrix and composes.
        assert_eq!(put(&mut s, "F1", "=MUNIT(3)"), "1");
        assert_eq!(s.display(CellAddr::parse("G1").unwrap()), "0");
        assert_eq!(s.display(CellAddr::parse("G2").unwrap()), "1");
        assert_eq!(s.display(CellAddr::parse("H3").unwrap()), "1");
        assert_eq!(put(&mut s, "F5", "=SUM(MUNIT(3))"), "3");
        assert_eq!(put(&mut s, "F6", "=MUNIT(0)"), "#VALUE!");
        // SUBTOTAL/AGGREGATE over a filtered table with a
        // nested subtotal cell and an error cell.
        let mut s = Sheet::new("Data");
        for (addr_, v) in [
            ("A1", "Region"),
            ("B1", "Sales"),
            ("A2", "North"),
            ("B2", "10"),
            ("A3", "South"),
            ("B3", "20"),
            ("A4", "North"),
            ("B4", "30"),
        ] {
            s.set(CellAddr::parse(addr_).unwrap(), v);
        }
        assert!(s.set_filter(AutoFilter {
            lo: CellAddr::parse("A1").unwrap(),
            hi: CellAddr::parse("B4").unwrap(),
            criteria: BTreeMap::new(),
        }));
        assert!(s.set_filter_criterion(0, vec!["NORTH".into()], false));
        assert!(s.row_hidden(2), "South filtered out");
        let put = |s: &mut Sheet, addr_: &str, formula: &str| {
            s.set(CellAddr::parse(addr_).unwrap(), formula);
            s.display(CellAddr::parse(addr_).unwrap())
        };
        assert_eq!(put(&mut s, "D1", "=SUM(B2:B4)"), "60");
        assert_eq!(put(&mut s, "D2", "=SUBTOTAL(9,B2:B4)"), "40");
        assert_eq!(put(&mut s, "D3", "=SUBTOTAL(109,B2:B4)"), "40");
        assert_eq!(put(&mut s, "D4", "=SUBTOTAL(1,B2:B4)"), "20");
        assert_eq!(put(&mut s, "C2", "=SUBTOTAL(9,B2:B3)"), "10");
        // Nested SUBTOTAL cell is not double-counted.
        assert_eq!(put(&mut s, "D5", "=SUBTOTAL(9,B2:B4,C2)"), "40");
        // AGGREGATE options: 4 ignore nothing, 5 hidden,
        // 0 nested only, 1 hidden+nested.
        assert_eq!(put(&mut s, "D6", "=AGGREGATE(9,4,B2:B4,C2)"), "70");
        assert_eq!(put(&mut s, "D7", "=AGGREGATE(9,5,B2:B4)"), "40");
        assert_eq!(put(&mut s, "D8", "=AGGREGATE(9,0,B2:B4,C2)"), "60");
        assert_eq!(put(&mut s, "D9", "=AGGREGATE(9,1,B2:B4,C2)"), "40");
        assert_eq!(put(&mut s, "D10", "=AGGREGATE(14,6,B2:B4,2)"), "20");
        assert_eq!(put(&mut s, "D11", "=AGGREGATE(14,6,B2:B4)"), "#VALUE!");
        assert_eq!(put(&mut s, "D12", "=SUBTOTAL(12,B2:B4)"), "#VALUE!");
        assert_eq!(put(&mut s, "D13", "=AGGREGATE(9,8,B2:B4)"), "#VALUE!");
        // Error cell: propagates unless options ignore it;
        // COUNT ignores it, COUNTA counts it.
        assert_eq!(put(&mut s, "E2", "=1/0"), "#DIV/0!");
        assert_eq!(put(&mut s, "D14", "=SUBTOTAL(9,B2:B4,E2)"), "#DIV/0!");
        assert_eq!(put(&mut s, "D15", "=AGGREGATE(9,6,B2:B4,E2)"), "60");
        assert_eq!(put(&mut s, "D16", "=SUBTOTAL(2,B2:B4,E2)"), "2");
        assert_eq!(put(&mut s, "D17", "=SUBTOTAL(3,B2:B4,E2)"), "3");
    }
}
