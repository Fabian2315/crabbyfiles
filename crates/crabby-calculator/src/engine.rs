//! Expression engine: tokenizer + recursive-descent parser +
//! evaluator for calculator expressions.
//!
//! Grammar (loosest to tightest):
//!   expr    := term (('+' | '-') term)*
//!   term    := unary (('*' | '/' | 'mod' | '%' | implicit) unary)*
//!   unary   := ('-' | '+') unary | power
//!   power   := postfix ('^' unary)?          // right-associative
//!   postfix := primary ('!' | '%')*         // factorial, percent
//!   primary := number | constant | func '(' expr ')' | '(' expr ')'
//!            | multifunc '(' expr (',' expr)* ')'
//!
//! Multi-argument functions: `min`/`max`/`gcd`/`lcm`/`hypot`/
//! `sum`/`mean`/`avg`/`product`/`median` (variadic),
//! `ncr`/`npr`/`atan2`/`logb`/`nthroot`/`pow` (exactly two) and
//! `clamp` (exactly three), `powmod` (exactly three) and
//! `modinv` (exactly two). Single-argument functions include
//! number theory (`isprime`/`nextprime`/`prevprime`, plus
//! `totient`/`mobius`/`divcount`/`divsum` by exact Pollard-rho
//! factorisation, `fib`, and Lehmer `primepi` capped at 1e9;
//! all exact for integer arguments in the exactly-representable
//! f64 range, refusing past it rather than rounding)
//! and
//! reciprocal trig/hyperbolic (`sec`/`csc`/`cot`, `sech`/`csch`/
//! `coth`) and their inverses, `log10`, `exp2`, `expm1`, `log1p`,
//! and angle conversion `deg` (radians to degrees) / `rad`
//! (degrees to radians), independent of the angle mode.
//! Constants: `pi`, `e`, `tau`, `phi`, `egamma` (Euler-Mascheroni),
//! `catalan`, `apery` (zeta(3)). Leap-6 functions: special
//! functions `digamma`/`psi`, `trigamma`, `lambertw`,
//! `besselj0`/`besselj1`/`besseli0`/`besseli1`, `zeta`, `dilog`,
//! `harmonic` (H_n), two/three-argument `beta`, `ibeta` (regularized
//! incomplete beta), `gammainc` (regularized lower incomplete
//! gamma P), `roundto`, `pctchange`, `lerp`, and variadic
//! statistics `variance`/`var`/`stdev`/`sd` (population), `mode`
//! (smallest mode), `range`, `geomean`, `harmmean`, `rms`.
//! Inside a multi-argument call a comma is the argument separator, so thousands grouping is not recognised
//! there (`min(1,234)` is the smaller of 1 and 234; write
//! `min(1234, 5)` for a grouped value). Everywhere else commas
//! group thousands only in proper groups of three
//! (`1,234+1`, `sqrt(1,234)`); a decimal comma or mistyped
//! group (`1,5`, `12,34`) is refused rather than silently
//! concatenating digits into a different number.
//!
//! `%` is percent when it is not followed by an operand start
//! (`50%` = 0.5, `200+10%` = 200.1) and modulo when it is
//! (`10%3` = 1). The `mod` keyword is always modulo. All
//! modulo spellings (`mod`, `%`, `mod(a, b)`) share the
//! floored convention (sign of the divisor); `rem(a, b)` is
//! the truncating remainder. Implicit
//! multiplication works before `(` and constants/functions
//! (`2pi`, `3(1+2)`, `2sin(30)`).
//!
//! Trig functions honour the angle mode; inverse trig returns in
//! the angle mode. All domain errors are typed, never NaN leaks:
//! a non-finite or NaN result is an error, not a display value,
//! including intermediate overflow (`min(10^400, 5)` is Overflow,
//! not 5) and out-of-range literals (`1e400`).

use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AngleMode {
    Deg,
    Rad,
}

impl AngleMode {
    pub fn label(self) -> &'static str {
        match self {
            AngleMode::Deg => "DEG",
            AngleMode::Rad => "RAD",
        }
    }
    pub fn toggled(self) -> Self {
        match self {
            AngleMode::Deg => AngleMode::Rad,
            AngleMode::Rad => AngleMode::Deg,
        }
    }
    fn to_rad(self, v: f64) -> f64 {
        match self {
            // Ratio first: `v * PI / 180` overflows for
            // |v| > ~5.7e306 even though the radian value is
            // comfortably finite (rad(1e308) ~ 1.7e306).
            AngleMode::Deg => v * (std::f64::consts::PI / 180.0),
            AngleMode::Rad => v,
        }
    }
    fn from_rad(self, v: f64) -> f64 {
        match self {
            AngleMode::Deg => v * (180.0 / std::f64::consts::PI),
            AngleMode::Rad => v,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum CalcError {
    Empty,
    UnexpectedChar(char, usize),
    UnexpectedEnd,
    UnbalancedParen,
    UnknownName(String),
    WrongArity(String),
    DivideByZero,
    Domain(String),
    Overflow,
}

impl fmt::Display for CalcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CalcError::Empty => write!(f, "empty expression"),
            CalcError::UnexpectedChar(c, at) => {
                write!(f, "unexpected character {c:?} at position {at}")
            }
            CalcError::UnexpectedEnd => write!(f, "expression ends unexpectedly"),
            CalcError::UnbalancedParen => write!(f, "unbalanced parenthesis"),
            CalcError::UnknownName(n) => write!(f, "unknown name {n:?}"),
            CalcError::WrongArity(what) => write!(f, "wrong number of arguments: {what}"),
            CalcError::DivideByZero => write!(f, "division by zero"),
            CalcError::Domain(what) => write!(f, "domain error: {what}"),
            CalcError::Overflow => write!(f, "result out of range"),
        }
    }
}

impl std::error::Error for CalcError {}

/// Every intermediate value must stay finite: overflow is a
/// typed error at the operation that produces it, so it cannot
/// be laundered back into range by an enclosing call.
fn checked(v: f64) -> Result<f64, CalcError> {
    if v.is_nan() {
        Err(CalcError::Domain("result is not a real number".into()))
    } else if v.is_infinite() {
        Err(CalcError::Overflow)
    } else {
        Ok(v)
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Num(f64),
    Ident(String),
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Caret,
    Bang,
    Comma,
    LParen,
    RParen,
}

fn tokenize(input: &str, allow_x: bool) -> Result<Vec<Tok>, CalcError> {
    let chars: Vec<char> = input.chars().collect();
    let mut toks: Vec<Tok> = Vec::new();
    // One entry per open parenthesis: true when it opens a
    // multi-argument call, where commas separate arguments
    // instead of grouping thousands inside a number.
    let mut paren_multi: Vec<bool> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            // Paste-shaped whitespace: CRLF, tab, form feed,
            // vertical tab, non-breaking/thin spaces and a
            // leading BOM are whitespace, not syntax errors.
            // Zero-width space and bidi controls are not
            // `is_whitespace`, so they stay typed errors
            // rather than invisible syntax.
            _ if c.is_whitespace() || c == '\u{feff}' => i += 1,
            ',' => {
                toks.push(Tok::Comma);
                i += 1;
            }
            '+' => {
                toks.push(Tok::Plus);
                i += 1;
            }
            '-' | '−' => {
                toks.push(Tok::Minus);
                i += 1;
            }
            '*' | '×' | 'x'
                if c != 'x'
                    || (!allow_x
                        && !matches!(chars.get(i + 1), Some(d) if d.is_ascii_alphabetic())) =>
            {
                // 'x' alone is multiply; 'exp' etc. lex as identifiers.
                if c == 'x'
                    && matches!(chars.get(i.wrapping_sub(1)), Some(d) if d.is_ascii_alphabetic())
                {
                    // part of an identifier handled below; unreachable in practice
                }
                toks.push(Tok::Star);
                i += 1;
            }
            '/' | '÷' => {
                toks.push(Tok::Slash);
                i += 1;
            }
            '%' => {
                toks.push(Tok::Percent);
                i += 1;
            }
            '^' => {
                toks.push(Tok::Caret);
                i += 1;
            }
            '!' => {
                toks.push(Tok::Bang);
                i += 1;
            }
            '(' => {
                let multi = matches!(
                    toks.last(),
                    Some(Tok::Ident(name)) if is_multi_arg_function(name)
                );
                paren_multi.push(multi);
                toks.push(Tok::LParen);
                i += 1;
            }
            ')' => {
                paren_multi.pop();
                toks.push(Tok::RParen);
                i += 1;
            }
            'π' => {
                toks.push(Tok::Ident("pi".into()));
                i += 1;
            }
            '√' => {
                toks.push(Tok::Ident("sqrt".into()));
                i += 1;
            }
            _ if c.is_ascii_digit() || c == '.' => {
                let start = i;
                let mut seen_dot = false;
                // Thousands grouping must actually group: a
                // first group of 1-3 digits, then groups of
                // exactly three. A comma that does not group
                // is not consumed into the number, so it
                // surfaces as a separator/syntax error instead
                // of erasing itself (`1,5` must not become 15).
                let mut seen_comma = false;
                let mut group_digits = 0usize;
                while i < chars.len() {
                    let d = chars[i];
                    if d.is_ascii_digit() {
                        group_digits += 1;
                        i += 1;
                    } else if d == ','
                        && paren_multi.last() != Some(&true)
                        && !seen_dot
                        && if seen_comma {
                            group_digits == 3
                        } else {
                            (1..=3).contains(&group_digits)
                        }
                        && matches!(chars.get(i + 1), Some(n) if n.is_ascii_digit())
                        && matches!(chars.get(i + 2), Some(n) if n.is_ascii_digit())
                        && matches!(chars.get(i + 3), Some(n) if n.is_ascii_digit())
                        && !matches!(chars.get(i + 4), Some(n) if n.is_ascii_digit())
                    {
                        seen_comma = true;
                        group_digits = 0;
                        i += 1; // thousands separator inside the number
                    } else if d == '.' && !seen_dot {
                        seen_dot = true;
                        i += 1;
                    } else if (d == 'e' || d == 'E')
                        && matches!(chars.get(i + 1), Some(n) if n.is_ascii_digit() || *n == '+' || *n == '-' || *n == '−')
                        && i > start
                    {
                        // Scientific notation; only when digits follow.
                        let mut j = i + 1;
                        if matches!(chars.get(j), Some('+') | Some('-') | Some('−')) {
                            j += 1;
                        }
                        if matches!(chars.get(j), Some(n) if n.is_ascii_digit()) {
                            i = j;
                            while i < chars.len() && chars[i].is_ascii_digit() {
                                i += 1;
                            }
                        }
                        break;
                    } else {
                        break;
                    }
                }
                let text: String = chars[start..i]
                    .iter()
                    .filter(|c| **c != ',')
                    .map(|c| if *c == '−' { '-' } else { *c })
                    .collect();
                let value: f64 = text
                    .parse()
                    .map_err(|_| CalcError::UnexpectedChar(c, start))?;
                // `0x10` is a hex literal in every other
                // notation; here `x` is multiplication, so it
                // would silently evaluate as `0 * 10 = 0`.
                // Refuse the prefix rather than erase the
                // digits (programmer mode does hex). Any
                // zero-valued spelling counts: `00x10`,
                // `0.0x10` and `0e0x10` bypassed a guard that
                // only matched the exact token `0`.
                if value == 0.0
                    && matches!(chars.get(i), Some('x') | Some('X'))
                    && matches!(chars.get(i + 1), Some(d) if d.is_ascii_hexdigit())
                {
                    return Err(CalcError::UnexpectedChar('x', i));
                }
                if !value.is_finite() {
                    return Err(CalcError::Overflow);
                }
                toks.push(Tok::Num(value));
            }
            _ if c.is_ascii_alphabetic() || c == '_' => {
                let start = i;
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                let name: String = chars[start..i]
                    .iter()
                    .collect::<String>()
                    .to_ascii_lowercase();
                toks.push(Tok::Ident(name));
            }
            _ => return Err(CalcError::UnexpectedChar(c, i)),
        }
    }
    Ok(toks)
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    mode: AngleMode,
    /// Value of the variable `x` (graphing); None in normal use.
    var_x: Option<f64>,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn peek2(&self) -> Option<&Tok> {
        self.toks.get(self.pos + 1)
    }
    fn bump(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn expr(&mut self) -> Result<f64, CalcError> {
        let mut v = self.term()?;
        loop {
            match self.peek() {
                Some(Tok::Plus) => {
                    self.bump();
                    v = checked(v + self.term()?)?;
                }
                Some(Tok::Minus) => {
                    self.bump();
                    v = checked(v - self.term()?)?;
                }
                _ => return Ok(v),
            }
        }
    }

    fn term(&mut self) -> Result<f64, CalcError> {
        let mut v = self.unary()?;
        loop {
            match self.peek() {
                Some(Tok::Star) => {
                    self.bump();
                    v = checked(v * self.unary()?)?;
                }
                Some(Tok::Slash) => {
                    self.bump();
                    let d = self.unary()?;
                    if d == 0.0 {
                        return Err(CalcError::DivideByZero);
                    }
                    v = checked(v / d)?;
                }
                Some(Tok::Ident(name)) if name == "mod" => {
                    self.bump();
                    let d = self.unary()?;
                    if d == 0.0 {
                        return Err(CalcError::DivideByZero);
                    }
                    v = checked(floored_mod(v, d))?;
                }
                Some(Tok::Percent) if starts_operand(self.peek2()) => {
                    // Binary modulo: 10 % 3.
                    self.bump();
                    let d = self.unary()?;
                    if d == 0.0 {
                        return Err(CalcError::DivideByZero);
                    }
                    v = checked(floored_mod(v, d))?;
                }
                Some(Tok::LParen) | Some(Tok::Ident(_)) => {
                    // Implicit multiplication: 2(3+1), 2pi, 3sin(30).
                    v = checked(v * self.unary()?)?;
                }
                _ => return Ok(v),
            }
        }
    }

    fn unary(&mut self) -> Result<f64, CalcError> {
        match self.peek() {
            Some(Tok::Minus) => {
                self.bump();
                Ok(-self.unary()?)
            }
            Some(Tok::Plus) => {
                self.bump();
                self.unary()
            }
            _ => self.power(),
        }
    }

    fn power(&mut self) -> Result<f64, CalcError> {
        let base = self.postfix()?;
        if matches!(self.peek(), Some(Tok::Caret)) {
            self.bump();
            let exp = self.unary()?; // right-associative, allows 2^-3
            let v = pow_value(base, exp);
            if v.is_nan() {
                return Err(CalcError::Domain(format!(
                    "{base} raised to {exp} is not a real number"
                )));
            }
            checked(v)
        } else {
            Ok(base)
        }
    }

    fn postfix(&mut self) -> Result<f64, CalcError> {
        let mut v = self.primary()?;
        loop {
            match self.peek() {
                Some(Tok::Bang) => {
                    self.bump();
                    v = factorial(v)?;
                }
                Some(Tok::Percent) if !starts_operand(self.peek2()) => {
                    self.bump();
                    v /= 100.0;
                }
                _ => return Ok(v),
            }
        }
    }

    fn primary(&mut self) -> Result<f64, CalcError> {
        match self.bump() {
            None => Err(CalcError::UnexpectedEnd),
            Some(Tok::Num(n)) => Ok(n),
            Some(Tok::LParen) => {
                let v = self.expr()?;
                match self.bump() {
                    Some(Tok::RParen) => Ok(v),
                    _ => Err(CalcError::UnbalancedParen),
                }
            }
            Some(Tok::Ident(name)) => self.ident(&name),
            Some(tok) => Err(CalcError::UnexpectedChar(tok_char(&tok), self.pos)),
        }
    }

    fn ident(&mut self, name: &str) -> Result<f64, CalcError> {
        match name {
            "pi" => return Ok(std::f64::consts::PI),
            "e" => return Ok(std::f64::consts::E),
            "tau" => return Ok(std::f64::consts::TAU),
            "phi" => return Ok(std::f64::consts::GOLDEN_RATIO),
            "egamma" => return Ok(std::f64::consts::EULER_GAMMA),
            "catalan" => return Ok(0.915_965_594_177_219),
            "apery" => return Ok(1.202_056_903_159_594_2),
            "x" => {
                if let Some(v) = self.var_x {
                    // The finite-intermediate invariant starts
                    // here: a non-finite x must not be laundered
                    // back into range by min/max (f64::min/max
                    // ignore NaN), nor reach median's sort or
                    // clamp's bounds, which panic on NaN.
                    return checked(v);
                }
            }
            _ => {}
        }
        if is_multi_arg_function(name) {
            return self.multi_arg_call(name);
        }
        if !is_function(name) {
            return Err(CalcError::UnknownName(name.to_string()));
        }
        // Function argument: parenthesised, or a bare primary (sqrt 16).
        let arg = if matches!(self.peek(), Some(Tok::LParen)) {
            self.bump();
            let v = self.expr()?;
            match self.bump() {
                Some(Tok::RParen) => v,
                _ => return Err(CalcError::UnbalancedParen),
            }
        } else {
            self.postfix()?
        };
        apply_function(name, arg, self.mode)
    }
}

impl Parser {
    /// `name '(' expr (',' expr)* ')'` for multi-argument
    /// functions. Parentheses are required (a bare `min 2` has
    /// no separator to read), empty argument lists and trailing
    /// commas are arity/syntax errors, never silently dropped.
    fn multi_arg_call(&mut self, name: &str) -> Result<f64, CalcError> {
        if !matches!(self.peek(), Some(Tok::LParen)) {
            return Err(CalcError::WrongArity(format!(
                "{name} needs parenthesised arguments, e.g. {name}(a, b)"
            )));
        }
        self.bump();
        if matches!(self.peek(), Some(Tok::RParen)) {
            return Err(CalcError::WrongArity(format!(
                "{name} needs at least one argument"
            )));
        }
        let mut args = vec![self.expr()?];
        while matches!(self.peek(), Some(Tok::Comma)) {
            self.bump();
            if matches!(self.peek(), Some(Tok::RParen)) {
                return Err(CalcError::WrongArity(format!(
                    "{name} has a trailing comma with no argument after it"
                )));
            }
            if args.len() >= 64 {
                return Err(CalcError::WrongArity(format!(
                    "{name} takes at most 64 arguments"
                )));
            }
            args.push(self.expr()?);
        }
        match self.bump() {
            Some(Tok::RParen) => apply_multi_function(name, &args, self.mode),
            _ => Err(CalcError::UnbalancedParen),
        }
    }
}

fn starts_operand(tok: Option<&Tok>) -> bool {
    matches!(
        tok,
        Some(Tok::Num(_)) | Some(Tok::Ident(_)) | Some(Tok::LParen)
    )
}

fn tok_char(tok: &Tok) -> char {
    match tok {
        Tok::Plus => '+',
        Tok::Minus => '-',
        Tok::Star => '*',
        Tok::Slash => '/',
        Tok::Percent => '%',
        Tok::Caret => '^',
        Tok::Bang => '!',
        Tok::Comma => ',',
        Tok::LParen => '(',
        Tok::RParen => ')',
        Tok::Num(_) => '0',
        Tok::Ident(_) => 'a',
    }
}

/// Functions taking comma-separated arguments (see module docs).
pub fn is_multi_arg_function(name: &str) -> bool {
    matches!(
        name,
        "min"
            | "max"
            | "gcd"
            | "lcm"
            | "hypot"
            | "ncr"
            | "npr"
            | "atan2"
            | "logb"
            | "nthroot"
            | "pow"
            | "sum"
            | "mean"
            | "avg"
            | "product"
            | "median"
            | "clamp"
            | "mod"
            | "rem"
            | "powmod"
            | "modinv"
            | "beta"
            | "ibeta"
            | "gammainc"
            | "roundto"
            | "pctchange"
            | "lerp"
            | "variance"
            | "var"
            | "stdev"
            | "sd"
            | "mode"
            | "range"
            | "geomean"
            | "harmmean"
            | "rms"
            | "hurwitzzeta"
            | "legendrep"
            | "hermite"
            | "laguerre"
            | "bvncdf"
            | "kepler"
    )
}

pub fn is_function(name: &str) -> bool {
    is_multi_arg_function(name)
        || matches!(
            name,
            "sin"
                | "cos"
                | "tan"
                | "asin"
                | "acos"
                | "atan"
                | "sinh"
                | "cosh"
                | "tanh"
                | "ln"
                | "log"
                | "log2"
                | "sqrt"
                | "cbrt"
                | "abs"
                | "exp"
                | "floor"
                | "ceil"
                | "round"
                | "trunc"
                | "sign"
                | "frac"
                | "gamma"
                | "asinh"
                | "acosh"
                | "atanh"
                | "sec"
                | "csc"
                | "cot"
                | "asec"
                | "acsc"
                | "acot"
                | "sech"
                | "csch"
                | "coth"
                | "log10"
                | "exp2"
                | "expm1"
                | "log1p"
                | "deg"
                | "rad"
                | "erf"
                | "erfc"
                | "sinc"
                | "lgamma"
                | "isprime"
                | "nextprime"
                | "prevprime"
                | "totient"
                | "mobius"
                | "divcount"
                | "divsum"
                | "fib"
                | "primepi"
                | "digamma"
                | "psi"
                | "trigamma"
                | "lambertw"
                | "besselj0"
                | "besselj1"
                | "besseli0"
                | "besseli1"
                | "zeta"
                | "dilog"
                | "harmonic"
                | "airyai"
                | "airybi"
                | "airyaiprime"
                | "airybiprime"
                | "fresnelc"
                | "fresnels"
                | "expinte1"
                | "si"
                | "ci"
                | "dawson"
                | "eta"
                | "ellipk"
                | "ellipe"
        )
}

/// Map an `applied` module `Option` into the engine's typed
/// errors: `None` there means domain/overflow, never a value.
fn applied_fn(name: &str, x: f64, value: Option<f64>) -> Result<f64, CalcError> {
    // Belt and braces: the library modules guard finiteness
    // themselves, but a `Some(inf)`/`Some(NaN)` must never
    // bypass the engine's finite-result invariant just because
    // this arm returns early.
    match value {
        Some(v) if v.is_finite() => Ok(v),
        Some(v) if v.is_infinite() => Err(CalcError::Overflow),
        _ => Err(CalcError::Domain(format!("{name}({x}) is undefined there"))),
    }
}

/// Floored modulo: the result takes the sign of the divisor
/// (`-3 mod 2 = 1`, `3 mod -2 = -1`), matching Python-style
/// `%` and the `mod(a, b)` function. Rust's `rem_euclid`
/// always returns a non-negative value, which disagrees for
/// negative divisors, and `%` truncates (that is `rem`).
fn floored_mod(a: f64, b: f64) -> f64 {
    let r = a % b;
    if r != 0.0 && ((r < 0.0) != (b < 0.0)) {
        r + b
    } else {
        r
    }
}

/// Power with exact special cases, shared by `^` and `pow`:
/// integer exponents go through repeated squaring
/// (`1.1^2` is exactly `1.1 * 1.1`, where `powf` can land an
/// ulp away), exponent 1/2 is `sqrt`, -1 is the reciprocal,
/// and 0 is 1 even for a zero base. Everything else is
/// `powf`, whose NaN/inf the callers map to typed errors —
/// in particular `(-8)^(1/3)` stays a domain error; the real
/// odd root is `nthroot`'s job.
fn pow_value(base: f64, exp: f64) -> f64 {
    if exp == 0.0 {
        1.0
    } else if exp == 1.0 {
        base
    } else if exp == -1.0 {
        1.0 / base
    } else if exp == 0.5 {
        base.sqrt()
    } else if exp == -0.5 {
        1.0 / base.sqrt()
    } else if exp.fract() == 0.0 && exp.abs() <= 1024.0 {
        base.powi(exp as i32)
    } else if base == -1.0 && exp.fract() == 0.0 {
        // Parity is exact for every integer-valued f64
        // (past 2^53 every value is even).
        if exp % 2.0 == 0.0 {
            1.0
        } else {
            -1.0
        }
    } else {
        base.powf(exp)
    }
}

/// Exact trig pole in degree mode: `tan(90)`, `csc(180)` and
/// friends are undefined by convention even though the f64
/// radian conversion lands a hair off the pole. Near-pole
/// angles that are not exact multiples are *not* poles —
/// `csc(1e-16)` in radians is 1e16, a finite value the old
/// absolute `1e-15` denominator threshold erased.
fn deg_pole(mode: AngleMode, x: f64, poles: &[f64]) -> bool {
    mode == AngleMode::Deg && poles.contains(&x.rem_euclid(360.0))
}

/// `(sin, cos)` of an angle in the current mode. In degree
/// mode the angle is reduced mod 360 *before* converting to
/// radians: converting first destroys huge exact angles
/// (at 1e15 degrees the f64 spacing of the radian value is
/// ~0.002 rad, although the residue mod 360 is exact).
/// Exact quadrant angles give exact values, so
/// `sin(3600000000000000)` is 0 and `cos(...)` is 1 at any
/// magnitude, not a radian-conversion residue.
fn trig_sin_cos(mode: AngleMode, x: f64) -> (f64, f64) {
    match mode {
        AngleMode::Rad => x.sin_cos(),
        AngleMode::Deg => {
            let r = x.rem_euclid(360.0);
            if r == 0.0 {
                (0.0, 1.0)
            } else if r == 90.0 {
                (1.0, 0.0)
            } else if r == 180.0 {
                (0.0, -1.0)
            } else if r == 270.0 {
                (-1.0, 0.0)
            } else {
                mode.to_rad(r).sin_cos()
            }
        }
    }
}

fn apply_function(name: &str, x: f64, mode: AngleMode) -> Result<f64, CalcError> {
    let v = match name {
        "sin" => trig_sin_cos(mode, x).0,
        "cos" => trig_sin_cos(mode, x).1,
        "tan" => {
            if deg_pole(mode, x, &[90.0, 270.0]) {
                return Err(CalcError::Domain("tan is undefined there".into()));
            }
            match mode {
                // Reduced angle first (see trig_sin_cos);
                // sin/cos of the same reduced angle also
                // makes tan(45) exactly 1.
                AngleMode::Deg => {
                    let (sin, cos) = trig_sin_cos(mode, x);
                    if cos == 0.0 {
                        return Err(CalcError::Domain("tan is undefined there".into()));
                    }
                    sin / cos
                }
                AngleMode::Rad => {
                    if x.cos() == 0.0 {
                        return Err(CalcError::Domain("tan is undefined there".into()));
                    }
                    x.tan()
                }
            }
        }
        "asin" => {
            if !(-1.0..=1.0).contains(&x) {
                return Err(CalcError::Domain("asin needs a value in [-1, 1]".into()));
            }
            mode.from_rad(x.asin())
        }
        "acos" => {
            if !(-1.0..=1.0).contains(&x) {
                return Err(CalcError::Domain("acos needs a value in [-1, 1]".into()));
            }
            mode.from_rad(x.acos())
        }
        "atan" => mode.from_rad(x.atan()),
        "sinh" => x.sinh(),
        "cosh" => x.cosh(),
        "tanh" => x.tanh(),
        "ln" => {
            if x <= 0.0 {
                return Err(CalcError::Domain("ln needs a positive value".into()));
            }
            x.ln()
        }
        "log" => {
            if x <= 0.0 {
                return Err(CalcError::Domain("log needs a positive value".into()));
            }
            x.log10()
        }
        "log2" => {
            if x <= 0.0 {
                return Err(CalcError::Domain("log2 needs a positive value".into()));
            }
            x.log2()
        }
        "sqrt" => {
            if x < 0.0 {
                return Err(CalcError::Domain(
                    "sqrt of a negative number is not real".into(),
                ));
            }
            x.sqrt()
        }
        "cbrt" => x.cbrt(),
        "abs" => x.abs(),
        "exp" => x.exp(),
        "floor" => x.floor(),
        "ceil" => x.ceil(),
        "round" => x.round(),
        "trunc" => x.trunc(),
        "sign" => {
            if x > 0.0 {
                1.0
            } else if x < 0.0 {
                -1.0
            } else {
                0.0
            }
        }
        "frac" => x.fract(),
        "gamma" => return gamma(x),
        "asinh" => x.asinh(),
        "acosh" => {
            if x < 1.0 {
                return Err(CalcError::Domain("acosh needs a value >= 1".into()));
            }
            x.acosh()
        }
        "atanh" => {
            if !(-1.0 < x && x < 1.0) {
                return Err(CalcError::Domain("atanh needs a value in (-1, 1)".into()));
            }
            x.atanh()
        }
        "sec" => {
            let c = trig_sin_cos(mode, x).1;
            if deg_pole(mode, x, &[90.0, 270.0]) || c == 0.0 {
                return Err(CalcError::Domain("sec is undefined there".into()));
            }
            1.0 / c
        }
        "csc" => {
            let s = trig_sin_cos(mode, x).0;
            if deg_pole(mode, x, &[0.0, 180.0]) || s == 0.0 {
                return Err(CalcError::Domain("csc is undefined there".into()));
            }
            1.0 / s
        }
        "cot" => {
            let (sin, cos) = trig_sin_cos(mode, x);
            if deg_pole(mode, x, &[0.0, 180.0]) || sin == 0.0 {
                return Err(CalcError::Domain("cot is undefined there".into()));
            }
            cos / sin
        }
        "asec" => {
            if x.abs() < 1.0 {
                return Err(CalcError::Domain("asec needs |x| >= 1".into()));
            }
            // atan(sqrt(x^2-1)) form: acos(1/x) amplified
            // the reciprocal's rounding near |x| = 1
            // (3.7e-9 relative at x = 1 + 2^-27, proof25).
            // (x-1)(x+1) keeps the small factor exact; at
            // huge |x| it overflows to inf and atan(inf)
            // = pi/2 is the correctly rounded limit.
            let t = ((x.abs() - 1.0) * (x.abs() + 1.0)).sqrt().atan();
            mode.from_rad(if x >= 0.0 {
                t
            } else {
                std::f64::consts::PI - t
            })
        }
        "acsc" => {
            if x.abs() < 1.0 {
                return Err(CalcError::Domain("acsc needs |x| >= 1".into()));
            }
            mode.from_rad((1.0 / x).asin())
        }
        "acot" => {
            // Range (0, pi), matching atan2(1, x); acot(0) = pi/2.
            mode.from_rad(1.0f64.atan2(x))
        }
        "sech" => {
            // exp(ln2-|x|)/(1+exp(-2|x|)) past |x| = 20:
            // 1/cosh read 0 once cosh overflowed at
            // |x| >~ 710, although sech(745) is still the
            // smallest subnormal (proof25).
            let a = x.abs();
            if a > 20.0 {
                (std::f64::consts::LN_2 - a).exp() / (1.0 + (-2.0 * a).exp())
            } else {
                1.0 / x.cosh()
            }
        }
        "csch" => {
            if x == 0.0 {
                return Err(CalcError::Domain("csch(0) is undefined".into()));
            }
            // As sech: 1/sinh read 0 past sinh overflow.
            let a = x.abs();
            if a > 20.0 {
                x.signum() * (std::f64::consts::LN_2 - a).exp() / (1.0 - (-2.0 * a).exp())
            } else {
                1.0 / x.sinh()
            }
        }
        "coth" => {
            if x == 0.0 {
                return Err(CalcError::Domain("coth(0) is undefined".into()));
            }
            // 1/tanh: cosh/sinh overflows to inf/inf = NaN
            // for |x| >~ 710, where coth is exactly +-1.
            1.0 / x.tanh()
        }
        "log10" => {
            if x <= 0.0 {
                return Err(CalcError::Domain("log10 needs a positive value".into()));
            }
            x.log10()
        }
        "exp2" => x.exp2(),
        "expm1" => x.exp_m1(),
        "log1p" => {
            if x <= -1.0 {
                return Err(CalcError::Domain("log1p needs a value > -1".into()));
            }
            x.ln_1p()
        }
        "erf" => erf(x),
        "erfc" => erfc(x),
        // Normalised sinc: sin(pi x)/(pi x), sinc(0) = 1.
        "sinc" => {
            if x == 0.0 {
                1.0
            } else if x.abs() >= 9_007_199_254_740_992.0 {
                // Every f64 this large is an integer, so
                // sin(pi x) is exactly 0 — and pi * x would
                // overflow to inf for |x| > ~5.7e307, turning
                // sinc(1e308) into NaN instead of 0.
                0.0
            } else {
                // Reduce modulo 2 first (exact remainder),
                // then to [-1/2, 1/2] by an integer shift:
                // sin(pi*x) formed directly inherited the
                // pi*x rounding, so sinc at a nonzero
                // integer read ~1e-16 instead of exactly 0
                // and near-integer large x lost the phase
                // (proof25).
                let r = x % 2.0;
                let k = r.round();
                let d = r - k;
                let sign = if (k as i32) % 2 == 0 { 1.0 } else { -1.0 };
                sign * (std::f64::consts::PI * d).sin() / (std::f64::consts::PI * x)
            }
        }
        "lgamma" => return lgamma(x),
        "isprime" | "nextprime" | "prevprime" => return prime_function(name, x),
        "totient" | "mobius" | "divcount" | "divsum" | "fib" | "primepi" => {
            return number_theory_function(name, x)
        }
        "digamma" | "psi" => return applied_fn(name, x, crate::applied::digamma(x)),
        "trigamma" => return applied_fn(name, x, crate::applied::trigamma(x)),
        "lambertw" => return applied_fn(name, x, crate::applied::lambert_w(x)),
        "besselj0" => return applied_fn(name, x, crate::applied::bessel_j0(x)),
        "besselj1" => return applied_fn(name, x, crate::applied::bessel_j1(x)),
        "besseli0" => return applied_fn(name, x, crate::applied::bessel_i0(x)),
        "besseli1" => return applied_fn(name, x, crate::applied::bessel_i1(x)),
        "zeta" => return applied_fn(name, x, crate::applied::zeta(x)),
        "dilog" => return applied_fn(name, x, crate::applied::dilog(x)),
        "harmonic" => {
            if x.fract() != 0.0 || x < 0.0 || x > 10_000_000.0 {
                return Err(CalcError::Domain(
                    "harmonic needs an integer n in [0, 10000000]".into(),
                ));
            }
            // Euler-Maclaurin past n = 1000: the library's
            // direct sum loops 10^7 powf calls for
            // harmonic(10000000), a CPU lever in a single
            // expression, and accumulates more rounding error
            // than the asymptotic series (error < 1e-24 at
            // n = 1000, shrinking as n^-8).
            let n = x;
            let value = if n <= 1000.0 {
                (1..=(n as u64)).rev().map(|k| 1.0 / k as f64).sum()
            } else {
                let inv = 1.0 / n;
                let inv2 = inv * inv;
                n.ln() + std::f64::consts::EULER_GAMMA + 0.5 * inv
                    - inv2 * (1.0 / 12.0 - inv2 * (1.0 / 120.0 - inv2 / 252.0))
            };
            return applied_fn(name, x, Some(value));
        }
        // Leap-19 special functions: the library returns None
        // outside each documented domain (Airy series |x| <= 12,
        // Fresnel |x| <= 20, elliptic parameter m in [0, 1)),
        // which is a typed domain error here, never an
        // extrapolated value.
        "airyai" => return applied_fn(name, x, crate::leap19::airy_ai(x)),
        "airybi" => return applied_fn(name, x, crate::leap19::airy_bi(x)),
        "airyaiprime" => return applied_fn(name, x, crate::leap19::airy_ai_prime(x)),
        "airybiprime" => return applied_fn(name, x, crate::leap19::airy_bi_prime(x)),
        "fresnelc" => return applied_fn(name, x, crate::leap19::fresnel_c(x)),
        "fresnels" => return applied_fn(name, x, crate::leap19::fresnel_s(x)),
        "expinte1" => return applied_fn(name, x, crate::leap19::expint_e1(x)),
        "si" => return applied_fn(name, x, crate::leap19::sine_integral(x)),
        "ci" => return applied_fn(name, x, crate::leap19::cosine_integral(x)),
        "dawson" => return applied_fn(name, x, crate::leap19::dawson_integral(x)),
        "eta" => return applied_fn(name, x, crate::leap19::dirichlet_eta(x)),
        "ellipk" => return applied_fn(name, x, crate::leap19::elliptic_k(x)),
        "ellipe" => return applied_fn(name, x, crate::leap19::elliptic_e(x)),
        "deg" => x * (180.0 / std::f64::consts::PI),
        "rad" => x * (std::f64::consts::PI / 180.0),
        _ => return Err(CalcError::UnknownName(name.to_string())),
    };
    if v.is_nan() {
        Err(CalcError::Domain(format!(
            "{name}({x}) is not a real number"
        )))
    } else if v.is_infinite() {
        Err(CalcError::Overflow)
    } else {
        Ok(v)
    }
}

/// Integer-valued argument for gcd/lcm/ncr/npr, bounded to the
/// exactly-representable f64 integer range so the i64 maths
/// below is exact, never a rounded approximation.
fn int_arg(name: &str, v: f64) -> Result<i64, CalcError> {
    if v.fract() != 0.0 || v.abs() > 9_007_199_254_740_992.0 {
        return Err(CalcError::Domain(format!("{name} needs integer arguments")));
    }
    Ok(v as i64)
}

fn gcd2(mut a: i128, mut b: i128) -> i128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// Minimal exact unsigned big integer (little-endian limbs),
/// just enough to evaluate factorials and combinatorics
/// exactly and round once to f64. Sequential f64
/// multiplication rounds at every step, landing ulps away
/// from the correctly rounded integer (`25!`, `C(60,30)`).
struct BigUint {
    limbs: Vec<u64>,
}

impl BigUint {
    fn one() -> Self {
        BigUint { limbs: vec![1] }
    }

    fn mul_u64(&mut self, m: u64) {
        let mut carry: u128 = 0;
        for limb in &mut self.limbs {
            let total = *limb as u128 * m as u128 + carry;
            *limb = total as u64;
            carry = total >> 64;
        }
        while carry != 0 {
            self.limbs.push(carry as u64);
            carry >>= 64;
        }
    }

    /// Divide in place by a small divisor, returning the
    /// remainder (zero for the exact divisions in `choose`).
    fn div_u64(&mut self, d: u64) -> u64 {
        let mut rem: u128 = 0;
        for limb in self.limbs.iter_mut().rev() {
            let cur = (rem << 64) | *limb as u128;
            *limb = (cur / d as u128) as u64;
            rem = cur % d as u128;
        }
        while self.limbs.len() > 1 && *self.limbs.last().unwrap() == 0 {
            self.limbs.pop();
        }
        rem as u64
    }

    /// Correctly rounded f64 nearest to this integer
    /// (round-to-nearest, ties to even); infinity past the
    /// finite range, which callers report as Overflow.
    fn to_f64(&self) -> f64 {
        if self.limbs.iter().all(|l| *l == 0) {
            return 0.0;
        }
        let top_limb = self.limbs.len() - 1;
        let top = top_limb * 64 + (63 - self.limbs[top_limb].leading_zeros() as usize);
        if top < 52 {
            // Fits in one limb and is exactly representable
            // after shifting the mantissa into place below.
            let kept = self.limbs[0] << (52 - top);
            let exp_field = (top as u64 + 1023) << 52;
            return f64::from_bits(exp_field | (kept & ((1u64 << 52) - 1)));
        }
        // Keep the top 53 bits, rounding on the remainder.
        let shift = top - 52;
        let word = shift / 64;
        let bit = shift % 64;
        let mut kept = self.limbs[word] >> bit;
        if bit != 0 && word + 1 < self.limbs.len() {
            kept |= self.limbs[word + 1] << (64 - bit);
        }
        kept &= (1u64 << 53) - 1;
        let mut exponent = top as i64;
        if shift > 0 {
            let half_word = (shift - 1) / 64;
            let half_bit = (shift - 1) % 64;
            let half_set = self.limbs[half_word] >> half_bit & 1 == 1;
            let below_set = self.limbs[..half_word].iter().any(|l| *l != 0)
                || (half_bit > 0 && self.limbs[half_word] & ((1u64 << half_bit) - 1) != 0);
            if half_set && (below_set || kept & 1 == 1) {
                kept += 1;
                if kept >> 53 != 0 {
                    kept >>= 1;
                    exponent += 1;
                }
            }
        }
        if exponent > 1023 {
            return f64::INFINITY;
        }
        let exp_field = ((exponent + 1023) as u64) << 52;
        f64::from_bits(exp_field | (kept & ((1u64 << 52) - 1)))
    }
}

/// Combinations/permutations, evaluated as an exact integer
/// (multiplicative formula with the division interleaved, so
/// every partial value is itself an integer no larger than
/// the result) and rounded once to f64. A result past the
/// finite f64 range is Overflow, not infinity.
fn choose(name: &str, n: i64, r: i64, permute: bool) -> Result<f64, CalcError> {
    if n < 0 {
        return Err(CalcError::Domain(format!("{name} needs a non-negative n")));
    }
    // Standard combinatorial convention: choosing more than n
    // (or a negative count) ways is zero, not an error.
    if r < 0 || r > n {
        return Ok(0.0);
    }
    let terms = if permute { r } else { r.min(n - r) };
    if terms > 1_000_000 {
        return Err(CalcError::Overflow);
    }
    if terms <= 4096 {
        // Estimate the magnitude first so a clearly
        // out-of-range result refuses without building a
        // huge integer; near the boundary the exact integer
        // (at most ~1025 bits when the estimate is in range)
        // decides. The estimate only gates the route, never
        // the value.
        let ln_result: f64 = (1..=terms)
            .map(|i| {
                let numerator = (n - terms + i) as f64;
                if permute {
                    numerator.ln()
                } else {
                    numerator.ln() - (i as f64).ln()
                }
            })
            .sum();
        if ln_result > 711.0 {
            return Err(CalcError::Overflow);
        }
        let mut acc = BigUint::one();
        for i in 1..=terms {
            acc.mul_u64((n - terms + i) as u64);
            if !permute {
                let rem = acc.div_u64(i as u64);
                debug_assert_eq!(rem, 0, "partial combination is an integer");
            }
        }
        let value = acc.to_f64();
        if value.is_finite() {
            return Ok(value);
        }
        return Err(CalcError::Overflow);
    }
    // More terms than the exact route takes: every finite
    // result has far fewer terms than this (a finite npr has
    // at most 170 factors, a finite ncr at most ~515), so
    // this f64 loop only ever runs into Overflow, and does
    // so within a few hundred steps because the partial
    // values grow monotonically.
    let mut acc = 1.0f64;
    for i in 1..=terms {
        let numerator = n - terms + i;
        acc *= numerator as f64;
        if !permute {
            acc /= i as f64;
        }
        if !acc.is_finite() {
            return Err(CalcError::Overflow);
        }
    }
    Ok(acc)
}

/// Correctly-rounded exact sum of finite values.
///
/// A fixed-point accumulator in units of the smallest
/// subnormal (2^-1074) holds every f64 exactly: 36 limbs of
/// two's-complement cover the full exponent range plus carry
/// headroom for the 64-argument cap. The previous
/// Neumaier-with-halving scheme lost subnormal terms whenever
/// an intermediate overflow forced a halving pass
/// (`sum(1.7e308, 5e-324, 1.7e308, -1.7e308, -1.7e308)` came
/// back 0 instead of 5e-324), and a naive sum loses small
/// terms to cancellation (`sum(1e308, -1e308, 1)`).
/// Overflow past the finite range returns infinity, which
/// callers turn into a typed Overflow; underflow rounds to
/// the nearest subnormal (ties to even), like hardware.
fn exact_sum(values: &[f64]) -> f64 {
    const LIMBS: usize = 36;
    let mut acc = [0u64; LIMBS];
    // IEEE signed zero: (-0) + (-0) is -0.
    if !values.is_empty() && values.iter().all(|v| *v == 0.0 && v.is_sign_negative()) {
        return -0.0;
    }
    for &v in values {
        if v == 0.0 {
            continue;
        }
        debug_assert!(v.is_finite());
        let bits = v.to_bits();
        let negative = bits >> 63 != 0;
        let exp_field = ((bits >> 52) & 0x7ff) as usize;
        let frac = bits & ((1u64 << 52) - 1);
        // Mantissa and shift in units of 2^-1074: normals are
        // (2^52 + frac) * 2^(exp_field - 1), subnormals are
        // frac * 2^0.
        let (mantissa, shift) = if exp_field == 0 {
            (frac, 0usize)
        } else {
            (frac | (1u64 << 52), exp_field - 1)
        };
        let word = shift / 64;
        let bit = shift % 64;
        // Add (or subtract, for negative values) the shifted
        // mantissa with carry/borrow propagation.
        let lo = mantissa << bit;
        let hi = if bit == 0 { 0 } else { mantissa >> (64 - bit) };
        let mut carry = 0u128;
        for (i, limb) in acc.iter_mut().enumerate().skip(word) {
            let addend = match i - word {
                0 => lo,
                1 => hi,
                _ => 0,
            };
            if negative {
                let sub = addend as u128 + carry;
                let cur = *limb as u128;
                *limb = cur.wrapping_sub(sub) as u64;
                carry = u128::from(cur < sub);
            } else {
                let total = *limb as u128 + addend as u128 + carry;
                *limb = total as u64;
                carry = total >> 64;
            }
            if i - word >= 2 && carry == 0 {
                break;
            }
        }
    }
    // Sign from the top limb; work with the magnitude.
    let negative = acc[LIMBS - 1] >> 63 != 0;
    if negative {
        let mut carry = 1u128;
        for limb in acc.iter_mut() {
            let total = (!*limb) as u128 + carry;
            *limb = total as u64;
            carry = total >> 64;
        }
    }
    let sign_bit = if negative { 1u64 << 63 } else { 0 };
    // Highest set bit of the magnitude.
    let mut top: Option<usize> = None;
    for (i, limb) in acc.iter().enumerate().rev() {
        if *limb != 0 {
            top = Some(i * 64 + (63 - limb.leading_zeros() as usize));
            break;
        }
    }
    let Some(top) = top else {
        return 0.0;
    };
    if top < 52 {
        // Exact subnormal (magnitude is already in units of
        // the smallest subnormal).
        return f64::from_bits(sign_bit | acc[0]);
    }
    // Normal range: keep the top 53 bits, round to nearest,
    // ties to even, using the dropped remainder.
    let shift = top - 52;
    let word = shift / 64;
    let bit = shift % 64;
    let mut kept = acc[word] >> bit;
    if bit != 0 && word + 1 < LIMBS {
        kept |= acc[word + 1] << (64 - bit);
    }
    // Remainder comparison against the halfway point.
    let mut cmp_half = core::cmp::Ordering::Less;
    if shift > 0 {
        let half_word = (shift - 1) / 64;
        let half_bit = (shift - 1) % 64;
        let half_set = acc[half_word] >> half_bit & 1 == 1;
        let below_set = acc[..half_word].iter().any(|l| *l != 0)
            || (half_bit > 0 && acc[half_word] & ((1u64 << half_bit) - 1) != 0);
        cmp_half = match (half_set, below_set) {
            (false, _) => core::cmp::Ordering::Less,
            (true, true) => core::cmp::Ordering::Greater,
            (true, false) => core::cmp::Ordering::Equal,
        };
    }
    let mut exponent = top as i64 - 1074;
    if cmp_half == core::cmp::Ordering::Greater
        || (cmp_half == core::cmp::Ordering::Equal && kept & 1 == 1)
    {
        kept += 1;
        if kept >> 53 != 0 {
            kept >>= 1;
            exponent += 1;
        }
    }
    if exponent > 1023 {
        return if negative {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        };
    }
    debug_assert!(exponent >= -1022);
    let exp_field = (exponent + 1023) as u64;
    f64::from_bits(sign_bit | (exp_field << 52) | (kept & ((1u64 << 52) - 1)))
}

/// `v * 2^k` for any k in the f64 exponent range, computed in
/// chunks so the scale factor itself never over/underflows.
/// Exact unless the result overflows to infinity or underflows
/// into the subnormals, where it rounds like hardware.
fn scalbn(v: f64, k: i32) -> f64 {
    let mut out = v;
    let mut rest = k;
    while rest != 0 {
        let step = rest.clamp(-1000, 1000);
        out *= f64::from_bits(((1023 + step) as u64) << 52);
        rest -= step;
        if out == 0.0 || !out.is_finite() {
            break;
        }
    }
    out
}

/// Decompose a finite non-zero value into `(mantissa, exp)`
/// with `v = mantissa * 2^exp` and mantissa in [1, 2).
fn frexp(v: f64) -> (f64, i32) {
    debug_assert!(v.is_finite() && v != 0.0);
    let bits = v.to_bits();
    let exp_field = ((bits >> 52) & 0x7ff) as i32;
    if exp_field == 0 {
        // Subnormal: scale into the normal range first (exact
        // for every subnormal), then decompose.
        let (m, e) = frexp(v * f64::from_bits(1087u64 << 52));
        return (m, e - 64);
    }
    let mantissa = f64::from_bits((bits & !(0x7ffu64 << 52)) | (1023u64 << 52));
    (mantissa, exp_field - 1023)
}

/// Snap an approximate nth root to an exact integer root
/// when one exists: `nthroot(27, 3)` routed through
/// `powf(27, 1/3)` lands an ulp off 3. Only a candidate
/// that reproduces `x` exactly under `pow_value` is used.
fn exact_root(approx: f64, x: f64, n: f64) -> f64 {
    let candidate = approx.round();
    if candidate != 0.0
        && candidate.is_finite()
        && (candidate - approx).abs() <= approx.abs() * 1e-12
        && pow_value(candidate, n) == x
    {
        candidate
    } else {
        approx
    }
}

fn apply_multi_function(name: &str, args: &[f64], mode: AngleMode) -> Result<f64, CalcError> {
    let two = |name: &str| -> Result<(f64, f64), CalcError> {
        match args {
            [a, b] => Ok((*a, *b)),
            _ => Err(CalcError::WrongArity(format!(
                "{name} takes exactly 2 arguments, got {}",
                args.len()
            ))),
        }
    };
    let v = match name {
        "min" => args.iter().copied().fold(f64::INFINITY, f64::min),
        "max" => args.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        "hypot" => {
            if args.len() < 2 {
                return Err(CalcError::WrongArity(
                    "hypot takes at least 2 arguments".into(),
                ));
            }
            // f64::hypot is overflow-safe pairwise.
            args.iter().copied().fold(0.0, f64::hypot)
        }
        "gcd" | "lcm" => {
            if args.len() < 2 {
                return Err(CalcError::WrongArity(format!(
                    "{name} takes at least 2 arguments"
                )));
            }
            let mut acc: i128 = if name == "gcd" { 0 } else { 1 };
            for &a in args {
                let arg = int_arg(name, a)?;
                // gcd/lcm arguments are bounded to the i32
                // range (the result may still grow past it,
                // up to the exact-integer limit below);
                // larger arguments are Overflow, not a
                // silently widened computation.
                if !(i64::from(i32::MIN)..=i64::from(i32::MAX)).contains(&arg) {
                    return Err(CalcError::Overflow);
                }
                let v = i128::from(arg.unsigned_abs());
                acc = if name == "gcd" {
                    gcd2(acc, v)
                } else if acc == 0 || v == 0 {
                    0
                } else {
                    // Divide before multiplying; refuse results
                    // past the exact-integer range instead of
                    // returning a rounded value as if exact.
                    (acc / gcd2(acc, v))
                        .checked_mul(v)
                        .filter(|r| *r <= 9_007_199_254_740_992)
                        .ok_or(CalcError::Overflow)?
                };
            }
            acc as f64
        }
        "ncr" | "npr" => {
            let (n, r) = two(name)?;
            return choose(name, int_arg(name, n)?, int_arg(name, r)?, name == "npr");
        }
        "atan2" => {
            let (y, x) = two(name)?;
            if y == 0.0 && x == 0.0 {
                return Err(CalcError::Domain("atan2(0, 0) is undefined".into()));
            }
            mode.from_rad(y.atan2(x))
        }
        "logb" => {
            let (x, base) = two(name)?;
            if x <= 0.0 || base <= 0.0 || base == 1.0 {
                return Err(CalcError::Domain(
                    "logb needs x > 0 and a base > 0 other than 1".into(),
                ));
            }
            let ratio = if base == 2.0 {
                x.log2()
            } else if base == 10.0 {
                x.log10()
            } else if base == std::f64::consts::E {
                x.ln()
            } else {
                x.ln() / base.ln()
            };
            // Exact powers come back exact: ln(8)/ln(2) and
            // ln(1000)/ln(10) land an ulp off 3, although 3
            // is the answer the user typed the question for.
            // Only a candidate that reproduces x exactly
            // under pow is snapped to.
            let candidate = ratio.round();
            if candidate.abs() <= 10_000.0 && pow_value(base, candidate) == x {
                candidate
            } else {
                ratio
            }
        }
        "nthroot" => {
            let (x, n) = two(name)?;
            if n == 0.0 {
                return Err(CalcError::Domain("nthroot needs a non-zero index".into()));
            }
            if x == 0.0 {
                // nthroot(0, negative) is undefined (a domain
                // error), not merely out of range.
                if n < 0.0 {
                    return Err(CalcError::Domain(
                        "nthroot of zero needs a positive index".into(),
                    ));
                }
                0.0
            } else if n == 1.0 {
                x
            } else if n == -1.0 {
                1.0 / x
            } else if x < 0.0 {
                // Real only for odd integer indices.
                if n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_992.0 && (n as i64) % 2 != 0 {
                    if n == 3.0 {
                        exact_root(x.cbrt(), x, n)
                    } else {
                        exact_root(-((-x).powf(1.0 / n)), x, n)
                    }
                } else {
                    return Err(CalcError::Domain(
                        "nthroot of a negative number needs an odd integer index".into(),
                    ));
                }
            } else if n == 2.0 {
                exact_root(x.sqrt(), x, n)
            } else if n == -2.0 {
                1.0 / x.sqrt()
            } else if n == 3.0 {
                exact_root(x.cbrt(), x, n)
            } else {
                exact_root(x.powf(1.0 / n), x, n)
            }
        }
        "pow" => {
            let (base, exp) = two(name)?;
            let v = pow_value(base, exp);
            if v.is_nan() {
                return Err(CalcError::Domain(format!(
                    "{base} raised to {exp} is not a real number"
                )));
            }
            v
        }
        "sum" | "mean" | "avg" => {
            // Exact summation: cancelling huge terms do not
            // swallow small ones (sum(1e308,-1e308,1) is 1),
            // subnormal terms survive (mean(5e-324,5e-324) is
            // 5e-324, not 0 from dividing first), and the mean
            // only divides first when the exact sum itself
            // overflows (mean(1e308,1e308) is 1e308).
            let total = exact_sum(args);
            if name == "sum" {
                total
            } else if total.is_finite() {
                total / args.len() as f64
            } else {
                let n = args.len() as f64;
                exact_sum(&args.iter().map(|a| a / n).collect::<Vec<_>>())
            }
        }
        "product" => {
            if args.contains(&0.0) {
                // Signed zero: product(-0, 5) is -0.
                let negatives = args.iter().filter(|a| a.is_sign_negative()).count();
                if negatives % 2 == 1 {
                    -0.0
                } else {
                    0.0
                }
            } else {
                // Mantissa/exponent accumulation: intermediate
                // overflow/underflow that cancels back into
                // range (product(1e308,10,1e-308) = 10) is
                // computed, and exact products stay exact —
                // the old log/exp route returned
                // product(2,3) = 6.000000000000001 and was off
                // by ~1e5 on product(123456789,987654321).
                let mut sign = 1.0f64;
                let mut mantissa = 1.0f64;
                let mut exponent: i32 = 0;
                for &a in args {
                    if a < 0.0 {
                        sign = -sign;
                    }
                    let (m, e) = frexp(a.abs());
                    mantissa *= m;
                    exponent += e;
                    if mantissa >= 2.0 {
                        // Renormalise; mantissa < 4 here, so one
                        // halving (exact) restores [1, 2).
                        mantissa /= 2.0;
                        exponent += 1;
                    }
                }
                sign * scalbn(mantissa, exponent)
            }
        }
        "median" => {
            let mut sorted = args.to_vec();
            // total_cmp, not partial_cmp().unwrap(): args are
            // finite by the engine invariant, but a sort must
            // never be a panic site if that ever changes.
            sorted.sort_by(|a, b| a.total_cmp(b));
            let mid = sorted.len() / 2;
            if sorted.len() % 2 == 1 {
                sorted[mid]
            } else {
                // Add first when it cannot overflow (halving
                // first erases subnormals:
                // median(5e-324,5e-324) was 0); halve first
                // only for same-sign huge pairs
                // (median(1e308,1e308) must not overflow).
                let (lo, hi) = (sorted[mid - 1], sorted[mid]);
                let total = lo + hi;
                if total.is_finite() {
                    total / 2.0
                } else {
                    lo / 2.0 + hi / 2.0
                }
            }
        }
        "clamp" => match args {
            [x, lo, hi] => {
                if lo > hi {
                    return Err(CalcError::Domain(
                        "clamp needs lower bound <= upper bound".into(),
                    ));
                }
                x.clamp(*lo, *hi)
            }
            _ => {
                return Err(CalcError::WrongArity(format!(
                    "clamp takes exactly 3 arguments, got {}",
                    args.len()
                )))
            }
        },
        "mod" | "rem" => {
            let (a, b) = two(name)?;
            if b == 0.0 {
                return Err(CalcError::DivideByZero);
            }
            // mod: floored (sign of divisor), agreeing with
            // the `mod` keyword and binary `%`; rem:
            // truncated (sign of dividend).
            if name == "mod" {
                floored_mod(a, b)
            } else {
                a % b
            }
        }
        "powmod" => match args {
            [base, exp, modulus] => return powmod(*base, *exp, *modulus),
            _ => {
                return Err(CalcError::WrongArity(format!(
                    "powmod takes exactly 3 arguments, got {}",
                    args.len()
                )))
            }
        },
        "modinv" => {
            let (a, modulus) = two(name)?;
            return modinv(a, modulus);
        }
        "beta" => {
            let (a, b) = two(name)?;
            if !(a > 0.0 && b > 0.0) {
                return Err(CalcError::Domain("beta needs positive arguments".into()));
            }
            // In-domain but unrepresentable (beta(5e-324,1)
            // is ~2e323) is Overflow, not a domain error.
            return match crate::applied::beta_function(a, b) {
                Some(v) if v.is_finite() => Ok(v),
                _ => Err(CalcError::Overflow),
            };
        }
        "gammainc" => {
            let (a, x) = two(name)?;
            if !(a > 0.0 && x >= 0.0) {
                return Err(CalcError::Domain("gammainc needs a > 0 and x >= 0".into()));
            }
            return crate::applied::regularized_gamma_p(a, x)
                .filter(|v| v.is_finite())
                .ok_or_else(|| CalcError::Domain("gammainc is undefined there".into()));
        }
        "ibeta" => match args {
            [x, a, b] => {
                if !(0.0..=1.0).contains(x) || !(*a > 0.0 && *b > 0.0) {
                    return Err(CalcError::Domain(
                        "ibeta needs x in [0, 1] and a, b > 0".into(),
                    ));
                }
                return crate::applied::regularized_incomplete_beta(*x, *a, *b)
                    .filter(|v| v.is_finite())
                    .ok_or_else(|| CalcError::Domain("ibeta is undefined there".into()));
            }
            _ => {
                return Err(CalcError::WrongArity(format!(
                    "ibeta takes exactly 3 arguments, got {}",
                    args.len()
                )))
            }
        },
        "roundto" => {
            let (x, places) = two(name)?;
            if places.fract() != 0.0 || !(-15.0..=15.0).contains(&places) {
                return Err(CalcError::Domain(
                    "roundto needs integer places in [-15, 15]".into(),
                ));
            }
            let factor = 10f64.powi(places as i32);
            let scaled = x * factor;
            if !scaled.is_finite() {
                // |x| is so large that its ulp dwarfs the
                // rounding quantum: rounding to 15 decimal
                // places of 1e308 is the identity, not
                // Overflow through x * 1e15.
                x
            } else {
                let rounded = scaled.round() / factor;
                // Rounding up at the very top of the range can
                // spill past MAX; the nearest representable
                // value to the rounded result is x itself.
                if rounded.is_finite() {
                    rounded
                } else {
                    x
                }
            }
        }
        "pctchange" => {
            let (old, new) = two(name)?;
            if old == 0.0 {
                return Err(CalcError::Domain("pctchange from zero is undefined".into()));
            }
            let diff = new - old;
            if diff.is_finite() {
                // Direct difference first: a 1-ulp change at
                // 1e16 stays visible (dividing first would
                // cancel it away).
                diff / old.abs() * 100.0
            } else {
                // Opposite-signed extremes: the difference
                // overflows although the percentage is small
                // (pctchange(1e308, -1e308) is -200). Divide
                // first only here, where the two terms add
                // in magnitude instead of cancelling:
                // (new - old)/|old| = new/|old| - sign(old).
                (new / old.abs() - old.signum()) * 100.0
            }
        }
        "lerp" => match args {
            // Equal endpoints interpolate to themselves for
            // any t (lerp(5,5,1e308) was inf - inf = NaN);
            // exact endpoints stay exact.
            [a, b, t] if a == b || *t == 0.0 => *a,
            [_, b, t] if *t == 1.0 => *b,
            [a, b, t] => {
                // ScaledFloat: a*(1-t) + b*t overflowed in
                // the cancelling terms (lerp(1,2,1e308) was
                // -1e308 + inf = Overflow for a value that
                // rounds to 1e308).
                let v = crate::numeric::ScaledFloat::from_f64(*a)
                    .mul(crate::numeric::ScaledFloat::from_f64(1.0 - t))
                    .add(
                        crate::numeric::ScaledFloat::from_f64(*b)
                            .mul(crate::numeric::ScaledFloat::from_f64(*t)),
                    );
                v.to_f64().unwrap_or(if v.is_negative() {
                    f64::NEG_INFINITY
                } else {
                    f64::INFINITY
                })
            }
            _ => {
                return Err(CalcError::WrongArity(format!(
                    "lerp takes exactly 3 arguments, got {}",
                    args.len()
                )))
            }
        },
        "variance" | "var" | "stdev" | "sd" => {
            // Population variance/sd. Scale by a power of two
            // (exact) based on the largest magnitude *before*
            // forming deviations: the old deviation-based
            // scale itself overflowed for three huge values
            // (stdev(1.7e308,-1.7e308,1.7e308): the deviation
            // of the negative value from the mean is -inf, so
            // the scale was inf and the result NaN, although
            // the true stdev ~1.6e308 is finite).
            let max_abs = args.iter().map(|a| a.abs()).fold(0.0f64, f64::max);
            if max_abs == 0.0 {
                0.0
            } else {
                let (_, scale_exp) = frexp(max_abs);
                let scaled: Vec<f64> = args.iter().map(|a| scalbn(*a, -scale_exp)).collect();
                let n = args.len() as f64;
                // Pivot on an actual input before forming the
                // mean: the rounded mean can differ by 1 ulp
                // from every identical input, and squaring
                // that ulp at huge exponent fabricated
                // dispersion (variance of five copies of
                // f64::MAX read Overflow, stdev ~2e292).
                // Deviations from the pivot are exact for
                // identical/adjacent values.
                let pivot = scaled[0];
                let deviations: Vec<f64> = scaled.iter().map(|a| a - pivot).collect();
                let mean_dev = exact_sum(&deviations) / n;
                let scaled_var = exact_sum(
                    &deviations
                        .iter()
                        .map(|d| (d - mean_dev).powi(2))
                        .collect::<Vec<_>>(),
                ) / n;
                if name == "stdev" || name == "sd" {
                    scalbn(scaled_var.sqrt(), scale_exp)
                } else {
                    // Chunked rescale: scale_exp * 2 can pass
                    // the exponent range while the variance
                    // itself is still finite.
                    scalbn(scaled_var, scale_exp.saturating_mul(2))
                }
            }
        }
        "mode" => {
            let modes = crate::applied::mode_values(args)
                .ok_or_else(|| CalcError::Domain("mode needs values".into()))?;
            // Never index blindly: an empty mode list is a
            // domain error, not a panic.
            *modes
                .first()
                .ok_or_else(|| CalcError::Domain("mode needs values".into()))?
        }
        "range" => {
            let lo = args.iter().copied().fold(f64::INFINITY, f64::min);
            let hi = args.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            hi - lo
        }
        "geomean" => {
            if args.iter().any(|a| *a < 0.0) {
                return Err(CalcError::Domain(
                    "geomean needs non-negative values".into(),
                ));
            }
            if args.contains(&0.0) {
                0.0
            } else {
                // Mantissa/exponent route: exact for powers of
                // two (geomean(2,8) is 4) and subnormals
                // survive (geomean(5e-324,5e-324) is 5e-324,
                // where exp(mean(ln)) underflows to 0).
                let mut mantissa_prod = 1.0f64;
                let mut exponent_sum: i64 = 0;
                for &a in args {
                    let (m, e) = frexp(a);
                    mantissa_prod *= m;
                    exponent_sum += e as i64;
                }
                let n = args.len() as i64;
                let root = mantissa_prod.powf(1.0 / n as f64);
                let q = exponent_sum.div_euclid(n);
                let r = exponent_sum.rem_euclid(n);
                scalbn(root * (2.0f64).powf(r as f64 / n as f64), q as i32)
            }
        }
        "harmmean" => {
            if args.contains(&0.0) {
                return Err(CalcError::Domain(
                    "harmmean is undefined when a value is zero".into(),
                ));
            }
            // Scale reciprocals by the smallest-magnitude
            // value: 1/a overflows for subnormal a, turning
            // harmmean(5e-324,5e-324) into n/inf = 0.
            // harmmean = n*s / sum(s/a) with s that value.
            // Neither association is safe in plain f64: when
            // reciprocals nearly cancel at subnormal scale
            // (harmmean(5e-324,-5e-324,1) = 3), n / recip_sum
            // overflows before rescaling by s; but s /
            // recip_sum underflows for harmmean(5e-324,
            // 5e-324). Scaled arithmetic decides overflow
            // only on the true result.
            let s = *args
                .iter()
                .min_by(|a, b| a.abs().total_cmp(&b.abs()))
                .unwrap_or(&1.0);
            let recip_sum = exact_sum(&args.iter().map(|a| s / a).collect::<Vec<_>>());
            if recip_sum == 0.0 {
                return Err(CalcError::Domain(
                    "harmmean is undefined when reciprocals cancel".into(),
                ));
            }
            crate::numeric::ScaledFloat::from_f64(args.len() as f64)
                .mul(crate::numeric::ScaledFloat::from_f64(s))
                .div(crate::numeric::ScaledFloat::from_f64(recip_sum))
                .to_f64()
                .unwrap_or(f64::INFINITY)
        }
        "rms" => {
            let scale = args.iter().map(|a| a.abs()).fold(0.0f64, f64::max);
            if scale == 0.0 {
                0.0
            } else {
                let n = args.len() as f64;
                scale
                    * (exact_sum(&args.iter().map(|a| (a / scale).powi(2)).collect::<Vec<_>>()) / n)
                        .sqrt()
            }
        }
        // Leap-18/19/20 two/three-argument functions. Degree
        // arguments must be exact integers in range: answering
        // legendrep(2.5, x) about a rounded degree would be a
        // fabricated value, so it is a domain error.
        "hurwitzzeta" => {
            let (s_arg, a) = two(name)?;
            match crate::leap19::hurwitz_zeta(s_arg, a) {
                Some(v) => v,
                None => {
                    return Err(CalcError::Domain(
                        "hurwitzzeta needs s in (1, 200] and a in (0, 1e6]".into(),
                    ))
                }
            }
        }
        "legendrep" | "hermite" | "laguerre" => {
            let (n, x) = two(name)?;
            if n.fract() != 0.0 || !(0.0..=500.0).contains(&n) {
                return Err(CalcError::Domain(format!(
                    "{name} needs an integer degree in [0, 500]"
                )));
            }
            let value = match name {
                "legendrep" => crate::leap20::legendre_p(n as usize, x),
                "hermite" => crate::leap20::hermite_physicists(n as usize, x),
                _ => crate::leap20::laguerre_generalized(n as usize, 0.0, x),
            };
            match value {
                Some(v) => v,
                None => return Err(CalcError::Overflow),
            }
        }
        "bvncdf" => match args {
            [h, k, rho] => match crate::leap18::bivariate_normal_cdf(*h, *k, *rho) {
                Some(v) => v,
                None => {
                    return Err(CalcError::Domain(
                        "bvncdf needs finite h, k and |rho| < 1".into(),
                    ))
                }
            },
            _ => {
                return Err(CalcError::WrongArity(format!(
                    "bvncdf takes exactly 3 arguments, got {}",
                    args.len()
                )))
            }
        },
        "kepler" => {
            let (mean, ecc) = two(name)?;
            match crate::leap20::kepler_solve_elliptic(mean, ecc) {
                Some(v) => v,
                None => {
                    return Err(CalcError::Domain(
                        "kepler needs eccentricity in [0, 1)".into(),
                    ))
                }
            }
        }
        _ => return Err(CalcError::UnknownName(name.to_string())),
    };
    if v.is_nan() {
        Err(CalcError::Domain(format!(
            "{name}(...) is not a real number"
        )))
    } else if v.is_infinite() {
        Err(CalcError::Overflow)
    } else {
        Ok(v)
    }
}

/// Largest integer magnitude f64 represents exactly; number
/// theory below refuses anything past it rather than answering
/// about a rounded neighbour of the typed value.
const MAX_EXACT_INT: i64 = 9_007_199_254_740_992;

/// Deterministic Miller-Rabin for the exact-integer range:
/// testing the first twelve prime bases is proven correct far
/// past 2^53 (to ~3.18e23), so this is exact, not probable.
/// Products of two residues fit u128 with room to spare.
fn is_prime_u64(n: u64) -> bool {
    const BASES: [u64; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
    if n < 2 {
        return false;
    }
    for p in BASES {
        if n == p {
            return true;
        }
        if n % p == 0 {
            return false;
        }
    }
    // n - 1 = d * 2^r with d odd.
    let (mut d, mut r) = (n - 1, 0u32);
    while d % 2 == 0 {
        d /= 2;
        r += 1;
    }
    let mulmod = |a: u64, b: u64| ((a as u128 * b as u128) % n as u128) as u64;
    'bases: for a in BASES {
        let mut x = 1u64;
        let (mut base, mut e) = (a % n, d);
        while e > 0 {
            if e & 1 == 1 {
                x = mulmod(x, base);
            }
            base = mulmod(base, base);
            e >>= 1;
        }
        if x == 1 || x == n - 1 {
            continue;
        }
        for _ in 1..r {
            x = mulmod(x, x);
            if x == n - 1 {
                continue 'bases;
            }
        }
        return false;
    }
    true
}

/// `isprime(n)` is 1/0; `nextprime(n)`/`prevprime(n)` are the
/// nearest prime strictly above/below `n`. Arguments must be
/// exact integers; a search that would leave the exact range
/// (or run absurdly long — prime gaps here are under a few
/// hundred) is Overflow, never a rounded answer.
fn prime_function(name: &str, x: f64) -> Result<f64, CalcError> {
    let n = int_arg(name, x)?;
    match name {
        "isprime" => Ok(if n >= 2 && is_prime_u64(n as u64) {
            1.0
        } else {
            0.0
        }),
        "nextprime" => {
            let mut cand = n.saturating_add(1).max(2);
            if cand > 2 && cand % 2 == 0 {
                cand += 1;
            }
            for _ in 0..1_000_000 {
                if cand > MAX_EXACT_INT {
                    return Err(CalcError::Overflow);
                }
                if is_prime_u64(cand as u64) {
                    return Ok(cand as f64);
                }
                cand += if cand == 2 { 1 } else { 2 };
            }
            Err(CalcError::Overflow)
        }
        _ => {
            // prevprime
            if n <= 2 {
                return Err(CalcError::Domain(
                    "prevprime needs a value above 2 (no prime below it)".into(),
                ));
            }
            let mut cand = n - 1;
            if cand > 2 && cand % 2 == 0 {
                cand -= 1;
            }
            loop {
                if is_prime_u64(cand as u64) {
                    return Ok(cand as f64);
                }
                cand -= if cand == 3 { 1 } else { 2 };
            }
        }
    }
}

/// `powmod(base, exp, modulus)`: exact modular exponentiation
/// by squaring (the naive `base^exp mod modulus` overflows f64
/// long before the result does). Exponent must be a
/// non-negative exact integer, modulus positive; a negative
/// base is reduced into range first.
fn powmod(base: f64, exp: f64, modulus: f64) -> Result<f64, CalcError> {
    let base = int_arg("powmod", base)?;
    let exp = int_arg("powmod", exp)?;
    let modulus = int_arg("powmod", modulus)?;
    if exp < 0 {
        return Err(CalcError::Domain(
            "powmod needs a non-negative exponent".into(),
        ));
    }
    if modulus <= 0 {
        return Err(CalcError::Domain("powmod needs a positive modulus".into()));
    }
    let m = modulus as u128;
    let mut result: u128 = 1 % m;
    let mut b = base.rem_euclid(modulus) as u128;
    let mut e = exp as u64;
    while e > 0 {
        if e & 1 == 1 {
            result = result * b % m;
        }
        b = b * b % m;
        e >>= 1;
    }
    Ok(result as f64)
}

/// `modinv(a, modulus)`: the inverse of `a` modulo `modulus`
/// in `[0, modulus)`, by the extended Euclidean algorithm in
/// i128 so no intermediate rounds. No inverse exists when
/// gcd(a, modulus) != 1 — that is a domain error, not a guess.
/// Modulus 1 makes every residue 0, so the inverse is 0.
fn modinv(a: f64, modulus: f64) -> Result<f64, CalcError> {
    let a = int_arg("modinv", a)?;
    let modulus = int_arg("modinv", modulus)?;
    if modulus <= 0 {
        return Err(CalcError::Domain("modinv needs a positive modulus".into()));
    }
    if modulus == 1 {
        return Ok(0.0);
    }
    let (mut old_r, mut r) = (a.rem_euclid(modulus) as i128, modulus as i128);
    let (mut old_s, mut s) = (1i128, 0i128);
    while r != 0 {
        let q = old_r / r;
        (old_r, r) = (r, old_r - q * r);
        (old_s, s) = (s, old_s - q * s);
    }
    if old_r != 1 {
        return Err(CalcError::Domain(format!(
            "{a} has no inverse modulo {modulus} (not coprime)"
        )));
    }
    Ok(old_s.rem_euclid(modulus as i128) as f64)
}

/// Trial-division primes for the front of factorisation; past
/// these, Miller-Rabin + Pollard rho take over.
const SMALL_PRIMES: [u64; 25] = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
];

fn mulmod_u64(a: u64, b: u64, m: u64) -> u64 {
    ((a as u128 * b as u128) % m as u128) as u64
}

fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// One Pollard-rho (Brent) factor of composite `n`, or `None`
/// if the bounded search gave up (the caller then refuses
/// honestly instead of looping forever). Polynomial constants
/// are tried deterministically (c = 1, 2, ...), so results are
/// reproducible run to run — no RNG state in the engine.
fn pollard_rho(n: u64) -> Option<u64> {
    if n % 2 == 0 {
        return Some(2);
    }
    for c in 1..=64u64 {
        // u128 addition: mulmod can return n-1, and n can be
        // within c of u64::MAX for semiprimes near 2^64, where
        // `mulmod + c` overflows u64 (panic in debug, wrap to
        // a wrong polynomial in release).
        let f = |v: u64| ((mulmod_u64(v, v, n) as u128 + c as u128) % n as u128) as u64;
        let (mut y, mut r, mut q) = (2u64, 1u64, 1u64);
        let (mut x, mut ys) = (0u64, 0u64);
        let mut g = 1u64;
        // Brent cycle search; expected O(n^1/4) steps, capped
        // far past that for the exact-integer range.
        let mut steps = 0u64;
        while g == 1 && steps < 4_000_000 {
            x = y;
            for _ in 0..r {
                y = f(y);
            }
            let mut k = 0u64;
            while k < r && g == 1 {
                ys = y;
                for _ in 0..128.min(r - k) {
                    y = f(y);
                    q = mulmod_u64(q, x.abs_diff(y), n);
                    steps += 1;
                }
                g = gcd_u64(q, n);
                k += 128;
            }
            r = r.saturating_mul(2);
        }
        if g == n {
            // Batch collapsed to n; rewalk singly from ys.
            g = 1;
            let mut guard = 0u64;
            while g == 1 && guard < 4_000_000 {
                ys = f(ys);
                g = gcd_u64(x.abs_diff(ys), n);
                guard += 1;
            }
        }
        if g > 1 && g < n {
            return Some(g);
        }
    }
    None
}

fn factor_rec(n: u64, out: &mut Vec<u64>) -> Option<()> {
    if n == 1 {
        return Some(());
    }
    if is_prime_u64(n) {
        out.push(n);
        return Some(());
    }
    let d = pollard_rho(n)?;
    factor_rec(d, out)?;
    factor_rec(n / d, out)
}

/// Prime factorisation of `n` as sorted `(prime, exponent)`
/// pairs. `None` for `n < 2` (0 and 1 have no prime factors;
/// callers that need a convention state it themselves) or if
/// the bounded Pollard-rho search ever gave up — within the
/// exact-integer range that is not expected, and refusing is
/// honest where a partial factorisation would be a lie.
pub fn prime_factorization(n: u64) -> Option<Vec<(u64, u32)>> {
    if n < 2 {
        return None;
    }
    let mut rest = n;
    let mut flat: Vec<u64> = Vec::new();
    for p in SMALL_PRIMES {
        while rest % p == 0 {
            flat.push(p);
            rest /= p;
        }
        if rest == 1 {
            break;
        }
    }
    if rest > 1 {
        factor_rec(rest, &mut flat)?;
    }
    flat.sort_unstable();
    let mut out: Vec<(u64, u32)> = Vec::new();
    for p in flat {
        match out.last_mut() {
            Some((q, e)) if *q == p => *e += 1,
            _ => out.push((p, 1)),
        }
    }
    Some(out)
}

/// Largest argument `primepi` accepts. Lehmer counting at
/// this cap takes well under a second in release builds (a
/// few seconds in debug); past it the honest answer is
/// Overflow, not a frozen window.
pub const MAX_PRIMEPI_N: i64 = 1_000_000_000;

/// pi(n): count of primes <= n, by Lehmer's algorithm.
/// `None` for n < 0 or n > [`MAX_PRIMEPI_N`].
pub fn prime_pi(n: i64) -> Option<i64> {
    if !(0..=MAX_PRIMEPI_N).contains(&n) {
        return None;
    }
    if n < 2 {
        return Some(0);
    }
    let n = n as usize;
    // Sieve to n^(2/3) (at least sqrt(n)): Lehmer needs pi()
    // table values and the prime list up to sqrt(n).
    let lim = ((n as f64).powf(2.0 / 3.0) as usize + 10).max((n as f64).sqrt() as usize + 1);
    let mut is_composite = vec![false; lim + 1];
    let mut pi_small = vec![0i64; lim + 1];
    let mut primes: Vec<i64> = Vec::new();
    for i in 2..=lim {
        if !is_composite[i] {
            primes.push(i as i64);
            if i <= lim / i {
                let mut j = i * i;
                while j <= lim {
                    is_composite[j] = true;
                    j += i;
                }
            }
        }
        pi_small[i] = primes.len() as i64;
    }
    pi_small[0] = 0;
    if lim >= 1 {
        pi_small[1] = 0;
    }
    // phi(x, s): count of integers <= x coprime to the first
    // s primes. Small-s periodicity (product of first 6 primes
    // is 30030) keeps the recursion shallow.
    fn phi(x: i64, s: usize, primes: &[i64]) -> i64 {
        if s == 0 {
            return x;
        }
        if s <= 6 {
            const FIRST: [i64; 6] = [2, 3, 5, 7, 11, 13];
            let period: i64 = FIRST[..s].iter().product();
            let per_period: i64 = FIRST[..s].iter().map(|p| p - 1).product();
            let full = x / period;
            let rem = x % period;
            let mut count = full * per_period;
            for v in 1..=rem {
                if FIRST[..s].iter().all(|p| v % p != 0) {
                    count += 1;
                }
            }
            return count;
        }
        if primes[s - 1] >= x {
            return 1;
        }
        phi(x, s - 1, primes) - phi(x / primes[s - 1], s - 1, primes)
    }
    fn lehmer(x: i64, pi_small: &[i64], primes: &[i64]) -> i64 {
        if x < pi_small.len() as i64 {
            return pi_small[x as usize];
        }
        let a = lehmer((x as f64).powf(0.25) as i64, pi_small, primes) as usize;
        let b = lehmer((x as f64).sqrt() as i64, pi_small, primes) as usize;
        let c = lehmer((x as f64).cbrt() as i64, pi_small, primes) as usize;
        let mut sum = phi(x, a, primes) + ((b + a - 2) * (b - a + 1) / 2) as i64;
        for i in a..b {
            let w = x / primes[i];
            sum -= lehmer(w, pi_small, primes);
            if i < c {
                let bi = lehmer((w as f64).sqrt() as i64, pi_small, primes) as usize;
                for j in i..bi {
                    sum -= lehmer(w / primes[j], pi_small, primes) - j as i64;
                }
            }
        }
        sum
    }
    Some(lehmer(n as i64, &pi_small, &primes))
}

/// Number-theory functions of one exact-integer argument:
/// `totient` (Euler phi), `mobius` (mu: 0 if a squared prime
/// divides n, else (-1)^k), `divcount` (tau, number of
/// divisors), `divsum` (sigma, sum of divisors), `fib`
/// (Fibonacci, exact only while it fits the exact-integer
/// range), `primepi` (pi(n), capped by [`MAX_PRIMEPI_N`]).
/// Negative arguments are domain errors except `mobius`,
/// which follows the usual convention mu(-n) = mu(n) is NOT
/// standard, so it refuses too — one rule for all six.
fn number_theory_function(name: &str, x: f64) -> Result<f64, CalcError> {
    let n = int_arg(name, x)?;
    match name {
        "fib" => {
            if n < 0 {
                return Err(CalcError::Domain("fib needs a non-negative integer".into()));
            }
            // Fast doubling in u128; refuse past the exact
            // range (fib(79) is the first past 2^53).
            fn pair(k: u64) -> (u128, u128) {
                if k == 0 {
                    return (0, 1);
                }
                let (a, b) = pair(k / 2);
                let c = a * (2 * b - a);
                let d = a * a + b * b;
                if k % 2 == 0 {
                    (c, d)
                } else {
                    (d, c + d)
                }
            }
            if n > 90 {
                return Err(CalcError::Overflow);
            }
            let (f, _) = pair(n as u64);
            if f > MAX_EXACT_INT as u128 {
                return Err(CalcError::Overflow);
            }
            Ok(f as f64)
        }
        "primepi" => prime_pi(n).map(|v| v as f64).ok_or_else(|| {
            if n < 0 {
                CalcError::Domain("primepi needs a non-negative integer".into())
            } else {
                CalcError::Overflow
            }
        }),
        _ => {
            if n < 1 {
                return Err(CalcError::Domain(format!(
                    "{name} needs a positive integer"
                )));
            }
            if n == 1 {
                // totient(1)=1, mobius(1)=1, divcount(1)=1,
                // divsum(1)=1 by the empty-product convention.
                return Ok(1.0);
            }
            let factors = prime_factorization(n as u64).ok_or(CalcError::Overflow)?;
            let value: i128 = match name {
                "totient" => {
                    let mut acc = n as i128;
                    for (p, _) in &factors {
                        acc = acc / *p as i128 * (*p as i128 - 1);
                    }
                    acc
                }
                "mobius" => {
                    if factors.iter().any(|(_, e)| *e > 1) {
                        0
                    } else if factors.len() % 2 == 0 {
                        1
                    } else {
                        -1
                    }
                }
                "divcount" => factors.iter().map(|(_, e)| *e as i128 + 1).product(),
                // divsum: product of (p^(e+1)-1)/(p-1), exact
                // in i128; the true sigma can pass 2^53 for
                // highly abundant n near the cap, which is
                // Overflow rather than a rounded answer.
                _ => {
                    let mut acc: i128 = 1;
                    for (p, e) in &factors {
                        let mut term: i128 = 1;
                        let mut pow: i128 = 1;
                        for _ in 0..*e {
                            pow *= *p as i128;
                            term += pow;
                        }
                        acc *= term;
                    }
                    acc
                }
            };
            if value > MAX_EXACT_INT as i128 {
                return Err(CalcError::Overflow);
            }
            Ok(value as f64)
        }
    }
}

/// Error function at full f64 accuracy (the old
/// Abramowitz-Stegun 7.1.26 kernel had 1.5e-7 absolute
/// error, visible in the 12-digit display).
///
/// For `|x| <= 1.5` the Taylor series
/// `erf(x) = 2/sqrt(pi) * sum (-1)^n x^(2n+1)/(n!(2n+1))`
/// with Neumaier compensation; past that, `erfc` comes from
/// the continued fraction for the regularized upper
/// incomplete gamma `Q(1/2, x^2)` (modified Lentz), which
/// keeps full relative accuracy far into the tail where
/// `1 - erf(x)` cancels to exactly 0 (erfc(6) is
/// 2.15e-17, not 0), and `erf` is `1 - erfc` there.
fn erf_series(x: f64) -> f64 {
    // x in [0, 1.5]; terms peak near n ~ x^2 and then decay
    // factorially, so a few dozen iterations reach f64
    // precision. Compensation keeps the alternating sum
    // honest where terms partially cancel.
    let mut term = x;
    let mut sum = x;
    let mut compensation = 0.0f64;
    for n in 1..=100u32 {
        term *= -x * x / n as f64;
        let add = term / (2 * n + 1) as f64;
        let total = sum + add;
        if sum.abs() >= add.abs() {
            compensation += (sum - total) + add;
        } else {
            compensation += (add - total) + sum;
        }
        sum = total;
        if add.abs() <= sum.abs() * 1e-18 {
            break;
        }
    }
    (2.0 / std::f64::consts::PI.sqrt()) * (sum + compensation)
}

/// `erfc(x)` for x >= 0, directly (never by cancelling
/// `1 - erf(x)` in the tail).
fn erfc_nonneg(x: f64) -> f64 {
    if x <= 1.5 {
        return 1.0 - erf_series(x);
    }
    if x > 30.0 {
        // True value is below half the smallest subnormal
        // (and x*x would overflow for huge x).
        return 0.0;
    }
    // Continued fraction for Q(a, X) at a = 1/2, X = x^2:
    // erfc(x) = exp(-x^2) * x/sqrt(pi) * h.
    let big_x = x * x;
    const TINY: f64 = 1e-300;
    let mut b = big_x + 0.5;
    let mut c = 1.0 / TINY;
    let mut d = 1.0 / b;
    let mut h = d;
    for i in 1..=1000u32 {
        let i = i as f64;
        let an = -i * (i - 0.5);
        b += 2.0;
        d = an * d + b;
        if d.abs() < TINY {
            d = TINY;
        }
        c = b + an / c;
        if c.abs() < TINY {
            c = TINY;
        }
        d = 1.0 / d;
        let delta = d * c;
        h *= delta;
        if (delta - 1.0).abs() < 1e-16 {
            break;
        }
    }
    // exp(-x^2) with the rounding residual of x^2 folded
    // back in (FMA): at x ~ 8 the residual alone is ~1e-14
    // relative in the result. Past X = 600 the exponential
    // is split so subnormal results round once instead of
    // through a subnormal intermediate.
    let residual = x.mul_add(x, -big_x);
    let coeff = x / std::f64::consts::PI.sqrt() * h * (1.0 - residual);
    if big_x > 600.0 {
        (-big_x + 700.0).exp() * coeff * (-700.0f64).exp()
    } else {
        (-big_x).exp() * coeff
    }
}

/// Error function, odd extension for negatives, clamped to
/// its mathematical range.
fn erf(x: f64) -> f64 {
    let ax = x.abs();
    let magnitude = if ax <= 1.5 {
        erf_series(ax)
    } else {
        1.0 - erfc_nonneg(ax)
    };
    let sign = if x < 0.0 { -1.0 } else { 1.0 };
    (sign * magnitude).clamp(-1.0, 1.0)
}

/// Complementary error function in [0, 2], computed from
/// the tail formula rather than by cancelling `1 - erf(x)`.
fn erfc(x: f64) -> f64 {
    if x >= 0.0 {
        erfc_nonneg(x).clamp(0.0, 2.0)
    } else {
        (2.0 - erfc_nonneg(-x)).clamp(0.0, 2.0)
    }
}

/// Log-gamma for x > 0 (Lanczos, same coefficients as
/// [`gamma`]); non-positive is a domain error rather than the
/// complex branch. Lets factorials past f64 range stay
/// representable in log space.
pub fn lgamma(x: f64) -> Result<f64, CalcError> {
    if x.is_nan() || x <= 0.0 {
        return Err(CalcError::Domain("lgamma needs a positive value".into()));
    }
    if x.is_infinite() {
        return Err(CalcError::Overflow);
    }
    if x < 0.5 {
        // Recurrence Gamma(x+1) = x*Gamma(x): the Lanczos sum
        // has a 676/(x) term that overflows for subnormal x,
        // reporting Overflow for lgamma(5e-324) ~ 744.44,
        // a comfortably finite value.
        return Ok(lgamma(x + 1.0)? - x.ln());
    }
    const C: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    let z = x - 1.0;
    let mut acc = C[0];
    for (i, c) in C.iter().enumerate().skip(1) {
        acc += c / (z + i as f64);
    }
    let t = z + 7.5;
    let v = 0.5 * (2.0 * std::f64::consts::PI).ln() + (z + 0.5) * t.ln() - t + acc.ln();
    if v.is_finite() {
        Ok(v)
    } else {
        Err(CalcError::Overflow)
    }
}

/// Gamma function via the Lanczos approximation (g = 7,
/// 9 coefficients; reflection for x < 0.5). Poles at
/// non-positive integers are a domain error.
pub fn gamma(x: f64) -> Result<f64, CalcError> {
    if x <= 0.0 && x.fract() == 0.0 {
        return Err(CalcError::Domain(
            "gamma has poles at non-positive integers".into(),
        ));
    }
    // Magnitude in log space (reflection for x < 0.5), so
    // finite boundary values (gamma(171.5), gamma(-170.5))
    // are computed instead of rejected by a threshold, and
    // only a truly out-of-range magnitude is Overflow.
    let (ln_mag, sign) = if x < 0.5 {
        let s = (std::f64::consts::PI * x).sin();
        (
            std::f64::consts::PI.ln() - s.abs().ln() - lgamma(1.0 - x)?,
            if s < 0.0 { -1.0 } else { 1.0 },
        )
    } else {
        (lgamma(x)?, 1.0)
    };
    if ln_mag > f64::MAX.ln() {
        return Err(CalcError::Overflow);
    }
    let v = sign * ln_mag.exp();
    if v.is_nan() {
        Err(CalcError::Domain("gamma is not real there".into()))
    } else if v.is_infinite() {
        Err(CalcError::Overflow)
    } else {
        Ok(v)
    }
}

/// Factorial: exact integer product (rounded once to f64)
/// for non-negative integers up to 170,
/// gamma(v + 1) for other values (so 0.5! = sqrt(pi) / 2).
/// Negative integers are poles and a domain error.
pub fn factorial(v: f64) -> Result<f64, CalcError> {
    if v < 0.0 && v.fract() == 0.0 {
        return Err(CalcError::Domain(
            "factorial of a negative integer is undefined".into(),
        ));
    }
    if v >= 0.0 && v.fract() == 0.0 && v <= 170.0 {
        // Exact integer arithmetic, rounded once: sequential
        // f64 multiplication rounds at every step and lands
        // ulps away from the correctly rounded factorial.
        let mut acc = BigUint::one();
        let mut n = 2u64;
        while n <= v as u64 {
            acc.mul_u64(n);
            n += 1;
        }
        Ok(acc.to_f64())
    } else {
        gamma(v + 1.0)
    }
}

/// Evaluate a complete expression. Trailing garbage is an error.
pub fn evaluate(input: &str, mode: AngleMode) -> Result<f64, CalcError> {
    evaluate_inner(input, mode, None)
}

/// Evaluate an expression in the variable `x` (graphing tab):
/// `x` is the variable, implicit multiplication works (`2x`,
/// `3(x+1)`), and `exp` still lexes as the function.
pub fn evaluate_with_x(input: &str, mode: AngleMode, x: f64) -> Result<f64, CalcError> {
    evaluate_inner(input, mode, Some(x))
}

/// Recursion budget for the recursive-descent parser, in
/// nesting levels (parentheses plus unary/power/bare-function
/// chains). The agent facade caps expressions at 64, but the
/// engine is also reachable directly (GUI expression line,
/// graphing), where `((((...` thousands deep would overflow
/// the stack and abort the process instead of erroring.
pub const MAX_EXPRESSION_DEPTH: usize = 128;

/// Input length budget, matching the agent facade's cap:
/// the engine is reachable directly, and tokenising an
/// unbounded hostile string allocates proportionally
/// before any other guard runs.
pub const MAX_EXPRESSION_BYTES: usize = 4096;

/// Estimate parser recursion depth from the token stream:
/// parenthesis nesting plus, per level, the longest run of
/// recursive constructs. Binary operators and commas unwind
/// the current run, so long flat expressions stay shallow.
/// Conservative: malformed input may over-estimate.
///
/// The per-level runs are tracked as a running sum (kept in
/// sync on every push/pop/increment/reset below) rather than
/// re-summed per token, and the scan returns as soon as the
/// depth exceeds `MAX_EXPRESSION_DEPTH` — the only caller
/// checks `> MAX_EXPRESSION_DEPTH`, so the exact depth past
/// the cap does not matter. Without this, the guard itself
/// was quadratic on exactly the input it exists to reject
/// (`"(".repeat(1_000_000)`).
fn token_recursion_depth(toks: &[Tok]) -> usize {
    // Set the innermost level's run, adjusting the running sum.
    fn set_last(levels: &mut [usize], levels_sum: &mut usize, value: usize) {
        let last = levels.last_mut().unwrap();
        *levels_sum = *levels_sum - *last + value;
        *last = value;
    }
    // Extend the innermost level's run by one.
    fn bump_last(levels: &mut [usize], levels_sum: &mut usize) {
        *levels.last_mut().unwrap() += 1;
        *levels_sum += 1;
    }

    let mut levels: Vec<usize> = vec![0];
    // Invariant: levels_sum == levels.iter().sum().
    let mut levels_sum = 0usize;
    let mut max_depth = 0usize;
    let mut expect_operand = true;
    for (i, tok) in toks.iter().enumerate() {
        match tok {
            Tok::LParen => {
                levels.push(0);
                expect_operand = true;
            }
            Tok::RParen => {
                if levels.len() > 1 {
                    levels_sum -= levels.pop().unwrap();
                }
                expect_operand = false;
            }
            Tok::Plus | Tok::Minus if expect_operand => {
                bump_last(&mut levels, &mut levels_sum);
            }
            Tok::Plus | Tok::Minus | Tok::Star | Tok::Slash | Tok::Percent | Tok::Comma => {
                set_last(&mut levels, &mut levels_sum, 0);
                expect_operand = true;
            }
            Tok::Caret => {
                bump_last(&mut levels, &mut levels_sum);
                expect_operand = true;
            }
            Tok::Bang => expect_operand = false,
            Tok::Num(_) => {
                if !expect_operand {
                    set_last(&mut levels, &mut levels_sum, 0);
                }
                expect_operand = false;
            }
            Tok::Ident(name) => {
                if name == "mod" {
                    set_last(&mut levels, &mut levels_sum, 0);
                    expect_operand = true;
                } else if matches!(
                    name.as_str(),
                    "pi" | "e" | "tau" | "phi" | "egamma" | "catalan" | "apery" | "x"
                ) {
                    if !expect_operand {
                        set_last(&mut levels, &mut levels_sum, 0);
                    }
                    expect_operand = false;
                } else if matches!(toks.get(i + 1), Some(Tok::LParen)) {
                    if !expect_operand {
                        set_last(&mut levels, &mut levels_sum, 0);
                    }
                    expect_operand = true;
                } else if expect_operand {
                    // Bare function argument recurses with no
                    // parenthesis: `sqrt sqrt sqrt 16`.
                    bump_last(&mut levels, &mut levels_sum);
                    expect_operand = true;
                } else {
                    set_last(&mut levels, &mut levels_sum, 1);
                    expect_operand = true;
                }
            }
        }
        let depth = (levels.len() - 1) + levels_sum;
        if depth > MAX_EXPRESSION_DEPTH {
            return depth;
        }
        max_depth = max_depth.max(depth);
    }
    max_depth
}

fn evaluate_inner(input: &str, mode: AngleMode, var_x: Option<f64>) -> Result<f64, CalcError> {
    if input.len() > MAX_EXPRESSION_BYTES {
        return Err(CalcError::Domain("expression is too long".into()));
    }
    let toks = tokenize(input, var_x.is_some())?;
    if toks.is_empty() {
        return Err(CalcError::Empty);
    }
    if token_recursion_depth(&toks) > MAX_EXPRESSION_DEPTH {
        return Err(CalcError::Domain("expression is too deeply nested".into()));
    }
    let mut parser = Parser {
        toks,
        pos: 0,
        mode,
        var_x,
    };
    let v = parser.expr()?;
    if parser.pos != parser.toks.len() {
        return Err(match parser.peek() {
            Some(Tok::RParen) => CalcError::UnbalancedParen,
            Some(t) => CalcError::UnexpectedChar(tok_char(t), parser.pos),
            None => CalcError::UnexpectedEnd,
        });
    }
    if v.is_nan() {
        Err(CalcError::Domain("result is not a real number".into()))
    } else if v.is_infinite() {
        Err(CalcError::Overflow)
    } else {
        Ok(v)
    }
}

/// Display formatting: thousands separators, float-noise trimmed,
/// scientific notation outside [1e-9, 1e16).
pub fn format_number(v: f64) -> String {
    if v == 0.0 {
        // Keep the sign, as plain_number does: -0 is a
        // distinct result (atan2(-0, -1) = -180).
        return if v.is_sign_negative() { "-0" } else { "0" }.into();
    }
    if !v.is_finite() {
        return "Error".into();
    }
    let a = v.abs();
    if a >= 1e16 || a < 1e-9 {
        let s = format!("{v:.10e}");
        // Trim mantissa zeros: 1.5000000000e16 -> 1.5e16
        if let Some((mant, exp)) = s.split_once('e') {
            let mant = mant.trim_end_matches('0').trim_end_matches('.');
            return format!("{mant}e{exp}");
        }
        return s;
    }
    if v.fract() == 0.0 {
        return group_integer(&format!("{}", v as i64));
    }
    // 12 significant digits, below 1 as well as above it:
    // hides binary float noise (0.1+0.2 -> 0.3) without
    // 15-digit history entries, and keeps the digits the
    // policy promises for small values (1.2345e-9 displays
    // as 0.0000000012345, not 0.00000000123). The decimal
    // exponent comes from the scientific form so powers of
    // ten cannot be mis-floored by log10 rounding.
    let exponent: i32 = format!("{a:e}")
        .split_once('e')
        .and_then(|(_, e)| e.parse().ok())
        .unwrap_or(0);
    let decimals = (11 - exponent).max(0) as usize;
    let s = format!("{v:.decimals$}");
    // Only trim zeros that are fractional: with zero decimals
    // (non-integers >= 1e11) there is no decimal point, and
    // trimming would eat significant integer zeros
    // (1e15 + 0.5 displayed as "1").
    let s = if s.contains('.') {
        s.trim_end_matches('0').trim_end_matches('.')
    } else {
        &s
    };
    let (sign, rest) = match s.strip_prefix('-') {
        Some(r) => ("-", r),
        None => ("", s),
    };
    match rest.split_once('.') {
        Some((int, frac)) => format!("{sign}{}.{frac}", group_integer(int)),
        None => format!("{sign}{}", group_integer(rest)),
    }
}

fn group_integer(digits: &str) -> String {
    let (sign, digits) = match digits.strip_prefix('-') {
        Some(d) => ("-", d),
        None => ("", digits),
    };
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    format!("{sign}{out}")
}

/// Plain (ungrouped, re-parseable) form used when chaining results
/// back into the expression line.
pub fn plain_number(v: f64) -> String {
    if !v.is_finite() {
        // "inf"/"NaN" are not re-parseable expressions (they
        // lex as unknown names); say so plainly, matching
        // format_number, instead of chaining a dead string
        // back into the expression line.
        return "Error".into();
    }
    if v == 0.0 {
        // Preserve the sign: -0 chained into atan2(-0,-1)
        // must stay -180, not flip to +180.
        return if v.is_sign_negative() { "-0" } else { "0" }.into();
    }
    // Shortest round-trip form: chaining a result or recalling
    // memory preserves the full f64, never a 12-decimal-place
    // truncation that drifts from the history value.
    let a = v.abs();
    if a >= 1e16 || a < 1e-4 {
        format!("{v:e}")
    } else {
        format!("{v}")
    }
}

/// Pretty display form of an ASCII expression: × ÷ − with spaces
/// around binary operators. Display only; storage stays ASCII.
pub fn prettify(expr: &str) -> String {
    let mut out = String::with_capacity(expr.len() + 8);
    let chars: Vec<char> = expr.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        match c {
            '*' => out.push_str(" × "),
            '/' => out.push_str(" ÷ "),
            '+' => {
                // Exponent sign hugs (1e+16 is one number), but
                // only after a digit: `e+5` is the constant e
                // plus 5, not scientific notation.
                if i > 1
                    && matches!(chars[i - 1], 'e' | 'E')
                    && (chars[i - 2].is_ascii_digit() || chars[i - 2] == '.')
                {
                    out.push('+');
                } else {
                    out.push_str(" + ");
                }
            }
            '-' => {
                // Unary minus (start, after '(' / ',' / operator,
                // or exponent sign) hugs. The exponent case
                // needs a digit before the `e`: `e-5` displays
                // as `e - 5`, not as a scientific-notation
                // lookalike.
                let prev = chars[..i].iter().rev().find(|p| **p != ' ');
                let exponent_sign = i > 1
                    && matches!(chars[i - 1], 'e' | 'E')
                    && (chars[i - 2].is_ascii_digit() || chars[i - 2] == '.');
                match prev {
                    _ if exponent_sign => out.push('-'),
                    None | Some('(') | Some(',') | Some('+') | Some('-') | Some('*')
                    | Some('/') | Some('^') => out.push('-'),
                    _ => out.push_str(" - "),
                }
            }
            '^' => out.push('^'),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(s: &str) -> f64 {
        evaluate(s, AngleMode::Deg).unwrap()
    }
    fn close(a: f64, b: f64) {
        assert!((a - b).abs() < 1e-9, "{a} != {b}");
    }

    #[test]
    fn arithmetic_and_precedence() {
        close(ev("2+3*4"), 14.0);
        close(ev("(2+3)*4"), 20.0);
        close(ev("2^3^2"), 512.0); // right-associative
        close(ev("-2^2"), -4.0);
        close(ev("2^-2"), 0.25);
        close(ev("10 mod 3"), 1.0);
        close(ev("10%3"), 1.0);
        close(ev("50%"), 0.5);
        close(ev("200+10%"), 200.1);
        close(ev("5!"), 120.0);
        close(ev("3!+1"), 7.0);
        close(ev("1,234+1"), 1235.0);
        close(ev("1.5e3"), 1500.0);
    }

    #[test]
    fn implicit_multiplication_and_constants() {
        close(ev("2pi"), 2.0 * std::f64::consts::PI);
        close(ev("3(1+2)"), 9.0);
        close(ev("(1+1)(2+2)"), 8.0);
        close(ev("2e"), 2.0 * std::f64::consts::E);
        close(ev("tau/2"), std::f64::consts::PI);
    }

    #[test]
    fn functions_and_angle_modes() {
        close(ev("sin(30)"), 0.5);
        close(ev("cos(60)"), 0.5);
        close(ev("asin(0.5)"), 30.0);
        close(evaluate("sin(pi/2)", AngleMode::Rad).unwrap(), 1.0);
        close(
            evaluate("asin(1)", AngleMode::Rad).unwrap(),
            std::f64::consts::FRAC_PI_2,
        );
        close(ev("sqrt(144)"), 12.0);
        close(ev("sqrt 16"), 4.0);
        close(ev("log(1000)"), 3.0);
        close(ev("ln(e)"), 1.0);
        close(ev("abs(-7)"), 7.0);
        close(ev("2sin(30)"), 1.0);
    }

    #[test]
    fn errors_are_typed() {
        assert_eq!(evaluate("", AngleMode::Deg), Err(CalcError::Empty));
        assert_eq!(
            evaluate("1/0", AngleMode::Deg),
            Err(CalcError::DivideByZero)
        );
        assert_eq!(
            evaluate("5 mod 0", AngleMode::Deg),
            Err(CalcError::DivideByZero)
        );
        assert!(matches!(
            evaluate("sqrt(-1)", AngleMode::Deg),
            Err(CalcError::Domain(_))
        ));
        assert!(matches!(
            evaluate("ln(0)", AngleMode::Deg),
            Err(CalcError::Domain(_))
        ));
        assert!(matches!(
            evaluate("(-8)^(1/3)", AngleMode::Deg),
            Err(CalcError::Domain(_))
        ));
        assert_eq!(
            evaluate("(1+2", AngleMode::Deg),
            Err(CalcError::UnbalancedParen)
        );
        assert_eq!(
            evaluate("1+2)", AngleMode::Deg),
            Err(CalcError::UnbalancedParen)
        );
        assert!(matches!(
            evaluate("foo(1)", AngleMode::Deg),
            Err(CalcError::UnknownName(_))
        ));
        assert_eq!(evaluate("171!", AngleMode::Deg), Err(CalcError::Overflow));
        // Non-integer factorial is gamma-based now, not an error.
        assert!(evaluate("2.5!", AngleMode::Deg).unwrap() > 3.0);
        assert!(evaluate("1+", AngleMode::Deg).is_err());
        assert!(evaluate("10^400", AngleMode::Deg).is_err());
    }

    #[test]
    fn formatting() {
        assert_eq!(format_number(0.0), "0");
        assert_eq!(format_number(1234567.0), "1,234,567");
        assert_eq!(format_number(-1234.5), "-1,234.5");
        assert_eq!(format_number(0.1 + 0.2), "0.3");
        assert_eq!(format_number(1.0 / 3.0), "0.333333333333");
        assert_eq!(format_number(1414.213_562_373_095), "1,414.21356237");
        assert_eq!(format_number(1.5e16), "1.5e16");
        assert_eq!(format_number(2.5e-10), "2.5e-10");
        assert_eq!(plain_number(1234.50), "1234.5");
        assert_eq!(prettify("12+7*(3-1)"), "12 + 7 × (3 - 1)");
        assert_eq!(prettify("-5+3"), "-5 + 3");
        // plain_number round-trips through the parser.
        for v in [0.0, -42.25, 1e17, std::f64::consts::PI] {
            close(ev(&plain_number(v)), v);
        }
    }
    #[test]
    fn gamma_factorial_and_new_functions() {
        close(ev("5!"), 120.0);
        close(ev("0!"), 1.0);
        // 0.5! = sqrt(pi)/2; gamma(0.5) = sqrt(pi).
        assert!((ev("0.5!") - std::f64::consts::PI.sqrt() / 2.0).abs() < 1e-12);
        assert!((ev("gamma(0.5)") - std::f64::consts::PI.sqrt()).abs() < 1e-12);
        close(ev("gamma(5)"), 24.0);
        assert!(evaluate("(-1)!", AngleMode::Deg).is_err());
        assert!(evaluate("gamma(0)", AngleMode::Deg).is_err());
        assert!(evaluate("171!", AngleMode::Deg).is_err());
        close(ev("phi*2"), 3.236_067_977_499_79);
        close(ev("trunc(-1.7)"), -1.0);
        close(ev("sign(-42)"), -1.0);
        assert!((ev("frac(1.25)") - 0.25).abs() < 1e-12);
        assert!((ev("asinh(sinh(2))") - 2.0).abs() < 1e-12);
        assert!(evaluate("acosh(0)", AngleMode::Deg).is_err());
        assert!(evaluate("atanh(1)", AngleMode::Deg).is_err());
    }

    #[test]
    fn multi_arg_functions() {
        close(ev("min(3,1,2)"), 1.0);
        close(ev("max(3,1+4,2)"), 5.0);
        close(ev("min(7)"), 7.0);
        close(ev("2*max(3,4)+1"), 9.0);
        close(ev("max(min(9,5),2)"), 5.0);
        close(ev("gcd(48,36)"), 12.0);
        close(ev("gcd(48,36,30)"), 6.0);
        close(ev("gcd(-48,36)"), 12.0);
        close(ev("gcd(0,5)"), 5.0);
        close(ev("gcd(0,0)"), 0.0);
        close(ev("lcm(4,6)"), 12.0);
        close(ev("lcm(4,6,8)"), 24.0);
        close(ev("lcm(0,5)"), 0.0);
        close(ev("ncr(10,3)"), 120.0);
        close(ev("ncr(52,5)"), 2_598_960.0);
        close(ev("ncr(5,0)"), 1.0);
        close(ev("ncr(5,7)"), 0.0);
        close(ev("npr(10,3)"), 720.0);
        close(ev("npr(5,5)"), 120.0);
        close(ev("hypot(3,4)"), 5.0);
        close(ev("hypot(2,3,6)"), 7.0);
        close(ev("atan2(1,1)"), 45.0);
        close(ev("atan2(1,-1)"), 135.0);
        close(
            evaluate("atan2(1,0)", AngleMode::Rad).unwrap(),
            std::f64::consts::FRAC_PI_2,
        );
        close(ev("logb(8,2)"), 3.0);
        close(ev("logb(1000,10)"), 3.0);
        close(ev("nthroot(27,3)"), 3.0);
        close(ev("nthroot(-27,3)"), -3.0);
        close(ev("nthroot(16,2)"), 4.0);
        close(ev("pow(2,10)"), 1024.0);
        close(ev("2min(3,4)"), 6.0);
        close(ev("min(50%,1)"), 0.5);
        close(ev("max(10%3,0)"), 1.0);
        close(ev("ncr(5!,2)"), 7140.0);
        // Graphing variable inside multi-arg calls.
        close(
            evaluate_with_x("min(x,0)+max(x,0)", AngleMode::Rad, -3.0).unwrap(),
            -3.0,
        );
    }

    #[test]
    fn comma_separator_vs_thousands() {
        // Thousands grouping still works outside multi-arg calls
        // and inside single-argument calls / plain parentheses.
        close(ev("1,234+1"), 1235.0);
        close(ev("sqrt(1,234)"), 1234f64.sqrt());
        close(ev("min((1,234),5)"), 5.0);
        close(ev("max(sqrt(1,234),40)"), 40.0);
        close(ev("min(sqrt(1,234),40)"), 1234f64.sqrt());
        // Inside a multi-arg call the comma separates, even when
        // the next argument has three digits.
        close(ev("min(1,234)"), 1.0);
        close(ev("max(1234,567)"), 1234.0);
        close(ev("min(2,300)"), 2.0);
        // Grouping outside multi-arg calls must group by
        // three: a short final group (or a decimal comma)
        // refuses instead of concatenating digits.
        for bad in ["2,3", "1,5", "12,34", "1234,567", "1,2345", "1,,234"] {
            assert!(evaluate(bad, AngleMode::Deg).is_err(), "{bad}");
        }
        // A comma that neither groups nor separates is an
        // error, not silently skipped.
        assert!(evaluate("2,+3", AngleMode::Deg).is_err());
        assert!(evaluate("min(2,3),4", AngleMode::Deg).is_err());
    }

    #[test]
    fn multi_arg_errors_are_typed() {
        for expr in [
            "min()",
            "min 2",
            "atan2(1)",
            "atan2(1,2,3)",
            "logb(8)",
            "hypot(3)",
            "gcd(6)",
            "min(1,)",
            "min(,1)",
        ] {
            assert!(
                matches!(
                    evaluate(expr, AngleMode::Deg),
                    Err(CalcError::WrongArity(_)) | Err(CalcError::UnexpectedChar(',', _))
                ),
                "{expr}: {:?}",
                evaluate(expr, AngleMode::Deg)
            );
        }
        for expr in [
            "gcd(1.5,3)",
            "lcm(2.5,5)",
            "ncr(-1,2)",
            "ncr(5,1.5)",
            "atan2(0,0)",
            "logb(8,1)",
            "logb(-8,2)",
            "logb(8,-2)",
            "nthroot(-16,2)",
            "nthroot(16,0)",
            "pow(-8,1/3)",
        ] {
            assert!(
                matches!(evaluate(expr, AngleMode::Deg), Err(CalcError::Domain(_))),
                "{expr}: {:?}",
                evaluate(expr, AngleMode::Deg)
            );
        }
        // Overflow is reported, not infinity.
        assert_eq!(
            evaluate("ncr(10000,5000)", AngleMode::Deg),
            Err(CalcError::Overflow)
        );
        assert_eq!(
            evaluate("npr(171,171)", AngleMode::Deg),
            Err(CalcError::Overflow)
        );
        assert_eq!(
            evaluate("lcm(9007199254740992,3)", AngleMode::Deg),
            Err(CalcError::Overflow)
        );
        assert_eq!(
            evaluate("pow(10,400)", AngleMode::Deg),
            Err(CalcError::Overflow)
        );
    }

    #[test]
    fn reciprocal_trig_and_hyperbolic() {
        close(ev("sec(60)"), 2.0);
        close(ev("csc(30)"), 2.0);
        close(ev("cot(45)"), 1.0);
        close(ev("asec(2)"), 60.0);
        close(ev("acsc(2)"), 30.0);
        close(ev("acot(1)"), 45.0);
        close(ev("acot(0)"), 90.0);
        close(ev("acot(-1)"), 135.0);
        close(
            evaluate("asec(2)", AngleMode::Rad).unwrap(),
            std::f64::consts::FRAC_PI_3,
        );
        close(ev("sech(0)"), 1.0);
        assert!((ev("csch(1)") - 1.0 / 1.0f64.sinh()).abs() < 1e-12);
        assert!((ev("coth(1)") - 1.0 / 1.0f64.tanh()).abs() < 1e-12);
        for expr in [
            "sec(90)",
            "csc(0)",
            "cot(0)",
            "cot(180)",
            "asec(0.5)",
            "acsc(0)",
            "csch(0)",
            "coth(0)",
        ] {
            assert!(
                matches!(evaluate(expr, AngleMode::Deg), Err(CalcError::Domain(_))),
                "{expr}: {:?}",
                evaluate(expr, AngleMode::Deg)
            );
        }
    }

    #[test]
    fn aliases_conversions_and_constant() {
        close(ev("log10(1000)"), 3.0);
        close(ev("exp2(10)"), 1024.0);
        assert!((ev("expm1(1)") - (std::f64::consts::E - 1.0)).abs() < 1e-12);
        assert!((ev("log1p(e-1)") - 1.0).abs() < 1e-12);
        // Small-argument precision the naive forms lose.
        assert!((ev("expm1(1e-12)") - 1e-12).abs() < 1e-24);
        assert!((ev("log1p(1e-12)") - 1e-12).abs() < 1e-24);
        close(ev("deg(pi)"), 180.0);
        close(ev("rad(180)"), std::f64::consts::PI);
        // Conversion ignores the angle mode by definition.
        close(evaluate("deg(pi)", AngleMode::Rad).unwrap(), 180.0);
        assert!((ev("egamma") - 0.577_215_664_901_532_9).abs() < 1e-15);
        assert!(matches!(
            evaluate("log1p(-1)", AngleMode::Deg),
            Err(CalcError::Domain(_))
        ));
        assert!(matches!(
            evaluate("log10(0)", AngleMode::Deg),
            Err(CalcError::Domain(_))
        ));
    }

    #[test]
    fn aggregate_multi_arg_functions() {
        close(ev("sum(1,2,3,4)"), 10.0);
        close(ev("sum(7)"), 7.0);
        close(ev("mean(2,4,9)"), 5.0);
        close(ev("avg(2,4,9)"), 5.0);
        close(ev("product(2,3,4)"), 24.0);
        close(ev("median(9,1,5)"), 5.0);
        close(ev("median(4,1,3,2)"), 2.5);
        close(ev("median(7)"), 7.0);
        close(ev("clamp(15,0,10)"), 10.0);
        close(ev("clamp(-3,0,10)"), 0.0);
        close(ev("clamp(5,0,10)"), 5.0);
        close(ev("2sum(1,2)"), 6.0);
        // Overflow-safe aggregates: cancellation and huge means.
        close(ev("sum(1e308,1e308,-1e308)"), 1e308);
        close(ev("mean(1e308,1e308)"), 1e308);
        close(ev("median(1e308,1e308)"), 1e308);
        close(ev("product(1e308,10,0)"), 0.0);
        assert_eq!(
            evaluate("sum(1e308,1e308)", AngleMode::Deg),
            Err(CalcError::Overflow)
        );
        assert_eq!(
            evaluate("product(1e308,10)", AngleMode::Deg),
            Err(CalcError::Overflow)
        );
        assert!(matches!(
            evaluate("clamp(1,10,0)", AngleMode::Deg),
            Err(CalcError::Domain(_))
        ));
        assert!(matches!(
            evaluate("clamp(1,2)", AngleMode::Deg),
            Err(CalcError::WrongArity(_))
        ));
        assert!(matches!(
            evaluate("sum()", AngleMode::Deg),
            Err(CalcError::WrongArity(_))
        ));
    }

    #[test]
    fn intermediate_overflow_is_not_laundered() {
        for expr in [
            "min(10^400,5)",
            "min(exp(1000),5)",
            "min(1e400,5)",
            "1e308*10/10",
            "1e308+1e308-1e308",
            "pow(0,-1)",
            "0^-1",
            "sqrt(exp(1000))",
        ] {
            assert_eq!(
                evaluate(expr, AngleMode::Deg),
                Err(CalcError::Overflow),
                "{expr}"
            );
        }
    }

    #[test]
    fn evaluate_with_variable_x() {
        let f = |s: &str, x: f64| evaluate_with_x(s, AngleMode::Rad, x).unwrap();
        close(f("x^2+2x+1", 3.0), 16.0);
        close(f("3(x-1)", 4.0), 9.0);
        close(f("exp(x)", 0.0), 1.0);
        close(f("sin(x)", 0.0), 0.0);
        assert!(evaluate_with_x("1/x", AngleMode::Rad, 0.0).is_err());
        // Without a variable, x stays multiplication / unknown.
        close(ev("2x3"), 6.0);
    }
    #[test]
    fn erf_sinc_lgamma_mod_rem() {
        let ev = |e: &str| evaluate(e, AngleMode::Rad).unwrap();
        assert!((ev("erf(1)") - 0.8427007929497149).abs() < 2e-7);
        assert!((ev("erfc(0)") - 1.0).abs() < 2e-7);
        assert!((ev("erf(-1)") + ev("erf(1)")).abs() < 1e-12);
        assert_eq!(ev("sinc(0)"), 1.0);
        assert!(ev("sinc(1)").abs() < 1e-15);
        assert!((ev("lgamma(5)") - 24.0f64.ln()).abs() < 1e-12);
        assert!(evaluate("lgamma(0)", AngleMode::Rad).is_err());
        assert_eq!(ev("mod(-7, 3)"), 2.0);
        assert_eq!(ev("rem(-7, 3)"), -1.0);
        assert!(evaluate("mod(7, 0)", AngleMode::Rad).is_err());
    }
    #[test]
    fn audit_boundary_fixes() {
        close(ev("coth(1000)"), 1.0);
        close(ev("coth(-1000)"), -1.0);
        assert!(ev("gamma(171.5)").is_finite());
        assert!(ev("170.5!").is_finite());
        let g = ev("gamma(-170.5)");
        assert!(g != 0.0 && g.abs() < 1e-300, "{g}");
        close(ev("product(1e308,10,1e-308)"), 10.0);
        close(ev("sum(1e308,-1e308,1)"), 1.0);
        close(ev("mean(1e308,1e308)"), 1e308);
        // plain_number round-trips exactly.
        for v in [std::f64::consts::PI, 1.2345e-9, 1e20, -42.5, 1e-300] {
            assert_eq!(plain_number(v).parse::<f64>().unwrap(), v);
        }
        assert_eq!(prettify("1.5e-5"), "1.5e-5");
        assert_eq!(prettify("min(2,-3)"), "min(2,-3)");
    }

    #[test]
    fn number_theory_functions() {
        let ev = |s: &str| evaluate(s, AngleMode::Deg).unwrap();
        assert_eq!(ev("isprime(2)"), 1.0);
        assert_eq!(ev("isprime(1)"), 0.0);
        assert_eq!(ev("isprime(0)"), 0.0);
        assert_eq!(ev("isprime(-7)"), 0.0);
        assert_eq!(ev("isprime(561)"), 0.0); // Carmichael number
        assert_eq!(ev("isprime(41041)"), 0.0); // Carmichael number
        assert_eq!(ev("isprime(999999937)"), 1.0);
        // Largest prime below 2^53 is 9007199254740881.
        assert_eq!(ev("isprime(9007199254740881)"), 1.0);
        assert_eq!(ev("isprime(9007199254740991)"), 0.0);
        assert_eq!(ev("nextprime(100)"), 101.0);
        assert_eq!(ev("nextprime(101)"), 103.0); // strictly above
        assert_eq!(ev("nextprime(-5)"), 2.0);
        assert_eq!(ev("nextprime(2)"), 3.0);
        assert_eq!(ev("prevprime(100)"), 97.0);
        assert_eq!(ev("prevprime(101)"), 97.0); // strictly below
        assert_eq!(ev("prevprime(3)"), 2.0);
        assert!(evaluate("prevprime(2)", AngleMode::Deg).is_err());
        assert!(evaluate("isprime(2.5)", AngleMode::Deg).is_err());
        assert!(evaluate("isprime(9007199254740994)", AngleMode::Deg).is_err());
        // powmod: Fermat little theorem and negative base.
        assert_eq!(ev("powmod(2, 10, 1000)"), 24.0);
        assert_eq!(ev("powmod(123456, 1000002, 1000003)"), 1.0);
        assert_eq!(ev("powmod(-3, 3, 7)"), 1.0); // -27 mod 7
        assert_eq!(ev("powmod(5, 0, 7)"), 1.0);
        assert_eq!(ev("powmod(5, 3, 1)"), 0.0);
        assert!(evaluate("powmod(2, -1, 7)", AngleMode::Deg).is_err());
        assert!(evaluate("powmod(2, 3, 0)", AngleMode::Deg).is_err());
        assert!(evaluate("powmod(2, 3)", AngleMode::Deg).is_err());
        // modinv round-trips and refuses non-coprime pairs.
        assert_eq!(ev("modinv(3, 7)"), 5.0);
        assert_eq!(ev("modinv(-3, 7)"), 2.0);
        assert_eq!(
            ev("modinv(1234567, 1000000007) * 1234567 mod 1000000007"),
            1.0
        );
        assert_eq!(ev("modinv(5, 1)"), 0.0);
        assert!(evaluate("modinv(6, 9)", AngleMode::Deg).is_err());
        assert!(evaluate("modinv(3, -7)", AngleMode::Deg).is_err());
        assert!(is_function("isprime") && is_multi_arg_function("powmod"));
    }

    #[test]
    fn factorisation_and_number_theory() {
        assert_eq!(prime_factorization(1), None);
        assert_eq!(prime_factorization(0), None);
        assert_eq!(prime_factorization(360), Some(vec![(2, 3), (3, 2), (5, 1)]));
        assert_eq!(prime_factorization(97), Some(vec![(97, 1)]));
        // Product of two ~1e6 primes: Pollard rho, not trial
        // division to sqrt.
        assert_eq!(
            prime_factorization(999_983 * 999_979),
            Some(vec![(999_979, 1), (999_983, 1)])
        );
        // Semiprime near the exact-integer cap.
        let big = 999_999_937u64 * 1_000_003; // both prime
        assert_eq!(
            prime_factorization(big),
            Some(vec![(1_000_003, 1), (999_999_937, 1)])
        );
        assert_eq!(ev("totient(1)"), 1.0);
        assert_eq!(ev("totient(36)"), 12.0);
        assert_eq!(ev("totient(97)"), 96.0);
        assert_eq!(ev("mobius(1)"), 1.0);
        assert_eq!(ev("mobius(30)"), -1.0); // 2*3*5, three primes
        assert_eq!(ev("mobius(6)"), 1.0);
        assert_eq!(ev("mobius(12)"), 0.0); // squared prime divides
        assert_eq!(ev("divcount(360)"), 24.0);
        assert_eq!(ev("divcount(1)"), 1.0);
        assert_eq!(ev("divsum(28)"), 56.0); // perfect number
        assert_eq!(ev("divsum(1)"), 1.0);
        // Hostile arguments refuse, never panic or round.
        for bad in [
            "totient(0)",
            "totient(-5)",
            "mobius(2.5)",
            "divcount(9007199254740994)",
            "divsum(0)",
        ] {
            assert!(evaluate(bad, AngleMode::Deg).is_err(), "{bad}");
        }
        assert!(is_function("totient") && is_function("primepi"));
    }

    #[test]
    fn fib_and_primepi() {
        assert_eq!(ev("fib(0)"), 0.0);
        assert_eq!(ev("fib(1)"), 1.0);
        assert_eq!(ev("fib(10)"), 55.0);
        assert_eq!(ev("fib(78)"), 8_944_394_323_791_464.0);
        // fib(79) passes 2^53: Overflow, not a rounded value.
        assert!(evaluate("fib(79)", AngleMode::Deg).is_err());
        assert!(evaluate("fib(-1)", AngleMode::Deg).is_err());
        assert!(evaluate("fib(1e9)", AngleMode::Deg).is_err());
        assert_eq!(ev("primepi(0)"), 0.0);
        assert_eq!(ev("primepi(1)"), 0.0);
        assert_eq!(ev("primepi(2)"), 1.0);
        assert_eq!(ev("primepi(100)"), 25.0);
        assert_eq!(ev("primepi(1000)"), 168.0);
        assert_eq!(prime_pi(1_000_000), Some(78_498));
        assert_eq!(prime_pi(100_000_000), Some(5_761_455));
        assert_eq!(prime_pi(-1), None);
        assert_eq!(prime_pi(MAX_PRIMEPI_N + 1), None);
        assert!(evaluate("primepi(-3)", AngleMode::Deg).is_err());
        assert!(evaluate("primepi(2.5)", AngleMode::Deg).is_err());
    }

    #[test]
    fn leap6_special_functions_and_stats() {
        let close = |expr: &str, want: f64| {
            let got = ev(expr);
            assert!((got - want).abs() < 1e-10, "{expr} = {got}, want {want}");
        };
        close("digamma(1)", -0.5772156649015329);
        close("psi(1)", -0.5772156649015329);
        close("trigamma(1)", std::f64::consts::PI.powi(2) / 6.0);
        close("lambertw(e)", 1.0);
        close("besselj0(0)", 1.0);
        close("besselj1(1)", 0.4400505857449335);
        close("besseli0(0)", 1.0);
        close("zeta(2)", std::f64::consts::PI.powi(2) / 6.0);
        close("zeta(3)", 1.2020569031595942);
        close("apery", 1.2020569031595942);
        close("catalan", 0.915965594177219);
        close("dilog(1)", std::f64::consts::PI.powi(2) / 6.0);
        close("harmonic(4)", 25.0 / 12.0);
        close("beta(2,3)", 1.0 / 12.0);
        close("ibeta(0.5,2,2)", 0.5);
        close("gammainc(1,2)", 1.0 - (-2.0f64).exp());
        close("roundto(3.14159,2)", 3.14);
        close("roundto(1234.5,-2)", 1200.0);
        close("pctchange(80,100)", 25.0);
        close("lerp(0,10,0.25)", 2.5);
        // Population variance/sd of 2,4,4,4,5,5,7,9 is 4/2.
        close("variance(2,4,4,4,5,5,7,9)", 4.0);
        close("stdev(2,4,4,4,5,5,7,9)", 2.0);
        close("mode(1,2,2,3,3)", 2.0); // smallest mode
        close("range(3,9,4)", 6.0);
        close("geomean(2,8)", 4.0);
        close("harmmean(2,2)", 2.0);
        close("rms(3,4)", 12.5f64.sqrt());
        // Huge cancelling values: stdev stays finite, variance
        // honestly overflows.
        assert!(ev("stdev(1e308,-1e308)").is_finite());
        assert!(evaluate("variance(1e308,-1e308)", AngleMode::Deg).is_err());
        for bad in [
            "digamma(0)",
            "lambertw(-1)",
            "zeta(1)",
            "beta(-1,2)",
            "ibeta(2,1,1)",
            "gammainc(0,1)",
            "roundto(1.5,99)",
            "pctchange(0,5)",
            "geomean(-2,8)",
            "harmmean(0,2)",
            "harmonic(2.5)",
            "harmonic(-1)",
        ] {
            assert!(evaluate(bad, AngleMode::Deg).is_err(), "{bad}");
        }
        assert!(is_function("digamma") && is_multi_arg_function("beta"));
        assert!(is_multi_arg_function("variance"));
    }
    #[test]
    fn leap18_19_20_engine_functions() {
        let ev = |e: &str| evaluate(e, AngleMode::Rad).unwrap();
        assert!((ev("airyai(0)") - 0.355_028_053_887_817).abs() < 1e-12);
        assert!((ev("ellipk(0)") - std::f64::consts::FRAC_PI_2).abs() < 1e-12);
        assert!((ev("ellipe(1)") - 1.0).abs() < 1e-12);
        assert!((ev("fresnelc(0)")).abs() < 1e-15);
        assert!((ev("si(0)")).abs() < 1e-15);
        assert!((ev("dawson(0)")).abs() < 1e-15);
        // eta(1) = ln 2; hurwitzzeta(2, 1) = pi^2/6.
        assert!((ev("eta(1)") - std::f64::consts::LN_2).abs() < 1e-12);
        assert!((ev("hurwitzzeta(2,1)") - std::f64::consts::PI.powi(2) / 6.0).abs() < 1e-10);
        // P2(x) = (3x^2 - 1)/2; H2(x) = 4x^2 - 2; L1(x) = 1 - x.
        assert!((ev("legendrep(2,0.5)") - (-0.125)).abs() < 1e-12);
        assert!((ev("hermite(2,1)") - 2.0).abs() < 1e-12);
        assert!((ev("laguerre(1,3)") - (-2.0)).abs() < 1e-12);
        assert!((ev("bvncdf(0,0,0)") - 0.25).abs() < 1e-6);
        assert_eq!(ev("kepler(0,0.5)"), 0.0);
        // Implicit multiplication and graphing x still work.
        assert!((ev("2airyai(0)") - 2.0 * 0.355_028_053_887_817).abs() < 1e-12);
        // Fresnel past the old |x| <= 20 cap (proof21).
        assert!((ev("fresnelc(100)") - 0.499_999_898_678_817_9).abs() < 1e-12);
        // Elliptic K at negative m (proof23).
        assert!((ev("ellipk(-0.5)") - 1.415_737_208_425_956_2).abs() < 1e-12);
        for bad in [
            "airyai(1e999)",
            "expinte1(0)",
            "expinte1(-1)",
            "ci(0)",
            "eta(0)",
            "ellipk(1)",
            "hurwitzzeta(1,1)",
            "hurwitzzeta(2,0)",
            "legendrep(2.5,0.5)",
            "legendrep(-1,0.5)",
            "legendrep(501,0.5)",
            "hermite(2)",
            "bvncdf(0,0,1)",
            "bvncdf(0,0)",
            "kepler(1,1)",
            "kepler(1,-0.5)",
        ] {
            assert!(evaluate(bad, AngleMode::Rad).is_err(), "{bad}");
        }
        assert!(is_function("airyai") && is_multi_arg_function("legendrep"));
        assert!(is_multi_arg_function("bvncdf") && is_function("kepler"));
    }
    // ---- Proof/depth round: seeded hostile corpus over the
    // expression engine. Deterministic LCG so failures
    // reproduce exactly; oracles are exact integer arithmetic,
    // known values, or invariants, never the code under test
    // re-run through itself.

    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0 >> 11
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
        fn unit(&mut self) -> f64 {
            (self.next() % (1u64 << 53)) as f64 / (1u64 << 53) as f64
        }
        /// Finite value with a hostile exponent: mantissa in
        /// [1, 2), exponent anywhere in [-300, 300] (as a
        /// power-of-two exponent), random sign.
        fn wild(&mut self) -> f64 {
            let mantissa = 1.0 + self.unit();
            let exp = self.below(601) as i32 - 300;
            let sign = if self.below(2) == 0 { 1.0 } else { -1.0 };
            sign * scalbn(mantissa, exp)
        }
    }

    fn rel_close(got: f64, want: f64, tol: f64) {
        assert!(
            got.is_finite() && (got - want).abs() <= tol * want.abs().max(1e-300),
            "{got} != {want} (rel tol {tol})"
        );
    }

    #[test]
    fn proof_exact_sum_oracle_and_cancellation() {
        let mut rng = Lcg(0xC0FFEE);
        // Exact integer oracle in i128.
        for _ in 0..200 {
            let n = 1 + rng.below(20) as usize;
            let mut values = Vec::new();
            let mut oracle: i128 = 0;
            for _ in 0..n {
                let v = rng.below(2_000_000_000_000_000) as i128 - 1_000_000_000_000_000;
                oracle += v;
                values.push(v as f64);
            }
            assert_eq!(exact_sum(&values), oracle as f64);
        }
        // Order invariance is exact, not approximate, even with
        // wild exponents (a compensated sum drifts by order).
        for _ in 0..100 {
            let values: Vec<f64> = (0..16).map(|_| rng.wild()).collect();
            let forward = exact_sum(&values);
            let mut reversed = values.clone();
            reversed.reverse();
            assert_eq!(forward, exact_sum(&reversed));
            let mut rotated = values.clone();
            rotated.rotate_left(5);
            assert_eq!(forward, exact_sum(&rotated));
        }
        // Cancellation and subnormal survival.
        assert_eq!(exact_sum(&[1e308, -1e308, 1.0]), 1.0);
        assert_eq!(exact_sum(&[f64::MAX, f64::MAX, -f64::MAX]), f64::MAX);
        assert_eq!(exact_sum(&[f64::MAX, f64::MAX]), f64::INFINITY);
        let min_sub = f64::from_bits(1);
        assert_eq!(exact_sum(&[min_sub, min_sub]), f64::from_bits(2));
        assert_eq!(exact_sum(&[min_sub, -min_sub]), 0.0);
        assert!(exact_sum(&[-0.0, -0.0]).is_sign_negative());
        // The halving-loss regression through the public engine.
        assert_eq!(ev("sum(1.7e308,5e-324,1.7e308,-1.7e308,-1.7e308)"), min_sub);
        assert_eq!(ev("sum(1e308,-1e308,1)"), 1.0);
    }

    #[test]
    fn proof_aggregate_extremes() {
        let min_sub = f64::from_bits(1);
        // Product: exact where the log/exp route was not.
        assert_eq!(ev("product(2,3)"), 6.0);
        assert_eq!(
            ev("product(123456789,987654321)"),
            121_932_631_112_635_269i128 as f64
        );
        rel_close(ev("product(1e308,10,1e-308)"), 10.0, 1e-12);
        assert_eq!(ev("product(5e-324,2)"), f64::from_bits(2));
        assert!(ev("product(-0,5)") == 0.0 && ev("product(-0,5)").is_sign_negative());
        assert!(evaluate("product(1e308,1e308)", AngleMode::Deg).is_err());
        assert_eq!(ev("product(1e-308,1e-308)"), 0.0);
        // Subnormal aggregates survive.
        assert_eq!(ev("mean(5e-324,5e-324)"), min_sub);
        assert_eq!(ev("median(5e-324,5e-324)"), min_sub);
        assert_eq!(ev("harmmean(5e-324,5e-324)"), min_sub);
        assert_eq!(ev("geomean(5e-324,5e-324)"), min_sub);
        assert_eq!(ev("mean(1e308,1e308)"), 1e308);
        rel_close(ev("mean(1.7e308,1.7e308,-1.7e308)"), 1.7e308 / 3.0, 1e-12);
        assert_eq!(ev("median(1e308,1e308)"), 1e308);
        assert_eq!(ev("geomean(2,8)"), 4.0);
        rel_close(ev("geomean(1e308,1e308)"), 1e308, 1e-12);
        rel_close(ev("harmmean(1e308,1e308)"), 1e308, 1e-12);
        // Three huge values: stdev finite, variance overflow.
        rel_close(
            ev("stdev(1.7e308,-1.7e308,1.7e308)"),
            1.7e308 * (8.0f64).sqrt() / 3.0,
            1e-12,
        );
        assert_eq!(
            evaluate("variance(1.7e308,-1.7e308,1.7e308)", AngleMode::Deg),
            Err(CalcError::Overflow)
        );
        rel_close(ev("variance(1e154,-1e154)"), 1e308, 1e-12);
        assert_eq!(ev("variance(1e308,1e308)"), 0.0);
        assert_eq!(ev("stdev(5e-324,5e-324)"), 0.0);
        // Seeded invariants over wild magnitudes.
        let mut rng = Lcg(0xBADC0DE);
        for _ in 0..60 {
            let values: Vec<f64> = (0..5).map(|_| rng.wild()).collect();
            let list = values
                .iter()
                .map(|v| format!("{v:e}"))
                .collect::<Vec<_>>()
                .join(",");
            let lo = values.iter().copied().fold(f64::INFINITY, f64::min);
            let hi = values.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            let mean = ev(&format!("mean({list})"));
            let slack = hi.abs().max(lo.abs()) * 1e-12 + 1e-290;
            assert!(
                lo - slack <= mean && mean <= hi + slack,
                "mean {mean} outside [{lo}, {hi}]"
            );
            let median = ev(&format!("median({list})"));
            assert!(lo <= median && median <= hi);
            let sd = ev(&format!("stdev({list})"));
            assert!(sd >= 0.0 && sd.is_finite());
            let rms = ev(&format!("rms({list})"));
            assert!(rms >= 0.0 && rms.is_finite());
            if values.iter().all(|v| *v > 0.0) {
                let geo = ev(&format!("geomean({list})"));
                assert!(lo * (1.0 - 1e-12) <= geo && geo <= hi * (1.0 + 1e-12));
            }
        }
    }

    #[test]
    fn proof_tokenizer_grouping_hex_and_depth() {
        assert_eq!(ev("1,234+1"), 1235.0);
        assert_eq!(ev("12,345,678"), 12345678.0);
        rel_close(ev("sqrt(1,234)"), 1234.0f64.sqrt(), 1e-12);
        assert_eq!(ev("min(1,234)"), 1.0);
        // Short-final-group grouping refuses (see the
        // comma_separator test).
        assert!(evaluate("2,3", AngleMode::Deg).is_err());
        for bad in ["0x10", "0Xff", "1.2.3", "1..2", "2 3"] {
            assert!(evaluate(bad, AngleMode::Deg).is_err(), "{bad}");
        }
        // Unicode spellings the engine advertises.
        rel_close(ev("1e−3"), 0.001, 1e-12);
        assert_eq!(ev("2×3"), 6.0);
        assert_eq!(ev("6÷2"), 3.0);
        assert_eq!(ev("√16"), 4.0);
        assert_eq!(ev("−5"), -5.0);
        // Recursion depth is capped in the engine itself, for
        // every recursive shape, not just parentheses.
        for deep in [
            "(".repeat(200) + "1" + &")".repeat(200),
            "-".repeat(200) + "1",
            "−".repeat(200) + "1",
            "2^".repeat(200) + "2",
            "sqrt ".repeat(200) + "16",
            "√".repeat(200) + "16",
            "min(".repeat(200) + "1" + &")".repeat(200),
        ] {
            assert!(
                evaluate(&deep, AngleMode::Deg).is_err(),
                "deep: {:.20}",
                deep
            );
        }
        // Long flat expressions stay legal.
        assert_eq!(ev(&("1+".repeat(2000) + "1")), 2001.0);
        assert_eq!(ev(&("sqrt(4)+".repeat(500) + "0")), 1000.0);
        assert_eq!(ev(&("(".repeat(100) + "1" + &")".repeat(100))), 1.0);
    }

    #[test]
    fn proof_depth_guard_rejects_huge_nesting_without_quadratic_scan() {
        // Regression: token_recursion_depth used to re-sum all
        // nesting levels per token and only check the cap after
        // a full scan, so the anti-stack-overflow guard itself
        // hung (~5e11 additions) on a million open parens. It
        // must now return the depth error promptly; if this
        // regresses, this test effectively never finishes.
        for deep in [
            "(".repeat(1_000_000),
            "(-".repeat(500_000),
            "-".repeat(1_000_000) + "1",
            "sqrt(".repeat(500_000),
        ] {
            match evaluate(&deep, AngleMode::Deg) {
                Err(CalcError::Domain(msg)) => {
                    // The length cap now refuses megabyte inputs
                    // before tokenising; either guard is prompt.
                    assert!(
                        msg.contains("too deeply nested") || msg.contains("too long"),
                        "{msg}"
                    );
                }
                other => panic!("expected depth error, got {other:?}"),
            }
        }
        // Under-cap nesting still evaluates exactly as before.
        assert_eq!(ev(&("(".repeat(100) + "1" + &")".repeat(100))), 1.0);
        assert_eq!(ev(&("(-".repeat(40) + "1" + &")".repeat(40))), 1.0);
    }

    #[test]
    fn proof_nonfinite_x_never_laundered_or_panics() {
        for x in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            for expr in [
                "x",
                "min(x,5)",
                "max(x,5)",
                "median(x,1,2)",
                "mode(x,1)",
                "clamp(x,0,1)",
                "clamp(5,x,x)",
                "sum(x,1)",
                "mean(x,1)",
                "0*x",
                "x-x",
                "gcd(x,2)",
                "sin(x)",
                "product(x,0)",
                "stdev(x,1)",
            ] {
                assert!(
                    evaluate_with_x(expr, AngleMode::Rad, x).is_err(),
                    "{expr} at x={x}"
                );
            }
            // An expression that never touches x is unaffected.
            assert_eq!(evaluate_with_x("2+3", AngleMode::Rad, x).unwrap(), 5.0);
        }
    }

    #[test]
    fn proof_trig_poles_and_conversions() {
        for pole in [
            "tan(90)", "tan(270)", "sec(90)", "csc(0)", "csc(180)", "cot(0)", "cot(180)",
        ] {
            assert!(evaluate(pole, AngleMode::Deg).is_err(), "{pole}");
        }
        // Near-pole is not pole: finite huge values survive.
        assert!(ev("tan(89.99999999999999)") > 1e14);
        assert!(ev("sec(89.99999999999999)") > 1e14);
        rel_close(
            evaluate("csc(0.0000000000000001)", AngleMode::Rad).unwrap(),
            1e16,
            1e-9,
        );
        assert!(ev("cot(90)").abs() < 1e-15);
        rel_close(ev("csc(90)"), 1.0, 1e-12);
        // Conversion ratio-first: no intermediate overflow.
        rel_close(ev("rad(1e308)"), 1.7453292519943295e306, 1e-12);
        rel_close(ev("deg(1e306)"), 5.729577951308232e307, 1e-12);
        let s = ev("sin(1e308)");
        assert!((-1.0..=1.0).contains(&s));
        rel_close(ev("deg(rad(123))"), 123.0, 1e-12);
        // sinc at integer/huge arguments.
        assert_eq!(ev("sinc(1e308)"), 0.0);
        assert_eq!(ev("sinc(-1e308)"), 0.0);
        assert_eq!(ev("sinc(9007199254740992)"), 0.0);
        rel_close(
            evaluate("sinc(0.5)", AngleMode::Rad).unwrap(),
            2.0 / std::f64::consts::PI,
            1e-12,
        );
        // erf/erfc ranges and tail accuracy.
        assert_eq!(evaluate("erf(6)", AngleMode::Rad).unwrap(), 1.0);
        assert_eq!(evaluate("erf(-6)", AngleMode::Rad).unwrap(), -1.0);
        assert_eq!(evaluate("erfc(-6)", AngleMode::Rad).unwrap(), 2.0);
        rel_close(
            evaluate("erfc(6)", AngleMode::Rad).unwrap(),
            2.1519736712498913e-17,
            1e-12,
        );
        rel_close(
            evaluate("erfc(3)", AngleMode::Rad).unwrap(),
            2.209049699858544e-5,
            1e-12,
        );
        let mut rng = Lcg(0xFEED);
        for _ in 0..200 {
            let x = rng.unit() * 8.0 - 4.0;
            let e = erf(x);
            let c = erfc(x);
            assert!((-1.0..=1.0).contains(&e));
            assert!((0.0..=2.0).contains(&c));
            assert!((e + c - 1.0).abs() < 3e-7, "erf+erfc at {x}");
        }
    }

    #[test]
    fn proof_gamma_beta_family_extremes() {
        let evr = |s: &str| evaluate(s, AngleMode::Rad).unwrap();
        assert!((evr("lgamma(5e-324)") - 744.4400719213812).abs() < 1e-9);
        assert!((evr("lgamma(1e-300)") - 690.7755278982137).abs() < 1e-9);
        assert_eq!(
            evaluate("gamma(5e-324)", AngleMode::Rad),
            Err(CalcError::Overflow)
        );
        assert!(lgamma(f64::NAN).is_err());
        assert_eq!(lgamma(f64::INFINITY), Err(CalcError::Overflow));
        rel_close(evr("gamma(0.5)"), std::f64::consts::PI.sqrt(), 1e-12);
        // Beta across regimes.
        rel_close(evr("beta(2,3)"), 1.0 / 12.0, 1e-12);
        assert_eq!(
            evaluate("beta(5e-324,1)", AngleMode::Rad),
            Err(CalcError::Overflow)
        );
        assert_eq!(
            evaluate("beta(1,5e-324)", AngleMode::Rad),
            Err(CalcError::Overflow)
        );
        assert_eq!(evr("beta(1e308,1e308)"), 0.0);
        rel_close(evr("beta(0.5,1e308)"), 1.772453850905516e-154, 1e-9);
        assert!(evaluate("beta(-1,2)", AngleMode::Rad).is_err());
        // Incomplete gamma/beta at tiny and huge shapes.
        assert!((evr("gammainc(5e-324,1)") - 1.0).abs() < 1e-12);
        rel_close(evr("gammainc(1,2)"), 1.0 - (-2.0f64).exp(), 1e-12);
        assert!((evr("gammainc(1e308,1e308)") - 0.5).abs() < 1e-6);
        assert!((evr("gammainc(10000000,10000000)") - 0.5).abs() < 1e-4);
        assert_eq!(evr("gammainc(2,0)"), 0.0);
        assert!((evr("ibeta(0.5,5e-324,5e-324)") - 0.5).abs() < 1e-12);
        assert_eq!(evr("ibeta(0.5,1e308,1e308)"), 0.5);
        assert_eq!(evr("ibeta(0.4,1e308,1e308)"), 0.0);
        assert_eq!(evr("ibeta(0.6,1e308,1e308)"), 1.0);
        assert_eq!(evr("ibeta(0,2,3)"), 0.0);
        assert_eq!(evr("ibeta(1,2,3)"), 1.0);
        // Seeded symmetry/monotonicity invariants.
        let mut rng = Lcg(0xABCD);
        for _ in 0..60 {
            let a = 0.05 + rng.unit() * 20.0;
            let b = 0.05 + rng.unit() * 20.0;
            let x = 0.01 + rng.unit() * 0.98;
            let lhs = evr(&format!("ibeta({x:e},{a:e},{b:e})"));
            let rhs = evr(&format!("ibeta({:e},{b:e},{a:e})", 1.0 - x));
            assert!((lhs + rhs - 1.0).abs() < 1e-9, "ibeta symmetry {a} {b} {x}");
            let beta_ab = evr(&format!("beta({a:e},{b:e})"));
            let beta_ba = evr(&format!("beta({b:e},{a:e})"));
            rel_close(beta_ab, beta_ba, 1e-12);
            let g1 = evr(&format!("gammainc({a:e},{x:e})"));
            let g2 = evr(&format!("gammainc({a:e},{:e})", x + 1.0));
            assert!(g2 >= g1 - 1e-12, "gammainc monotone");
            assert!((0.0..=1.0).contains(&g1));
        }
        // Harmonic: asymptotic route matches direct sum and
        // the known large value without a 10^7-term loop.
        let direct: f64 = (1..=1000u64).rev().map(|k| 1.0 / k as f64).sum();
        rel_close(evr("harmonic(1000)"), direct, 1e-13);
        assert!((evr("harmonic(10000000)") - 16.69531136585985).abs() < 1e-11);
        assert_eq!(evr("harmonic(0)"), 0.0);
    }

    #[test]
    fn proof_roundto_lerp_clamp_extremes() {
        assert_eq!(ev("roundto(1e308,15)"), 1e308);
        assert_eq!(ev("roundto(-1e308,15)"), -1e308);
        assert_eq!(ev("roundto(3.14159,2)"), 3.14);
        assert_eq!(ev("roundto(1234.5,-2)"), 1200.0);
        assert_eq!(ev("roundto(5e-324,15)"), 0.0);
        assert!(ev("roundto(1.7976931348623157e308,-15)").is_finite());
        assert_eq!(ev("lerp(5,5,1e308)"), 5.0);
        assert_eq!(ev("lerp(0,10,0.25)"), 2.5);
        assert_eq!(ev("lerp(1e308,-1e308,0.5)"), 0.0);
        assert_eq!(ev("lerp(2,3,0)"), 2.0);
        assert_eq!(ev("lerp(2,3,1)"), 3.0);
        assert_eq!(ev("lerp(0,1,1e308)"), 1e308);
        assert!(evaluate("lerp(0,2,1e308)", AngleMode::Deg).is_err());
        assert_eq!(ev("clamp(5,0,1)"), 1.0);
        assert!(evaluate("clamp(5,1,0)", AngleMode::Deg).is_err());
    }

    #[test]
    fn proof_factorization_and_number_theory_seeded() {
        // Reconstruction invariant, including near 2^64 where
        // the Pollard-rho polynomial addition used to overflow.
        let cases: Vec<u64> = vec![
            2,
            360,
            999_983 * 999_979,
            4_294_967_291u64 * 4_294_967_279,
            u64::MAX,
            18_446_744_073_709_551_557,
        ];
        for n in cases {
            let factors = prime_factorization(n).expect("factorisation");
            let mut product: u128 = 1;
            let mut last = 0u64;
            for (p, e) in &factors {
                assert!(*p > last, "factors sorted");
                last = *p;
                for _ in 0..*e {
                    product *= *p as u128;
                }
            }
            assert_eq!(product, n as u128, "reconstruct {n}");
        }
        assert_eq!(
            prime_factorization(u64::MAX),
            Some(vec![
                (3, 1),
                (5, 1),
                (17, 1),
                (257, 1),
                (641, 1),
                (65537, 1),
                (6700417, 1)
            ])
        );
        let mut rng = Lcg(0x5EED);
        for _ in 0..40 {
            let n = 2 + rng.below(1_000_000_000_000);
            let factors = prime_factorization(n).expect("factorisation");
            let product: u128 = factors.iter().map(|(p, e)| (*p as u128).pow(*e)).product();
            assert_eq!(product, n as u128);
        }
        // Brute-force oracles for the arithmetic functions.
        for n in 1..=120u64 {
            let totient = (1..=n)
                .filter(|k| {
                    let (mut a, mut b) = (*k, n);
                    while b != 0 {
                        (a, b) = (b, a % b);
                    }
                    a == 1
                })
                .count();
            assert_eq!(ev(&format!("totient({n})")), totient as f64);
            let divcount = (1..=n).filter(|d| n % d == 0).count();
            assert_eq!(ev(&format!("divcount({n})")), divcount as f64);
            let divsum: u64 = (1..=n).filter(|d| n % d == 0).sum();
            assert_eq!(ev(&format!("divsum({n})")), divsum as f64);
        }
        for _ in 0..80 {
            let a = rng.below(100_000) as i64 - 50_000;
            let b = rng.below(100_000) as i64 - 50_000;
            if a == 0 && b == 0 {
                continue;
            }
            let (mut x, mut y) = (a.unsigned_abs(), b.unsigned_abs());
            while y != 0 {
                (x, y) = (y, x % y);
            }
            assert_eq!(ev(&format!("gcd({a},{b})")), x as f64);
            if a != 0 && b != 0 {
                let lcm = a.unsigned_abs() / x * b.unsigned_abs();
                assert_eq!(ev(&format!("lcm({a},{b})")), lcm as f64);
            }
            // powmod / modinv against i128 oracle.
            let m = 2 + rng.below(10_000) as i128;
            let base = rng.below(10_000) as i128;
            let exp = rng.below(50) as u32;
            let mut oracle: i128 = 1 % m;
            for _ in 0..exp {
                oracle = oracle * base % m;
            }
            assert_eq!(ev(&format!("powmod({base},{exp},{m})")), oracle as f64);
            // ncr/npr against exact u128 arithmetic.
            let n = rng.below(31);
            let r = rng.below(n + 1);
            let mut comb: u128 = 1;
            for i in 1..=r.min(n - r) {
                comb = comb * (n - r.min(n - r) + i) as u128 / i as u128;
            }
            assert_eq!(ev(&format!("ncr({n},{r})")), comb as f64);
        }
    }

    #[test]
    fn proof_format_roundtrip_seeded() {
        let mut rng = Lcg(0xF00D);
        for _ in 0..500 {
            let v = rng.wild();
            assert_eq!(plain_number(v).parse::<f64>().unwrap(), v);
            assert!(!format_number(v).is_empty());
        }
        assert_eq!(plain_number(f64::INFINITY), "Error");
        assert_eq!(plain_number(f64::NAN), "Error");
        assert_eq!(format_number(f64::NAN), "Error");
        assert_eq!(prettify("e-5"), "e - 5");
        assert_eq!(prettify("e+5"), "e + 5");
        assert_eq!(prettify("1e-5"), "1e-5");
        assert_eq!(prettify("1e+5"), "1e+5");
        assert_eq!(prettify("2-3"), "2 - 3");
    }

    #[test]
    fn proof_seeded_expression_fuzz_never_panics() {
        // Token soup: any Ok must be finite, any Err typed;
        // the assertion is that we return at all (no panic,
        // no stack overflow, no hang) across hostile shapes.
        const TOKENS: &[&str] = &[
            "1", "2.5", "1e308", "5e-324", "pi", "e", "x", "+", "-", "*", "/", "^", "!", "%", "(",
            ")", ",", "sin", "sqrt", "min", "max", "median", "gamma", "mod", "−", "√", "×", "÷",
            "π", "0", "999", "ln", "clamp", "product", "sum", " ", "1,234", "0x", "..", "e5", "_",
            "inf", "NaN",
        ];
        let mut rng = Lcg(0xDEADBEEF);
        for case in 0..3000 {
            let len = 1 + rng.below(24) as usize;
            let mut expr = String::new();
            for _ in 0..len {
                expr.push_str(TOKENS[rng.below(TOKENS.len() as u64) as usize]);
            }
            for mode in [AngleMode::Deg, AngleMode::Rad] {
                if let Ok(v) = evaluate(&expr, mode) {
                    assert!(v.is_finite(), "case {case}: {expr} -> {v}");
                }
                let x = [f64::NAN, f64::INFINITY, 0.0, -1.5, 1e308][case % 5];
                if let Ok(v) = evaluate_with_x(&expr, mode, x) {
                    assert!(v.is_finite(), "case {case} x={x}: {expr} -> {v}");
                }
            }
        }
        // Structured hostile function calls at extreme args.
        for f in [
            "sin", "cos", "tan", "asin", "ln", "sqrt", "exp", "gamma", "lgamma", "digamma", "zeta",
            "erf", "erfc", "sinc", "sinh", "coth", "lambertw", "besseli0", "harmonic", "fib",
            "isprime", "totient", "primepi", "airyai", "ellipk", "eta",
        ] {
            for arg in [
                "0",
                "-0",
                "1",
                "-1",
                "5e-324",
                "-5e-324",
                "1e308",
                "-1e308",
                "0.5",
                "-0.5",
                "171",
                "10000000",
                "9007199254740992",
            ] {
                if let Ok(v) = evaluate(&format!("{f}({arg})"), AngleMode::Rad) {
                    assert!(v.is_finite(), "{f}({arg}) -> {v}");
                }
            }
        }
    }

    // ---- #768 numeric correctness corpus. Every reference
    // value below was computed outside this crate with Python
    // mpmath at mp.dps = 50 on the *exact binary64 value* of
    // the input literal (`mpf(float("1.5707963"))` is exact),
    // then rounded to the nearest f64. Each row names the call
    // that produced it, so a reviewer can re-run it. Tolerances
    // are relative unless an absolute floor is given (needed
    // where the true value is near a zero of the function).

    /// `|got - want| <= max(rel * |want|, abs)`, and finite.
    fn ref_close(case: &str, got: f64, want: f64, rel: f64, abs: f64, source: &str) {
        let err = (got - want).abs();
        assert!(
            got.is_finite() && err <= (rel * want.abs()).max(abs),
            "{case}: got {got:e}, reference {want:e} [{source}], \
             error {err:e} exceeds rel {rel:e} / abs {abs:e}"
        );
    }

    /// (expression, reference, rel tol, abs floor, source).
    type RefCase = (&'static str, f64, f64, f64, &'static str);

    fn check_corpus(mode: AngleMode, cases: &[RefCase]) {
        for &(expr, want, rel, abs, source) in cases {
            let got = evaluate(expr, mode).unwrap_or_else(|e| panic!("{expr}: {e}"));
            ref_close(expr, got, want, rel, abs, source);
        }
    }

    #[test]
    fn reference_corpus_trig_near_singularities_rad() {
        // libm-quality kernels on exact inputs: 1e-14 relative
        // (a few ulps). Near the poles the f64 input itself is
        // the reference input, so the steep condition number
        // (~6e7 at 1.5707963) does not enter the comparison.
        let cases: &[RefCase] = &[
            (
                "tan(1.5707963)",
                37320539.634354815,
                1e-14,
                0.0,
                "mp.tan(mpf(1.5707963))",
            ),
            (
                "tan(-1.5707963)",
                -37320539.634354815,
                1e-14,
                0.0,
                "mp.tan(mpf(-1.5707963))",
            ),
            // pi/2 in f64 is below the true pole, so tan is a
            // huge finite value, not a domain error (the pole
            // is not representable in radians).
            (
                "tan(pi/2)",
                1.633123935319537e16,
                1e-14,
                0.0,
                "mp.tan(mpf(math.pi)/2)",
            ),
            (
                "sec(1.5707963)",
                37320539.63435483,
                1e-14,
                0.0,
                "mp.sec(mpf(1.5707963))",
            ),
            (
                "cot(1e-8)",
                99999999.99999999,
                1e-14,
                0.0,
                "mp.cot(mpf(1e-8))",
            ),
            (
                "csc(3.14159265)",
                278567591.97176385,
                1e-14,
                0.0,
                "mp.csc(mpf(3.14159265))",
            ),
            (
                "sin(pi)",
                1.2246467991473532e-16,
                1e-14,
                0.0,
                "mp.sin(mpf(math.pi))",
            ),
            (
                "cos(pi/2)",
                6.123233995736766e-17,
                1e-14,
                0.0,
                "mp.cos(mpf(math.pi)/2)",
            ),
            ("tan(1e-300)", 1e-300, 1e-14, 0.0, "mp.tan(mpf(1e-300))"),
            (
                "asin(0.9999999999)",
                1.5707821846586878,
                1e-14,
                0.0,
                "mp.asin(mpf(0.9999999999))",
            ),
            (
                "acos(-0.9999999999)",
                3.1415785114535844,
                1e-14,
                0.0,
                "mp.acos(mpf(-0.9999999999))",
            ),
            (
                "atan(1e10)",
                1.5707963266948965,
                1e-14,
                0.0,
                "mp.atan(mpf(1e10))",
            ),
            (
                "atanh(0.9999999999)",
                11.859499013855018,
                1e-14,
                0.0,
                "mp.atanh(mpf(0.9999999999))",
            ),
            (
                "acosh(1.0000000001)",
                1.4142136208675862e-5,
                1e-14,
                0.0,
                "mp.acosh(mpf(1.0000000001))",
            ),
        ];
        check_corpus(AngleMode::Rad, cases);
    }

    #[test]
    fn reference_corpus_trig_near_singularities_deg() {
        // Degree mode rounds x*pi/180 once in f64 (relative
        // 1.1e-16), amplified by the condition number
        // |x f'(x)/f(x)| (~9e5 for tan at 89.9999 deg, ~1.8e6
        // for sin at 179.9999 deg). 1e-9 covers that with margin;
        // the reference uses the exact degree value.
        let cases: &[RefCase] = &[
            (
                "tan(89.9999)",
                572957.7951112213,
                1e-9,
                0.0,
                "mp.tan(mpf(89.9999)*mp.pi/180)",
            ),
            (
                "tan(-89.99)",
                -5729.577893127659,
                1e-9,
                0.0,
                "mp.tan(mpf(-89.99)*mp.pi/180)",
            ),
            (
                "cot(0.0001)",
                572957.7951302414,
                1e-9,
                0.0,
                "mp.cot(mpf(0.0001)*mp.pi/180)",
            ),
            (
                "sin(179.9999)",
                1.7453292520513824e-6,
                1e-9,
                0.0,
                "mp.sin(mpf(179.9999)*mp.pi/180)",
            ),
        ];
        check_corpus(AngleMode::Deg, cases);
    }

    #[test]
    fn reference_corpus_erf_erfc() {
        // Series / continued-fraction kernels claim full f64
        // accuracy; 1e-14 relative is ~45 ulps of slack.
        let cases: &[RefCase] = &[
            (
                "erf(1e-10)",
                1.1283791670955126e-10,
                1e-14,
                0.0,
                "mp.erf(mpf(1e-10))",
            ),
            (
                "erf(0.5)",
                0.5204998778130465,
                1e-14,
                0.0,
                "mp.erf(mpf(0.5))",
            ),
            (
                "erf(-0.3)",
                -0.3286267594591274,
                1e-14,
                0.0,
                "mp.erf(mpf(-0.3))",
            ),
            // 1.5 is the series / continued-fraction seam.
            (
                "erf(1.5)",
                0.9661051464753108,
                1e-14,
                0.0,
                "mp.erf(mpf(1.5))",
            ),
            (
                "erf(1.5000001)",
                0.9661051583683379,
                1e-14,
                0.0,
                "mp.erf(mpf(1.5000001))",
            ),
            (
                "erf(2.5)",
                0.999593047982555,
                1e-14,
                0.0,
                "mp.erf(mpf(2.5))",
            ),
            ("erf(4)", 0.9999999845827421, 1e-14, 0.0, "mp.erf(mpf(4))"),
            (
                "erfc(0.1)",
                0.887537083981715,
                1e-14,
                0.0,
                "mp.erfc(mpf(0.1))",
            ),
            (
                "erfc(1.5)",
                0.033894853524689274,
                1e-14,
                0.0,
                "mp.erfc(mpf(1.5))",
            ),
            (
                "erfc(-2)",
                1.9953222650189528,
                1e-14,
                0.0,
                "mp.erfc(mpf(-2))",
            ),
            (
                "erfc(10)",
                2.088487583762545e-45,
                1e-13,
                0.0,
                "mp.erfc(mpf(10))",
            ),
            (
                "erfc(26)",
                5.663192408856143e-296,
                1e-13,
                0.0,
                "mp.erfc(mpf(26))",
            ),
        ];
        check_corpus(AngleMode::Rad, cases);
    }

    #[test]
    fn reference_corpus_lgamma_gamma() {
        // Lanczos (g = 7, 9 terms) is ~1e-15 relative in Gamma,
        // i.e. ~1e-15 *absolute* in lgamma: near lgamma's zeros
        // at 1 and 2 only an absolute floor is meaningful.
        let cases: &[RefCase] = &[
            (
                "lgamma(1e-5)",
                11.512919692895826,
                1e-14,
                0.0,
                "mp.loggamma(mpf(1e-5))",
            ),
            (
                "lgamma(0.5)",
                0.5723649429247001,
                1e-14,
                0.0,
                "mp.loggamma(mpf(0.5))",
            ),
            (
                "lgamma(1.5)",
                -0.12078223763524522,
                1e-13,
                0.0,
                "mp.loggamma(mpf(1.5))",
            ),
            (
                "lgamma(3.7)",
                1.428072326665388,
                1e-14,
                0.0,
                "mp.loggamma(mpf(3.7))",
            ),
            (
                "lgamma(100)",
                359.1342053695754,
                1e-14,
                0.0,
                "mp.loggamma(mpf(100))",
            ),
            (
                "lgamma(1e10)",
                220258509288.81058,
                1e-14,
                0.0,
                "mp.loggamma(mpf(1e10))",
            ),
            (
                "lgamma(1e300)",
                6.897755278982137e302,
                1e-14,
                0.0,
                "mp.loggamma(mpf(1e300))",
            ),
            (
                "lgamma(2.5e305)",
                1.7555118602376452e308,
                1e-14,
                0.0,
                "mp.loggamma(mpf(2.5e305))",
            ),
            (
                "lgamma(1.0000001)",
                -5.772155829918507e-8,
                0.0,
                1e-14,
                "mp.loggamma(mpf(1.0000001))",
            ),
            (
                "lgamma(1.9999999)",
                -4.2278430309861296e-8,
                0.0,
                1e-14,
                "mp.loggamma(mpf(1.9999999))",
            ),
            (
                "gamma(0.5)",
                1.772453850905516,
                1e-14,
                0.0,
                "mp.gamma(mpf(0.5))",
            ),
            (
                "gamma(-1.5)",
                2.363271801207355,
                1e-14,
                0.0,
                "mp.gamma(mpf(-1.5))",
            ),
            // gamma is exp(lgamma): the ~1e-16 relative error of
            // lgamma(170.5) ~ 706 becomes ~1e-13 relative after
            // exp (observed 2.2e-13). Inherent to the log-space
            // route, invisible in the 12-digit display; pinned
            // at 1e-12 rather than hidden.
            (
                "gamma(170.5)",
                5.56209241456e305,
                1e-12,
                0.0,
                "mp.gamma(mpf(170.5))",
            ),
        ];
        check_corpus(AngleMode::Rad, cases);
    }

    #[test]
    fn reference_corpus_statistics() {
        // Population statistics over exact f64 inputs; the
        // reference is mpmath fsum/sqrt at 50 digits on those
        // exact values. 4e-16 relative is two ulps.
        let cases: &[RefCase] = &[
            ("mean(0.1,0.2,0.3)", 0.2, 4e-16, 0.0, "mp.fsum(xs)/3"),
            ("variance(1,2,3,4)", 1.25, 4e-16, 0.0, "mp.fsum((x-m)**2)/4"),
            // Large common offset: a naive sum-of-squares
            // formula cancels catastrophically here.
            (
                "stdev(1000000001,1000000002,1000000003)",
                0.816496580927726,
                4e-16,
                0.0,
                "mp.sqrt(mp.fsum((x-m)**2)/3)",
            ),
            (
                "stdev(0.1,0.2,0.3,0.4)",
                0.11180339887498948,
                4e-16,
                0.0,
                "mp.sqrt(mp.fsum((x-m)**2)/4)",
            ),
            (
                "variance(0.1,0.2,0.3,0.4)",
                0.0125,
                4e-16,
                0.0,
                "mp.fsum((x-m)**2)/4",
            ),
            (
                "variance(1000000000000001,1000000000000003)",
                1.0,
                4e-16,
                0.0,
                "mp.fsum((x-m)**2)/2",
            ),
            (
                "median(0.1,0.2,0.3,0.4)",
                0.25,
                4e-16,
                0.0,
                "(mpf(0.2)+mpf(0.3))/2",
            ),
            ("geomean(1,10,100)", 10.0, 4e-16, 0.0, "mp.cbrt(1*10*100)"),
            (
                "geomean(0.5,0.3)",
                0.3872983346207417,
                4e-16,
                0.0,
                "mp.sqrt(mpf(0.5)*mpf(0.3))",
            ),
            (
                "harmmean(1,2,4)",
                1.7142857142857142,
                4e-16,
                0.0,
                "3/(1/mpf(1)+1/mpf(2)+1/mpf(4))",
            ),
            (
                "rms(3,4)",
                3.5355339059327378,
                4e-16,
                0.0,
                "mp.sqrt((9+16)/mpf(2))",
            ),
            (
                "rms(1e-200,2e-200)",
                1.5811388300841897e-200,
                4e-16,
                0.0,
                "mp.sqrt((a**2+b**2)/2)",
            ),
        ];
        check_corpus(AngleMode::Rad, cases);
    }

    #[test]
    fn reference_corpus_domain_errors_are_errors_not_nan() {
        // Out-of-domain real inputs must surface as a named
        // CalcError::Domain, never as a NaN result.
        for (mode, expr) in [
            (AngleMode::Rad, "ln(-1)"),
            (AngleMode::Rad, "ln(0)"),
            (AngleMode::Rad, "log(-5)"),
            (AngleMode::Rad, "log2(0)"),
            (AngleMode::Rad, "log10(-1e-300)"),
            (AngleMode::Rad, "log1p(-1)"),
            (AngleMode::Rad, "sqrt(-4)"),
            (AngleMode::Rad, "asin(2)"),
            (AngleMode::Rad, "asin(1.0000000000000002)"),
            (AngleMode::Rad, "acos(-1.5)"),
            (AngleMode::Rad, "acosh(0.5)"),
            (AngleMode::Rad, "atanh(1)"),
            (AngleMode::Rad, "asec(0.5)"),
            (AngleMode::Rad, "acsc(-0.5)"),
            (AngleMode::Rad, "lgamma(-1)"),
            (AngleMode::Rad, "lgamma(0)"),
            (AngleMode::Rad, "geomean(-1,4)"),
            (AngleMode::Deg, "tan(90)"),
            (AngleMode::Deg, "tan(-270)"),
            (AngleMode::Deg, "sec(450)"),
            (AngleMode::Deg, "cot(180)"),
            (AngleMode::Deg, "csc(0)"),
        ] {
            match evaluate(expr, mode) {
                Err(CalcError::Domain(_)) => {}
                other => panic!("{expr} ({mode:?}): expected a domain error, got {other:?}"),
            }
        }
    }
}
