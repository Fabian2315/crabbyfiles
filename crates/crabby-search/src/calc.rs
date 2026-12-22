//! Small arithmetic evaluator for the calculator provider:
//! `+ - * / % ^`, parentheses, unary minus, postfix `%`
//! (percent) and `!` (factorial), implicit multiplication
//! (`2(3+4)`, `2pi`, `3 sqrt(4)`), scientific notation
//! (`1.5e3`), constants `pi`/`e`/`tau`, and
//! `sqrt/abs/round/floor/ceil/ln/log2/log10/exp/sin/cos/tan/
//! asin/acos/atan`. No variables, no units — the full Crabby
//! Calculator owns those; this is the overlay's quick-answer
//! path. Pure Rust, zero dependencies.
//!
//! Hostile-input bounds: expressions over
//! [`MAX_EXPR_CHARS`] chars and nesting deeper than
//! [`MAX_DEPTH`] (parentheses, functions, unary chains,
//! power chains) are rejected instead of recursing until
//! the stack overflows — the query box must never crash the
//! overlay. Precedence follows mathematics: `-2^2 = -4`,
//! `2^-2 = 0.25`, `^` is right-associative.

pub const MAX_EXPR_CHARS: usize = 512;
pub const MAX_DEPTH: usize = 64;

const FUNCTIONS: &[&str] = &[
    "sqrt", "abs", "round", "floor", "ceil", "ln", "log2", "log10", "exp", "sin", "cos", "tan",
    "asin", "acos", "atan",
];

/// Evaluate `expr`; `None` if it is not a well-formed
/// arithmetic expression (so plain search text never becomes a
/// bogus calculator result).
pub fn evaluate(expr: &str) -> Option<f64> {
    if expr.chars().count() > MAX_EXPR_CHARS {
        return None;
    }
    let s = expr.trim_matches([' ', '\t']);
    let s = s.strip_prefix('=').unwrap_or(s).trim_matches([' ', '\t']);
    if s.starts_with('=') {
        return None; // one leading '=' only; '==' is not math
    }
    if s.is_empty() {
        return None;
    }
    // No digit requirement: `cos(pi)` and `ln(e)` are math
    // with no digit in them. The parser itself rejects every
    // unknown name, so plain search text still returns None;
    // `looks_like_math` separately keeps a bare `pi`/`e` from
    // becoming an answer card.
    if s.chars().any(|c| c.is_control() && c != '\t') {
        return None;
    }
    let mut p = Parser {
        chars: s.chars().collect(),
        pos: 0,
        depth: 0,
        implicit_digit_ok: false,
    };
    let v = p.expr()?;
    p.ws();
    if p.pos != p.chars.len() || !v.is_finite() {
        return None;
    }
    Some(v)
}

/// True when the query looks like arithmetic worth offering as
/// a calculator result (contains an operator or a function, so
/// a bare number stays a search).
pub fn looks_like_math(query: &str) -> bool {
    if query.chars().count() > MAX_EXPR_CHARS {
        return false;
    }
    let q = query.trim_matches([' ', '\t']);
    if q.starts_with('=') {
        return evaluate(q).is_some();
    }
    let has_op = q
        .chars()
        .any(|c| "+-*/^%()!\u{00d7}\u{00f7}\u{2212}".contains(c));
    let has_fn = FUNCTIONS.iter().any(|f| contains_ascii_ci(q, f));
    (has_op || has_fn) && evaluate(q).is_some()
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

/// Format a result the way the overlay shows/copies it.
pub fn format_result(v: f64) -> String {
    if !v.is_finite() {
        return if v.is_nan() {
            "not a number".into()
        } else if v > 0.0 {
            "infinity".into()
        } else {
            "-infinity".into()
        };
    }
    if v == 0.0 {
        return "0".into(); // never "-0"
    }
    if v == v.trunc() && v.abs() < 1e15 {
        return format!("{}", v as i64);
    }
    // Magnitudes the fixed form would render as 0 or as a
    // wall of false-precision digits use scientific notation.
    if !(1e-10..1e15).contains(&v.abs()) {
        let s = format!("{v:.10e}");
        if let Some((mantissa, exp)) = s.split_once('e') {
            let mantissa = mantissa.trim_end_matches('0').trim_end_matches('.');
            return format!("{mantissa}e{exp}");
        }
        return s;
    }
    let mut s = format!("{v:.10}");
    while s.contains('.') && s.ends_with('0') {
        s.pop();
    }
    if s.ends_with('.') {
        s.pop();
    }
    s
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
    depth: usize,
    /// Set when the last atom ended in `)` or `!`, so a
    /// following number multiplies implicitly (`(2)3`,
    /// `sqrt(4)2`, `3!2`) the way `(2)(3)` already did. A
    /// bare `2 3` stays invalid: two numbers are not a
    /// product anyone typed on purpose.
    implicit_digit_ok: bool,
}

impl Parser {
    fn ws(&mut self) {
        // ASCII space/tab only: a NBSP or other Unicode space
        // inside an expression is spoofed spacing, not math.
        while self.pos < self.chars.len() && matches!(self.chars[self.pos], ' ' | '\t') {
            self.pos += 1;
        }
    }
    fn peek(&mut self) -> Option<char> {
        self.ws();
        self.chars.get(self.pos).copied()
    }
    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    /// Depth guard for every recursive descent step.
    fn nested<T>(&mut self, f: impl FnOnce(&mut Self) -> Option<T>) -> Option<T> {
        if self.depth >= MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        let out = f(self);
        self.depth -= 1;
        out
    }
    fn expr(&mut self) -> Option<f64> {
        let mut v = self.term()?;
        loop {
            if self.eat('+') {
                v += self.term()?;
            } else if self.eat('-') || self.eat('\u{2212}') {
                v -= self.term()?;
            } else {
                return Some(v);
            }
        }
    }
    fn term(&mut self) -> Option<f64> {
        let mut v = self.unary()?;
        loop {
            if self.eat('*') || self.eat('\u{00d7}') || self.eat_multiply_x() {
                v *= self.unary()?;
            } else if self.eat('/') || self.eat('\u{00f7}') {
                let d = self.unary()?;
                if d == 0.0 {
                    return None;
                }
                v /= d;
            } else if self.peek() == Some('%') {
                // Ambiguous: binary modulo vs postfix percent.
                // `a % b` (space after) is modulo; `a%` at end or
                // before an operator is percent, handled in atom.
                let save = self.pos;
                self.pos += 1;
                let spaced = self
                    .chars
                    .get(self.pos)
                    .is_some_and(|c| matches!(c, ' ' | '\t'));
                if spaced {
                    let d = self.unary()?;
                    if d == 0.0 {
                        return None;
                    }
                    v %= d;
                } else {
                    self.pos = save;
                    return Some(v);
                }
            } else if self.starts_implicit_factor() {
                // `2(3+4)`, `2pi`, `(2)(3)`, `3 sqrt(4)`.
                v *= self.unary()?;
            } else {
                return Some(v);
            }
        }
    }
    /// `2x3` / `2 x 3` multiply; an `x` not followed by a
    /// value start is not consumed (so `2x` stays invalid
    /// rather than silently becoming `2`).
    fn eat_multiply_x(&mut self) -> bool {
        if !matches!(self.peek(), Some('x' | 'X')) {
            return false;
        }
        let rest = &self.chars[self.pos + 1..];
        let start = rest
            .iter()
            .position(|c| !matches!(c, ' ' | '\t'))
            .unwrap_or(rest.len());
        // A signed factor counts (`2x-3` like `2*-3`): skip
        // one sign before judging the value start.
        let start = if matches!(rest.get(start), Some('-' | '+' | '\u{2212}')) {
            let after = start + 1;
            after
                + rest[after..]
                    .iter()
                    .position(|c| !matches!(c, ' ' | '\t'))
                    .unwrap_or(rest.len() - after)
        } else {
            start
        };
        let value_start = match rest.get(start) {
            Some(c) if c.is_ascii_digit() || *c == '.' || *c == '(' => true,
            Some(c) if c.is_ascii_alphabetic() => {
                let word: String = rest[start..]
                    .iter()
                    .take_while(|c| c.is_ascii_alphanumeric())
                    .collect::<String>()
                    .to_ascii_lowercase();
                matches!(word.as_str(), "pi" | "e" | "tau") || FUNCTIONS.contains(&word.as_str())
            }
            _ => false,
        };
        if value_start {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn starts_implicit_factor(&mut self) -> bool {
        match self.peek() {
            Some('(') => true,
            Some(c) if (c.is_ascii_digit() || c == '.') && self.implicit_digit_ok => true,
            Some(c) if c.is_ascii_alphabetic() => {
                // Only known constants/functions multiply
                // implicitly; unknown names stay invalid.
                let rest: String = self.chars[self.pos..]
                    .iter()
                    .take_while(|c| c.is_ascii_alphanumeric())
                    .collect::<String>()
                    .to_ascii_lowercase();
                matches!(rest.as_str(), "pi" | "e" | "tau") || FUNCTIONS.contains(&rest.as_str())
            }
            _ => false,
        }
    }
    /// Unary sign binds looser than power: `-2^2 = -(2^2)`.
    fn unary(&mut self) -> Option<f64> {
        if self.eat('-') || self.eat('\u{2212}') {
            let v = self.nested(|p| p.unary())?;
            Some(-v)
        } else if self.eat('+') {
            self.nested(|p| p.unary())
        } else {
            self.power()
        }
    }
    fn power(&mut self) -> Option<f64> {
        let base = self.atom()?;
        if self.eat('^') {
            // Right-associative; exponent may itself be signed
            // (`2^-2`) and a power chain (`2^3^2`).
            let exp = self.nested(|p| p.unary())?;
            Some(base.powf(exp))
        } else {
            Some(base)
        }
    }
    fn atom(&mut self) -> Option<f64> {
        let mut group_like = false;
        let mut v = match self.peek()? {
            '(' => {
                self.pos += 1;
                let v = self.nested(|p| p.expr())?;
                if !self.eat(')') {
                    return None;
                }
                group_like = true;
                v
            }
            c if c.is_ascii_digit() || c == '.' => self.number()?,
            c if c.is_ascii_alphabetic() => {
                let start = self.pos;
                while self.pos < self.chars.len() && self.chars[self.pos].is_ascii_alphanumeric() {
                    self.pos += 1;
                }
                let name: String = self.chars[start..self.pos]
                    .iter()
                    .collect::<String>()
                    .to_ascii_lowercase();
                match name.as_str() {
                    "pi" => std::f64::consts::PI,
                    "e" => std::f64::consts::E,
                    "tau" => std::f64::consts::TAU,
                    _ if FUNCTIONS.contains(&name.as_str()) => {
                        group_like = true;
                        if !self.eat('(') {
                            return None;
                        }
                        let arg = self.nested(|p| p.expr())?;
                        if !self.eat(')') {
                            return None;
                        }
                        match name.as_str() {
                            "sqrt" => arg.sqrt(),
                            "abs" => arg.abs(),
                            "round" => arg.round(),
                            "floor" => arg.floor(),
                            "ceil" => arg.ceil(),
                            "ln" => arg.ln(),
                            "log2" => arg.log2(),
                            "log10" => arg.log10(),
                            "exp" => arg.exp(),
                            "sin" => arg.sin(),
                            "cos" => arg.cos(),
                            "tan" => arg.tan(),
                            "asin" => arg.asin(),
                            "acos" => arg.acos(),
                            _ => arg.atan(),
                        }
                    }
                    _ => return None,
                }
            }
            _ => return None,
        };
        // Postfix percent / factorial, chainable (`50%%`,
        // `3!%`). Percent is skipped when it is really the
        // spaced modulo operator (`10 % 3`), which term()
        // owns.
        loop {
            match self.peek() {
                Some('%') => {
                    let save = self.pos;
                    self.pos += 1;
                    // Spaced modulo needs space on both sides
                    // (`5 % -3`, `5 % pi`); `50% + 3` (no space
                    // before %) stays percent-then-add.
                    let spaced_before = save > 0 && matches!(self.chars[save - 1], ' ' | '\t');
                    let spaced_mod = self
                        .chars
                        .get(save + 1)
                        .is_some_and(|c| matches!(c, ' ' | '\t'));
                    let next_is_value = match self.peek() {
                        Some(c)
                            if c.is_ascii_digit()
                                || matches!(c, '.' | '(' | '-' | '+' | '\u{2212}') =>
                        {
                            true
                        }
                        Some(c) if c.is_ascii_alphabetic() => {
                            let word: String = self.chars[self.pos..]
                                .iter()
                                .take_while(|c| c.is_ascii_alphanumeric())
                                .collect::<String>()
                                .to_ascii_lowercase();
                            matches!(word.as_str(), "pi" | "e" | "tau")
                                || FUNCTIONS.contains(&word.as_str())
                        }
                        _ => false,
                    };
                    let next_is_plain = matches!(
                        self.peek(),
                        Some(c) if c.is_ascii_digit() || matches!(c, '.' | '(')
                    );
                    if next_is_value && spaced_mod && (spaced_before || next_is_plain) {
                        self.pos = save; // leave for term() modulo
                        break;
                    }
                    v /= 100.0;
                    group_like = false;
                }
                Some('!') => {
                    self.pos += 1;
                    v = factorial(v)?;
                    group_like = true;
                }
                _ => break,
            }
        }
        self.implicit_digit_ok = group_like;
        Some(v)
    }
    fn number(&mut self) -> Option<f64> {
        let start = self.pos;
        let mut seen_dot = false;
        let mut seen_digit = false;
        while self.pos < self.chars.len() {
            let c = self.chars[self.pos];
            if c.is_ascii_digit() {
                seen_digit = true;
                self.pos += 1;
            } else if c == '_' || c == ',' {
                self.pos += 1;
            } else if c == '.' && !seen_dot {
                seen_dot = true;
                self.pos += 1;
            } else {
                break;
            }
        }
        if !seen_digit {
            return None;
        }
        let raw: String = self.chars[start..self.pos].iter().collect();
        if !valid_grouping(&raw) {
            return None;
        }
        let mut text: String = raw.chars().filter(|c| *c != '_' && *c != ',').collect();
        // Scientific notation, only when `e` really starts an
        // exponent; otherwise it is the constant in an
        // implicit multiplication (`2e` = 2 * e).
        if matches!(self.chars.get(self.pos), Some('e' | 'E')) {
            let mut look = self.pos + 1;
            if matches!(self.chars.get(look), Some('+' | '-')) {
                look += 1;
            }
            if self.chars.get(look).is_some_and(|c| c.is_ascii_digit()) {
                text.push('e');
                self.pos += 1;
                if matches!(self.chars.get(self.pos), Some('+' | '-')) {
                    text.push(self.chars[self.pos]);
                    self.pos += 1;
                }
                while self.chars.get(self.pos).is_some_and(|c| c.is_ascii_digit()) {
                    text.push(self.chars[self.pos]);
                    self.pos += 1;
                }
            }
        }
        text.parse::<f64>().ok()
    }
}

/// Thousands separators must actually group by thousands:
/// `1,000` and `1_000_000` are numbers, `1,2` is not
/// silently `12`.
fn valid_grouping(raw: &str) -> bool {
    let int_part = raw.split('.').next().unwrap_or(raw);
    // Separators belong to the integer part only: '.,000' and
    // '.5,0' must not silently become 0 / 0.50.
    if raw
        .split('.')
        .nth(1)
        .is_some_and(|frac| frac.contains([',', '_']))
    {
        return false;
    }
    if !int_part.contains([',', '_']) {
        return !raw.ends_with(['_', ',']);
    }
    let sep = if int_part.contains(',') { ',' } else { '_' };
    if int_part.contains(if sep == ',' { '_' } else { ',' }) {
        return false; // mixed separators
    }
    let mut groups = int_part.split(sep);
    let first = groups.next().unwrap_or("");
    if first.is_empty()
        || first.len() > 3
        || first.starts_with('0')
        || !first.chars().all(|c| c.is_ascii_digit())
    {
        return false;
    }
    groups.all(|g| g.len() == 3 && g.chars().all(|c| c.is_ascii_digit()))
        && !raw
            .split('.')
            .nth(1)
            .is_some_and(|frac| frac.contains([',', '_']))
}

fn factorial(v: f64) -> Option<f64> {
    if v < 0.0 || v != v.trunc() || v > 170.0 {
        return None;
    }
    let mut out = 1.0f64;
    let mut n = 2.0;
    while n <= v {
        out *= n;
        n += 1.0;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compound_reference_expressions() {
        for (query, expected) in [
            ("(2 + 3) * 4 - 6 / 2", 17.0), // 20 - 3
            ("2(3 + 4)^2", 98.0),          // 2 * 49
            ("sqrt(3^2 + 4^2)", 5.0),      // sqrt(9 + 16)
            ("2^3^2 / 8", 64.0),           // 2^9 / 8
            ("-3^2 + (-3)^2", 0.0),        // -9 + 9
            ("(5! / 4!) + 2", 7.0),        // 120 / 24 + 2
            ("25% * (40 + 8)", 12.0),      // 0.25 * 48
            ("(17 % 5) * 3", 6.0),         // remainder 2 times 3
        ] {
            assert_eq!(evaluate(query), Some(expected), "{query}");
        }
    }

    #[test]
    fn arithmetic() {
        assert_eq!(evaluate("2+3*4"), Some(14.0));
        assert_eq!(evaluate("(2+3)*4"), Some(20.0));
        assert_eq!(evaluate("2^10"), Some(1024.0));
        assert_eq!(evaluate("128*46"), Some(5888.0));
        assert_eq!(evaluate("-5+3"), Some(-2.0));
        assert_eq!(evaluate("sqrt(144)"), Some(12.0));
        assert_eq!(evaluate("50%"), Some(0.5));
        assert_eq!(evaluate("10 % 3"), Some(1.0));
        assert_eq!(evaluate("10% 3"), Some(1.0));
        assert_eq!(evaluate("1,000+1"), Some(1001.0));
        assert_eq!(evaluate("= 6*7"), Some(42.0));
    }

    #[test]
    fn precedence_and_implicit_multiplication() {
        assert_eq!(evaluate("-2^2"), Some(-4.0));
        assert_eq!(evaluate("(-2)^2"), Some(4.0));
        assert_eq!(evaluate("2^-2"), Some(0.25));
        assert_eq!(evaluate("2^3^2"), Some(512.0));
        assert_eq!(evaluate("2(3+4)"), Some(14.0));
        assert_eq!(evaluate("(2)(3)"), Some(6.0));
        assert_eq!(evaluate("3 sqrt(4)"), Some(6.0));
        assert_eq!(evaluate("2x3"), Some(6.0));
        assert_eq!(evaluate("2 x 3"), Some(6.0));
        assert!((evaluate("2pi").unwrap() - std::f64::consts::TAU).abs() < 1e-12);
        assert_eq!(evaluate("5!"), Some(120.0));
        assert_eq!(evaluate("0!"), Some(1.0));
        assert_eq!(evaluate("50%%"), Some(0.005));
        assert_eq!(evaluate("log2(8)"), Some(3.0));
    }

    #[test]
    fn scientific_notation_and_grouping() {
        assert_eq!(evaluate("1e3+1"), Some(1001.0));
        assert_eq!(evaluate("1.5e-3*1000"), Some(1.5));
        assert_eq!(evaluate("1_000_000+1"), Some(1_000_001.0));
        assert_eq!(evaluate("1,2"), None);
        assert_eq!(evaluate("1,00"), None);
        assert_eq!(evaluate("1__000"), None);
        assert_eq!(evaluate("1,000.5+0.5"), Some(1001.0));
        // `2e` is 2 * e, not a broken exponent.
        assert!((evaluate("2e").unwrap() - 2.0 * std::f64::consts::E).abs() < 1e-12);
    }

    #[test]
    fn hostile_input_is_bounded_not_a_crash() {
        let deep = format!("{}1{}", "(".repeat(400), ")".repeat(400));
        assert_eq!(evaluate(&deep), None);
        let unary = format!("{}1", "-".repeat(400));
        assert_eq!(evaluate(&unary), None);
        let power = vec!["2"; 200].join("^");
        assert_eq!(evaluate(&power), None);
        let nested_fn = format!("{}1{}", "sqrt(".repeat(200), ")".repeat(200));
        assert_eq!(evaluate(&nested_fn), None);
        assert_eq!(evaluate(&"1+".repeat(1_000)), None);
        // Reasonable nesting still works.
        assert_eq!(evaluate("((((1+2))))*3"), Some(9.0));
        assert_eq!(evaluate("--5"), Some(5.0));
        assert_eq!(evaluate("171!"), None);
        assert_eq!(evaluate("2.5!"), None);
        assert_eq!(evaluate("(-1)!"), None);
    }

    #[test]
    fn rejects_non_math() {
        assert_eq!(evaluate("terminal"), None);
        assert_eq!(evaluate("2+"), None);
        assert_eq!(evaluate("1/0"), None);
        assert_eq!(evaluate(""), None);
        assert_eq!(evaluate("2x"), None);
        assert_eq!(evaluate("2 unknown"), None);
        assert!(!looks_like_math("2026"));
        assert!(!looks_like_math("crabby files"));
        assert!(looks_like_math("12*9"));
        assert!(looks_like_math("=12"));
        assert!(!looks_like_math(&"1+".repeat(1_000)));
    }

    #[test]
    fn formatting() {
        assert_eq!(format_result(5888.0), "5888");
        assert_eq!(format_result(0.5), "0.5");
        assert_eq!(format_result(1.0 / 3.0), "0.3333333333");
        assert_eq!(format_result(-0.0), "0");
        assert_eq!(format_result(f64::NAN), "not a number");
        assert_eq!(format_result(f64::INFINITY), "infinity");
    }
}

#[cfg(test)]
mod proof65_tests {
    use super::*;
    #[test]
    fn proof65_calc_strict_prefix_grouping_whitespace_and_format() {
        assert_eq!(evaluate("==2+2"), None);
        assert_eq!(evaluate(".,000+1"), None);
        assert_eq!(evaluate(".5,0+1"), None);
        assert_eq!(evaluate("2\u{00a0}+\u{00a0}2"), None);
        assert_ne!(format_result(1e-12), "0");
        assert!(
            format_result(1e-12).contains("e-12"),
            "{}",
            format_result(1e-12)
        );
        assert!(
            format_result(1.5e20).contains("e20"),
            "{}",
            format_result(1.5e20)
        );
        assert_eq!(evaluate("=2+2"), Some(4.0));
        assert_eq!(evaluate("1,000+0.5"), Some(1000.5));
    }
}

#[cfg(test)]
mod proof128_tests {
    use super::*;
    #[test]
    fn proof128_calc_unicode_space_modulo_unary_x_name_and_operators() {
        // Only ASCII space/tab is spacing; Unicode space at the
        // edges is the same spoofed spacing refused inside.
        for q in [
            "\u{00a0}2+2",
            "2+2\u{00a0}",
            "\u{2003}2+2",
            "\n2+2",
            "2+2\n",
        ] {
            assert_eq!(evaluate(q), None, "{q:?}");
        }
        // Spaced modulo owns a signed / constant / function RHS;
        // percent before a spaced '+' stays percent.
        assert_eq!(evaluate("5 % -3"), Some(2.0));
        assert_eq!(evaluate("5 % +3"), Some(2.0));
        assert!((evaluate("5 % pi").unwrap() - (5.0 % std::f64::consts::PI)).abs() < 1e-12);
        assert_eq!(evaluate("10 % sqrt(9)"), Some(1.0));
        assert_eq!(evaluate("50% + 3"), Some(3.5));
        assert_eq!(evaluate("10 % 3"), Some(1.0));
        // 'x' multiplies before constants/functions too.
        assert!((evaluate("2xpi").unwrap() - std::f64::consts::TAU).abs() < 1e-12);
        assert_eq!(evaluate("2 x sqrt(4)"), Some(4.0));
        assert_eq!(evaluate("2 xylophone"), None);
        // Pasted-math operators are math, not search text.
        assert_eq!(evaluate("2\u{00d7}3"), Some(6.0));
        assert_eq!(evaluate("6\u{00f7}2"), Some(3.0));
        assert_eq!(evaluate("2\u{2212}3"), Some(-1.0));
        assert_eq!(evaluate("\u{2212}2^2"), Some(-4.0));
        assert!(looks_like_math("2\u{00d7}3"));
        // A leading-zero first group is not thousands grouping.
        assert_eq!(evaluate("0,001+1"), None);
        assert_eq!(evaluate("0_001+1"), None);
        assert_eq!(evaluate("1,000+1"), Some(1001.0));
    }
}

#[cfg(test)]
mod chief1541_lane5_tests {
    use super::*;
    #[test]
    fn chief1541_implicit_digit_after_group_and_signed_x() {
        // Implicit multiplication is consistent: `2(3)` and
        // `(2)(3)` work, so `(2)3` and `sqrt(4)2` must too.
        assert_eq!(evaluate("(2)3"), Some(6.0));
        assert_eq!(evaluate("(2+1)4"), Some(12.0));
        assert_eq!(evaluate("sqrt(4)2"), Some(4.0));
        assert_eq!(evaluate("3!2"), Some(12.0));
        // `x` multiply takes a signed factor like `*` does.
        assert_eq!(evaluate("2x-3"), Some(-6.0));
        assert_eq!(evaluate("2 x -3"), Some(-6.0));
        assert_eq!(evaluate("2x+3"), Some(6.0));
        // Still not math: bare trailing x, unknown names.
        assert_eq!(evaluate("2x"), None);
        assert_eq!(evaluate("(2)x"), None);
        assert_eq!(evaluate("2 xylophone"), None);
    }
}

#[cfg(test)]
mod chief1641_lane5_tests {
    use super::*;
    /// Issue #822: compound calculator answers vs reference
    /// values (exact arithmetic / standard constants).
    #[test]
    fn chief1641_calc_reference_values() {
        let cases: &[(&str, f64)] = &[
            ("2+3*4", 14.0),
            ("(2+3)*4", 20.0),
            ("2^3^2", 512.0), // right-associative
            ("-2^2", -4.0),
            ("2^-3", 0.125),
            ("sqrt(2)", 1.4142135623730951),
            ("2^0.5", 1.4142135623730951),
            ("sin(pi/2)", 1.0), // radians
            ("cos(pi)", -1.0),
            ("tan(pi/4)", 1.0),
            ("asin(1)", 1.5707963267948966),
            ("atan(1)", 0.7853981633974483),
            ("ln(e)", 1.0),
            ("log10(1000)", 3.0),
            ("log2(1024)", 10.0),
            ("exp(1)", 2.718281828459045),
            ("tau/2", 3.141592653589793),
            ("5!/3!", 20.0),
            ("200*10%", 20.0),
            ("1/3+1/6", 0.5),
            ("(1+2)^3", 27.0),
            ("10 % 3", 1.0), // spaced modulo
            ("-10 % 3", -1.0),
            ("round(2.5)", 3.0), // half away from zero
            ("round(-2.5)", -3.0),
            ("floor(-1.5)", -2.0),
            ("ceil(-1.5)", -1.0),
            ("abs(0-7)", 7.0),
            ("1e3*1e-3", 1.0),
            ("2(3+4)^2", 98.0),
            ("3!^2", 36.0),
            ("2^3!", 64.0),
        ];
        assert!(cases.len() >= 30);
        for (q, want) in cases {
            let got = evaluate(q).unwrap_or_else(|| panic!("no value for {q:?}"));
            assert!(
                (got - want).abs() <= 1e-12 * want.abs().max(1.0),
                "{q}: got {got}, want {want}"
            );
        }
    }
    #[test]
    fn chief1641_calc_nonsense_and_known_gaps() {
        // Nonsense yields no answer card, never a wrong one.
        for q in [
            "5 blorks",
            "10% of 200",
            "sqrt 4",
            "phi*2",
            "2^^3",
            "ln(0)",
            "asin(2)",
        ] {
            assert_eq!(evaluate(q), None, "{q}");
            assert!(!looks_like_math(q), "{q}");
        }
        // Known gaps, pinned so they are not hidden: real
        // cube root of a negative via fractional power, and
        // shopping-percent (`200+10%` is postfix percent,
        // 200.1, not 220).
        // Bare constants evaluate but never become a card.
        assert!(!looks_like_math("pi"));
        assert!(!looks_like_math("e"));
        assert!(looks_like_math("cos(pi)"));
        assert_eq!(evaluate("(-8)^(1/3)"), None);
        assert!((evaluate("200+10%").unwrap() - 200.1).abs() < 1e-12);
    }
}
