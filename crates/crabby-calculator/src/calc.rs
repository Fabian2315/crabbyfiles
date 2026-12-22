//! Keypad state machine. The calculator keeps one ASCII
//! expression string; keypad presses edit it token-wise, the
//! display shows a prettified form plus a live preview result,
//! and Equals evaluates through [`crate::engine`], records the
//! calculation on the history tape and seeds the next expression
//! with the result so operations chain.
//!
//! Function keys: pressed at the start of an operand they insert
//! `name(`; pressed after a complete operand they wrap the whole
//! current expression (`2+3` then `sqrt` -> `sqrt(2+3)`), which
//! matches how the value on screen is being transformed.
//! Multi-argument function keys (`min`, `hypot`, ...) follow the
//! same rule but leave the call open for the next argument:
//! `2+3` then `min` -> `min(2+3,`. The comma key only acts while
//! the innermost open parenthesis is a multi-argument call, so
//! it can never be mistaken for thousands grouping.

use crate::engine::{
    evaluate, format_number, is_function, is_multi_arg_function, plain_number, prettify, AngleMode,
    CalcError,
};

#[derive(Clone, Debug, PartialEq)]
pub struct HistoryEntry {
    pub expression: String,
    pub result: f64,
}

impl HistoryEntry {
    pub fn pretty_expression(&self) -> String {
        prettify(&self.expression)
    }
    pub fn pretty_result(&self) -> String {
        format_number(self.result)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Key {
    Digit(u8),
    Dot,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Pow,
    LParen,
    RParen,
    Percent,
    Factorial,
    Negate,
    Reciprocal,
    Square,
    Func(&'static str),
    /// Multi-argument function (`min`, `gcd`, `atan2`, ...):
    /// wraps the current expression as the first argument and
    /// appends the separator, or inserts an open call.
    MultiFunc(&'static str),
    /// Argument separator; only acts inside a multi-argument
    /// call (see [`Calculator::comma_available`]).
    Comma,
    Constant(&'static str),
    Equals,
    Clear,
    ClearEntry,
    Backspace,
    MemoryClear,
    MemoryRecall,
    MemoryAdd,
    MemorySub,
    MemoryStore,
    ToggleAngle,
}

pub const HISTORY_CAP: usize = 200;

/// Longest expression the keypad state machine will hold.
/// Equals auto-closes at most [`MAX_PAREN_DEPTH`] parentheses,
/// so a recorded history expression is at most 500 chars and
/// always fits the persist store's history-expression cap;
/// a longer paste/typing run is truncated/refused instead of
/// recording an entry the store would later reject wholesale.
pub const MAX_EXPRESSION_CHARS: usize = 436;

/// Deepest parenthesis nesting evaluated. The engine is a
/// recursive-descent parser, so a hostile paste of hundreds of
/// open parentheses must not be handed to it (stack depth);
/// deeper expressions are kept for editing but not evaluated.
pub const MAX_PAREN_DEPTH: usize = 64;

/// Cap on [`sanitize`] output (the persist history cap).
pub const MAX_SANITIZED_CHARS: usize = 500;

#[derive(Clone, Debug)]
pub struct Calculator {
    expr: String,
    just_evaluated: bool,
    error: Option<String>,
    pub angle: AngleMode,
    pub history: Vec<HistoryEntry>,
    memory: f64,
    memory_set: bool,
}

impl Default for Calculator {
    fn default() -> Self {
        Self::new()
    }
}

impl Calculator {
    pub fn new() -> Self {
        Self {
            expr: String::new(),
            just_evaluated: false,
            error: None,
            angle: AngleMode::Deg,
            history: Vec::new(),
            memory: 0.0,
            memory_set: false,
        }
    }

    /// Seeded state for `--demo` / screenshot QA. Every entry is a
    /// real evaluated expression, and the UI labels demo mode.
    pub fn demo() -> Self {
        let mut c = Self::new();
        for e in ["48*15+120", "sqrt(2)*1000", "sin(30)+cos(60)", "15%*240"] {
            c.expr = e.to_string();
            c.just_evaluated = false;
            c.press(Key::Equals);
        }
        c.memory = 42.0;
        c.memory_set = true;
        c.expr = "128*(45+17)-sqrt(144)".to_string();
        c.just_evaluated = false;
        c
    }

    pub fn expression(&self) -> &str {
        &self.expr
    }
    pub fn pretty_expression(&self) -> String {
        if self.expr.is_empty() {
            "0".into()
        } else {
            prettify(&self.expr)
        }
    }
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
    pub fn memory(&self) -> Option<f64> {
        self.memory_set.then_some(self.memory)
    }

    /// True when the comma key would insert an argument
    /// separator: the expression ends with an operand and the
    /// innermost open parenthesis belongs to a multi-argument
    /// function. Inside a nested single-argument call
    /// (`min(sqrt(4`), or outside any call, it is false, so the
    /// keypad comma never doubles as thousands grouping.
    pub fn comma_available(&self) -> bool {
        self.ends_with_operand() && innermost_open_is_multi_arg(&self.expr)
    }

    /// Live value of the current expression, if it evaluates.
    pub fn current_value(&self) -> Option<f64> {
        if self.expr.is_empty() {
            return Some(0.0);
        }
        if paren_depth(&self.expr) > MAX_PAREN_DEPTH {
            return None;
        }
        // Preview auto-closes parentheses like Equals, so
        // `sin(30` shows its value instead of blanking.
        evaluate(&self.closed_expr(), self.angle)
            .ok()
            .filter(|v| v.is_finite())
    }

    /// Big display line: error, live preview, or 0.
    pub fn display(&self) -> String {
        if let Some(e) = &self.error {
            return e.clone();
        }
        match self.current_value() {
            Some(v) => format_number(v),
            None => "…".into(),
        }
    }

    /// Replace the expression (paste, history click, agent API).
    pub fn set_expression(&mut self, expr: &str) {
        self.expr = sanitize(expr).chars().take(MAX_EXPRESSION_CHARS).collect();
        self.just_evaluated = false;
        self.error = None;
    }

    pub fn clear_history(&mut self) {
        self.history.clear();
    }

    pub fn set_memory(&mut self, value: Option<f64>) {
        match value {
            // A non-finite register could never be recalled as a
            // re-parseable number; refuse it and keep the old
            // value rather than storing infinity/NaN.
            Some(v) if !v.is_finite() => {}
            Some(v) => {
                self.memory = v;
                self.memory_set = true;
            }
            None => {
                self.memory = 0.0;
                self.memory_set = false;
            }
        }
    }

    fn ends_with_operand(&self) -> bool {
        if matches!(
            self.expr.chars().last(),
            Some(c) if c.is_ascii_digit() || c == '.' || c == ')' || c == '!' || c == '%'
        ) {
            return true;
        }
        self.ends_with_constant()
    }

    /// Ends with an incomplete exponent (`1e`, `1e-`,
    /// `2.5e+`): one number token still being typed. Keys
    /// that would append a new operand/call must stay inert
    /// here instead of merging into the token (`1epi`,
    /// `1esin(`); a digit completes the exponent.
    fn ends_with_incomplete_exponent(&self) -> bool {
        let Some(tok) = self.current_number_token() else {
            return false;
        };
        let bytes = tok.as_bytes();
        let last = bytes[bytes.len() - 1];
        if matches!(last, b'e' | b'E') {
            return bytes.len() > 1;
        }
        matches!(last, b'+' | b'-')
            && bytes.len() > 2
            && matches!(bytes[bytes.len() - 2], b'e' | b'E')
    }

    /// Ends with a named constant (`pi`, `tau`, `phi`, `egamma`, or a
    /// standalone `e`) as a whole token. The `e` of an
    /// incomplete exponent (`1e`) and identifier suffixes
    /// (`api`) do not count.
    fn ends_with_constant(&self) -> bool {
        for name in ["catalan", "egamma", "apery", "pi", "tau", "phi"] {
            if let Some(head) = strip_suffix_ci(&self.expr, name) {
                // A digit before the constant is implicit
                // multiplication (`2pi` is a complete operand);
                // a letter/underscore makes it an identifier
                // suffix (`api`), not a constant.
                if !head
                    .chars()
                    .last()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                {
                    return true;
                }
            }
        }
        self.expr.eq_ignore_ascii_case("e")
            || (ends_with_ci(&self.expr, "e")
                && self
                    .expr
                    .chars()
                    .nth_back(1)
                    .is_some_and(|c| !c.is_ascii_alphanumeric() && c != '.' && c != '_'))
    }

    /// Expression with missing closing parentheses appended,
    /// so wrapping keys transform the value on screen instead
    /// of producing a newly-unbalanced expression.
    fn closed_expr(&self) -> String {
        let open = self.expr.matches('(').count();
        let close = self.expr.matches(')').count();
        let mut out = self.expr.clone();
        for _ in close..open {
            out.push(')');
        }
        out
    }

    fn start_fresh_if_evaluated(&mut self) {
        // Digit/dot/paren/constant entry after Equals or after
        // an error starts a fresh expression instead of
        // appending to the result / failed expression.
        if self.just_evaluated || self.error.is_some() {
            self.expr.clear();
            self.just_evaluated = false;
        }
        self.error = None;
    }

    pub fn press(&mut self, key: Key) {
        // Length/depth caps: a press that would grow the
        // expression past them is refused whole (no partial
        // token), while shrinking presses (backspace, clear)
        // always work even on an over-deep pasted expression.
        let before_expr = self.expr.clone();
        let before_just = self.just_evaluated;
        let before_error = self.error.clone();
        let before_len = self.expr.len();
        let before_depth = paren_depth(&self.expr);
        self.press_inner(key);
        let too_long = self.expr.len() > MAX_EXPRESSION_CHARS && self.expr.len() > before_len;
        let too_deep =
            paren_depth(&self.expr) > MAX_PAREN_DEPTH && paren_depth(&self.expr) > before_depth;
        if too_long || too_deep {
            self.expr = before_expr;
            self.just_evaluated = before_just;
            self.error = before_error;
        }
    }

    fn press_inner(&mut self, key: Key) {
        match key {
            Key::Digit(d) => {
                // Out-of-range digits are inert, like bogus
                // Func/Constant names: clamping Digit(10) to 9
                // would fabricate a digit the caller never sent.
                if d > 9 {
                    return;
                }
                self.start_fresh_if_evaluated();
                // A digit after a trailing identifier is decided
                // before the number-token rules, because a
                // digit-suffixed function name (`log10`,
                // `besselj0`) otherwise looks like a number token
                // (even a lone leading zero). Outer `Some` means
                // handled; the inner value is the separator to
                // insert before the digit, if any.
                let digit_action: Option<Option<char>> = match trailing_identifier(&self.expr) {
                    Some((name, _)) if digit_continues_function_name(name, d) => {
                        // Typing `log2` / `log10` / `atan2`:
                        // the digit is part of the function
                        // name, not its argument.
                        Some(None)
                    }
                    Some((name, name_start)) if is_function_ci(name) => {
                        // Typing `sin5` opens the call,
                        // matching the Func key, instead of
                        // manufacturing the unknown identifier
                        // `sin5`. The infix `mod` keyword
                        // takes a space instead (`5 mod 3`,
                        // not `5 mod(3`).
                        Some(Some(
                            if name.eq_ignore_ascii_case("mod")
                                && mod_is_infix(&self.expr, name_start)
                            {
                                ' '
                            } else {
                                '('
                            },
                        ))
                    }
                    Some(_) if self.current_number_token().is_none() => {
                        // `pi` then 5 is pi*5, and any other
                        // trailing identifier is separated
                        // rather than merged into (`x5`,
                        // `foo5`). An incomplete exponent
                        // (`1e`) has a number token, so its
                        // exponent digit still appends below.
                        Some(Some('*'))
                    }
                    _ => None,
                };
                if let Some(separator) = digit_action {
                    if let Some(sep) = separator {
                        self.expr.push(sep);
                    }
                } else if self.current_number_token() == Some("0") {
                    // A lone leading zero is replaced, not extended.
                    self.expr.pop();
                } else if self.ends_with_constant()
                    || (self.ends_with_operand() && self.current_number_token().is_none())
                {
                    // `(2)` then 3 is (2)*3: never manufacture
                    // an invalid expression.
                    self.expr.push('*');
                }
                self.expr.push((b'0' + d) as char);
            }
            Key::Dot => {
                self.start_fresh_if_evaluated();
                match self.current_number_token() {
                    // Already dotted, or an exponent (1e5. is not
                    // a number): the dot does nothing.
                    Some(tok) if tok.contains('.') || tok.contains(['e', 'E']) => {}
                    Some(_) => self.expr.push('.'),
                    None if self.ends_with_operand() => self.expr.push_str("*0."),
                    // Mid-identifier (typing `sin`): do not
                    // corrupt it into `sin0.`.
                    None if self
                        .expr
                        .chars()
                        .last()
                        .is_some_and(|c| c.is_ascii_alphabetic()) => {}
                    None => self.expr.push_str("0."),
                }
            }
            Key::Add => self.binary_op('+'),
            Key::Sub => self.binary_op('-'),
            Key::Mul => self.binary_op('*'),
            Key::Div => self.binary_op('/'),
            Key::Pow => self.binary_op('^'),
            Key::Mod => {
                self.error = None;
                self.just_evaluated = false;
                if self.ends_with_operand() {
                    self.expr.push_str(" mod ");
                }
            }
            Key::LParen => {
                if self.ends_with_incomplete_exponent() {
                    return;
                }
                self.start_fresh_if_evaluated();
                self.expr.push('(');
            }
            Key::RParen => {
                self.error = None;
                let open = self.expr.matches('(').count();
                let close = self.expr.matches(')').count();
                if open > close && self.ends_with_operand() {
                    self.expr.push(')');
                    self.just_evaluated = false;
                }
            }
            Key::Percent => {
                self.error = None;
                if self.ends_with_operand() {
                    self.expr.push('%');
                    self.just_evaluated = false;
                }
            }
            Key::Factorial => {
                self.error = None;
                if self.ends_with_operand() {
                    self.expr.push('!');
                    self.just_evaluated = false;
                }
            }
            Key::Negate => {
                self.error = None;
                if !self.expr.is_empty() && !self.ends_with_operand() {
                    // Nothing complete to negate (`2+`, `(`):
                    // inert instead of wrapping invalid text.
                } else if self.expr.is_empty() {
                    self.expr.push('-');
                } else if let Some(rest) = strip_negated_parens(&self.expr) {
                    self.expr = rest.to_string();
                } else if is_single_number(&self.expr) {
                    if let Some(rest) = self.expr.strip_prefix('-') {
                        self.expr = rest.to_string();
                    } else {
                        self.expr = format!("-{}", self.expr);
                    }
                } else {
                    self.expr = format!("-({})", self.closed_expr());
                }
                self.just_evaluated = false;
            }
            Key::Reciprocal => {
                self.error = None;
                if self.ends_with_operand() {
                    self.expr = format!("1/({})", self.closed_expr());
                    self.just_evaluated = false;
                }
            }
            Key::Square => {
                self.error = None;
                if self.ends_with_operand() {
                    // Wrap so (2+3)² squares the sum, not the last term:
                    // only needed when the tail is not a single primary.
                    if is_single_primary(&self.expr) {
                        self.expr.push_str("^2");
                    } else {
                        self.expr = format!("({})^2", self.closed_expr());
                    }
                    self.just_evaluated = false;
                }
            }
            Key::Func(name) => {
                // Only real single-argument functions: a bogus
                // name must not inject arbitrary text.
                if !is_function_ci(name) || is_multi_arg_function_ci(name) {
                    return;
                }
                if self.ends_with_incomplete_exponent() {
                    return;
                }
                self.error = None;
                if self.ends_with_operand() {
                    self.expr = format!("{name}({})", self.closed_expr());
                    self.just_evaluated = false;
                } else {
                    self.expr.push_str(name);
                    self.expr.push('(');
                }
            }
            Key::MultiFunc(name) => {
                if !is_multi_arg_function_ci(name) {
                    return;
                }
                if self.ends_with_incomplete_exponent() {
                    return;
                }
                self.error = None;
                if self.ends_with_operand() && !self.expr.is_empty() {
                    // Current value becomes the first argument;
                    // the trailing comma readies the next one.
                    // Covers the just-evaluated result too. A
                    // top-level comma in the current value
                    // groups thousands (`1,234`); unwrapped it
                    // would be reinterpreted as an argument
                    // separator (`min(1,234,`), so parenthesise
                    // the value to keep its meaning.
                    let closed = self.closed_expr();
                    self.expr = if has_top_level_comma(&closed) {
                        format!("{name}(({closed}),")
                    } else {
                        format!("{name}({closed},")
                    };
                } else {
                    self.expr.push_str(name);
                    self.expr.push('(');
                }
                self.just_evaluated = false;
            }
            Key::Comma => {
                self.error = None;
                if self.comma_available() {
                    self.expr.push(',');
                    self.just_evaluated = false;
                }
            }
            Key::Constant(name) => {
                if !["pi", "e", "tau", "phi"]
                    .iter()
                    .any(|known| name.eq_ignore_ascii_case(known))
                {
                    return;
                }
                if self.ends_with_incomplete_exponent() {
                    return;
                }
                self.start_fresh_if_evaluated();
                if self.ends_with_constant()
                    || matches!(self.expr.chars().last(), Some(')' | '!' | '%'))
                {
                    // `pi` then `tau` is pi*tau, `(2)` then pi
                    // is (2)*pi, not `pitau` / `(2)pi` invalid.
                    self.expr.push('*');
                }
                self.expr.push_str(name);
            }
            Key::Equals => self.equals(),
            Key::Clear => {
                self.expr.clear();
                self.error = None;
                self.just_evaluated = false;
            }
            Key::ClearEntry => {
                self.error = None;
                self.just_evaluated = false;
                if let Some(tok) = self.current_number_token() {
                    let n = tok.len();
                    self.expr.truncate(self.expr.len() - n);
                    // A dangling unary minus goes with its entry.
                    if self.expr == "-"
                        || (self.expr.ends_with('-')
                            && self.expr[..self.expr.len() - 1]
                                .chars()
                                .last()
                                .is_some_and(|c| matches!(c, '(' | ',' | '+' | '*' | '/' | '^')))
                    {
                        self.expr.pop();
                    }
                } else if !self.expr.is_empty() {
                    // Clear the last entry token (constant,
                    // call, operand), not the whole expression.
                    self.backspace_token();
                }
            }
            Key::Backspace => {
                self.error = None;
                self.just_evaluated = false;
                self.backspace_token();
            }
            Key::MemoryClear => self.set_memory(None),
            Key::MemoryRecall => {
                if self.memory_set {
                    self.start_fresh_if_evaluated();
                    // Recall replaces the number being typed, or
                    // multiplies a complete operand: it must
                    // never merge digits into it (2 then MR(50)
                    // is not 250). An incomplete exponent (`2e`,
                    // `2e-`) is part of that number token, so it
                    // is replaced whole rather than completed
                    // into `2e50`. A bare function name opens its
                    // call (`sin` + MR is `sin(50`, not the
                    // unknown identifier `sin50`); the infix
                    // `mod` keyword takes a space. Any other
                    // trailing identifier is separated with `*`.
                    let trailing = trailing_identifier(&self.expr)
                        .map(|(name, start)| (name.to_string(), start));
                    if let Some((name, name_start)) =
                        trailing.filter(|(name, _)| is_function_ci(name))
                    {
                        if name.eq_ignore_ascii_case("mod") && mod_is_infix(&self.expr, name_start)
                        {
                            self.expr.push(' ');
                        } else {
                            self.expr.push('(');
                        }
                    } else if let Some(tok) = self.current_number_token() {
                        // Only replace a standalone number: one
                        // glued to an identifier or a closing
                        // operand (`sin5`, `(2)5` from a paste)
                        // is separated instead, so the recalled
                        // digits never merge into it either.
                        let start = self.expr.len() - tok.len();
                        let glued = self.expr[..start].chars().last().is_some_and(|c| {
                            c.is_ascii_alphabetic() || matches!(c, '_' | ')' | '!' | '%')
                        });
                        if glued {
                            self.expr.push('*');
                        } else {
                            self.expr.truncate(start);
                        }
                    } else if self.ends_with_operand()
                        || self
                            .expr
                            .chars()
                            .last()
                            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                    {
                        self.expr.push('*');
                    }
                    self.expr.push_str(&plain_number(self.memory));
                }
            }
            Key::MemoryStore => {
                if !self.expr.is_empty() {
                    if let Some(v) = self.current_value() {
                        self.set_memory(Some(v));
                    }
                }
            }
            Key::MemoryAdd => self.memory_accumulate(1.0),
            Key::MemorySub => self.memory_accumulate(-1.0),
            Key::ToggleAngle => {
                self.angle = self.angle.toggled();
            }
        }
    }

    fn memory_accumulate(&mut self, sign: f64) {
        if self.expr.is_empty() {
            return;
        }
        if let Some(v) = self.current_value() {
            let next = self.memory + sign * v;
            if next.is_finite() {
                self.set_memory(Some(next));
            } else {
                // Keep the old register; overflow is an error,
                // not an infinite memory that recalls as text.
                self.error = Some("Result out of range".into());
            }
        }
    }

    fn binary_op(&mut self, op: char) {
        self.error = None;
        if self.expr.is_empty() {
            if op == '-' {
                self.expr.push('-');
            }
            return;
        }
        self.just_evaluated = false;
        let trimmed = self.expr.trim_end().to_string();
        // Inside a typed exponent the sign belongs to the
        // number (`1e-5`, `1e+5`): dropping it turned 1e-5
        // into 1e5. A second sign replaces the first.
        if matches!(op, '+' | '-') && self.ends_with_incomplete_exponent() {
            self.expr = trimmed;
            if matches!(self.expr.chars().last(), Some('+' | '-')) {
                self.expr.pop();
            }
            self.expr.push(op);
            return;
        }
        // After `mod`, a minus starts a negative operand
        // (`5 mod -3`, typed `5mod-3`); any other operator
        // replaces `mod`. A bare leading `mod` is the
        // function name being typed, not the infix keyword.
        if ends_with_ci(&trimmed, "mod")
            && (mod_is_infix(&trimmed, trimmed.len() - 3)
                || trimmed[..trimmed.len() - 3]
                    .chars()
                    .last()
                    .is_some_and(|c| c == ' '))
        {
            if op == '-' {
                self.expr = format!("{trimmed} -");
            } else {
                self.expr = trimmed[..trimmed.len() - 3].trim_end().to_string();
                self.expr.push(op);
            }
            return;
        }
        match trimmed.chars().last() {
            // Operand-start positions: only a unary minus acts
            // (`min(2,-3)`, `(-3)`); other operators are inert.
            Some('(' | ',') => {
                if op == '-' {
                    self.expr = trimmed;
                    self.expr.push('-');
                }
            }
            Some(last @ ('+' | '-' | '*' | '/' | '^')) => {
                if op == '-' && matches!(last, '*' | '/' | '^') {
                    // Negative operand: 2*-3, 2^-3 (not operator
                    // replacement, which changed the value).
                    self.expr = trimmed;
                    self.expr.push('-');
                } else if last == '-' && is_unary_minus(&trimmed) {
                    if op != '-' {
                        // Drop the unary minus, then replace the
                        // operator before it (`2*-` then + is
                        // `2+`, never `2*+`); at an operand start
                        // the operator is simply inert (`(-` + +).
                        let mut head = trimmed[..trimmed.len() - 1].to_string();
                        if matches!(head.chars().last(), Some('+' | '*' | '/' | '^')) {
                            head.pop();
                            head.push(op);
                        }
                        self.expr = head;
                    }
                } else {
                    // Replace a trailing binary operator instead
                    // of stacking.
                    self.expr = trimmed[..trimmed.len() - 1].to_string();
                    self.expr.push(op);
                }
            }
            _ if self.ends_with_operand() => {
                self.expr.push(op);
            }
            _ => {}
        }
    }

    fn equals(&mut self) {
        if self.expr.is_empty() || self.just_evaluated {
            // Repeated Equals does not re-record the result on
            // the history tape.
            return;
        }
        if paren_depth(&self.expr) > MAX_PAREN_DEPTH {
            self.error = Some("Expression nested too deeply".into());
            return;
        }
        // Auto-close open parentheses, like most calculators.
        let full = self.closed_expr();
        match evaluate(&full, self.angle) {
            Ok(v) if v.is_finite() => {
                self.history.push(HistoryEntry {
                    expression: full,
                    result: v,
                });
                if self.history.len() > HISTORY_CAP {
                    let excess = self.history.len() - HISTORY_CAP;
                    self.history.drain(..excess);
                }
                self.expr = plain_number(v);
                self.just_evaluated = true;
                self.error = None;
            }
            Ok(_) => {
                self.error = Some("Result out of range".into());
            }
            Err(e) => {
                self.error = Some(error_label(&e));
            }
        }
    }

    /// The number token currently being typed, if the expression
    /// ends with one.
    fn current_number_token(&self) -> Option<&str> {
        let bytes = self.expr.as_bytes();
        let mut i = bytes.len();
        while i > 0
            && (bytes[i - 1].is_ascii_digit() || bytes[i - 1] == b'.' || bytes[i - 1] == b',')
        {
            i -= 1;
        }
        if i == bytes.len() {
            // An incomplete exponent is still the number being
            // typed: `2e` / `2e-` is one token, so recall
            // replaces it whole (never `2e50`), ClearEntry
            // clears it whole, and Dot stays inert. The `e`
            // must follow a digit or dot, so the constant `e`
            // and identifier suffixes (`xe`) do not count.
            if bytes.is_empty() {
                return None;
            }
            let exp_mark = if matches!(bytes[bytes.len() - 1], b'e' | b'E') {
                bytes.len() - 1
            } else if bytes.len() >= 2
                && matches!(bytes[bytes.len() - 1], b'+' | b'-')
                && matches!(bytes[bytes.len() - 2], b'e' | b'E')
            {
                bytes.len() - 2
            } else {
                return None;
            };
            if exp_mark == 0
                || !(bytes[exp_mark - 1].is_ascii_digit() || bytes[exp_mark - 1] == b'.')
            {
                return None;
            }
            let mut start = exp_mark;
            while start > 0
                && (bytes[start - 1].is_ascii_digit()
                    || bytes[start - 1] == b'.'
                    || bytes[start - 1] == b',')
            {
                start -= 1;
            }
            return Some(&self.expr[start..]);
        }
        // Scientific notation is one token: in `1e-5` / `1.5e3`
        // the trailing digits are the exponent, so ClearEntry,
        // Dot and leading-zero replacement act on the whole
        // number, not just the exponent. A thousands comma is
        // part of the token for the same reason (`1,234`).
        let mut start = i;
        let exp_mark = if i >= 2 && matches!(bytes[i - 1], b'+' | b'-') {
            i - 2
        } else if i >= 1 {
            i - 1
        } else {
            usize::MAX
        };
        if exp_mark != usize::MAX
            && matches!(bytes[exp_mark], b'e' | b'E')
            && exp_mark > 0
            && (bytes[exp_mark - 1].is_ascii_digit() || bytes[exp_mark - 1] == b'.')
        {
            start = exp_mark;
            while start > 0
                && (bytes[start - 1].is_ascii_digit()
                    || bytes[start - 1] == b'.'
                    || bytes[start - 1] == b',')
            {
                start -= 1;
            }
        }
        Some(&self.expr[start..])
    }

    fn backspace_token(&mut self) {
        if self.expr.is_empty() {
            return;
        }
        // Whole-token removal for `name(` calls (any function
        // the engine knows, not a hand-maintained subset),
        // named constants, and ` mod `.
        if self.expr.ends_with('(') {
            let head = &self.expr[..self.expr.len() - 1];
            let name_start = head
                .rfind(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .map_or(0, |i| i + 1);
            // `2min(` backspaces the call name, keeping the 2.
            let name = head[name_start..].trim_start_matches(|c: char| c.is_ascii_digit());
            if is_function_ci(name) {
                self.expr.truncate(head.len() - name.len());
                return;
            }
        }
        for name in ["catalan", "egamma", "apery", "pi", "tau", "phi"] {
            if let Some(head) = strip_suffix_ci(&self.expr, name) {
                if !head
                    .chars()
                    .last()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                {
                    self.expr.truncate(head.len());
                    return;
                }
            }
        }
        if ends_with_ci(&self.expr, " mod ") {
            self.expr.truncate(self.expr.len() - 5);
            return;
        }
        if let Some(head) = strip_suffix_ci(&self.expr, "mod") {
            if head.chars().last().is_some_and(|c| c == ' ') {
                self.expr.truncate(head.trim_end().len());
                return;
            }
        }
        self.expr.pop();
    }

    /// Type a character (keyboard/paste path). Returns whether it
    /// was accepted into the expression: inert keys (a stray
    /// `)`/`+`/`%`/`,` on a fresh calculator, a digit at the
    /// expression cap) report `false`, not success.
    pub fn type_char(&mut self, c: char) -> bool {
        let before = (self.expr.clone(), self.just_evaluated, self.history.len());
        match c {
            '0'..='9' => self.press(Key::Digit(c as u8 - b'0')),
            '.' => self.press(Key::Dot),
            '+' => self.press(Key::Add),
            '-' | '−' => self.press(Key::Sub),
            '*' | '×' => self.press(Key::Mul),
            '/' | '÷' => self.press(Key::Div),
            '^' => self.press(Key::Pow),
            '(' => self.press(Key::LParen),
            ')' => self.press(Key::RParen),
            '%' => self.press(Key::Percent),
            ',' => {
                // Argument separator inside a multi-argument
                // call (min(2,3)), or thousands grouping inside
                // a number token; anywhere else (after `pi`,
                // after `)`) a comma would only corrupt the
                // expression, so it is inert.
                self.error = None;
                self.just_evaluated = false;
                // Grouping only directly after a digit: an
                // incomplete exponent token (`1e`, `1e-`) must
                // not gain a comma either.
                if (self.comma_available()
                    || self
                        .current_number_token()
                        .is_some_and(|tok| tok.ends_with(|c: char| c.is_ascii_digit())))
                    && self.expr.len() < MAX_EXPRESSION_CHARS
                {
                    self.expr.push(',');
                }
            }
            '!' => self.press(Key::Factorial),
            '=' | '\n' => self.press(Key::Equals),
            'a'..='z' | 'A'..='Z' => {
                self.start_fresh_if_evaluated();
                // `pi` then typing `sin(` is pi*sin(, not the
                // identifier `pisin(`; likewise every named
                // constant (`egamma` then `s` is `egamma*s`).
                // (Bare `e` is exempt: it may be the start of
                // typing `exp(` or `egamma` itself.)
                let star = ["catalan", "egamma", "apery", "pi", "tau", "phi"]
                    .iter()
                    .any(|name| {
                        strip_suffix_ci(&self.expr, name).is_some_and(|head| {
                            !head
                                .chars()
                                .last()
                                .is_some_and(|h| h.is_ascii_alphabetic() || h == '_')
                        })
                    });
                if self.expr.len() + usize::from(star) < MAX_EXPRESSION_CHARS {
                    if star {
                        self.expr.push('*');
                    }
                    self.expr.push(c.to_ascii_lowercase());
                }
            }
            ' ' => {}
            _ => return false,
        }
        before != (self.expr.clone(), self.just_evaluated, self.history.len())
    }
}

/// Case-insensitive name checks: the engine lowercases
/// identifiers, so `PI`, `SIN` and `MIN(9` are the constant
/// and functions they spell, and every keypad helper must
/// agree — a case-sensitive check built `PIpi`, refused the
/// comma inside `MIN(`, and turned `SIN` + 5 into `SIN*5`.
fn is_function_ci(name: &str) -> bool {
    is_function(&name.to_ascii_lowercase())
}

fn is_multi_arg_function_ci(name: &str) -> bool {
    is_multi_arg_function(&name.to_ascii_lowercase())
}

/// `str::strip_suffix` for an ASCII suffix, ignoring case.
fn strip_suffix_ci<'a>(expr: &'a str, suffix: &str) -> Option<&'a str> {
    let head_len = expr.len().checked_sub(suffix.len())?;
    let head = expr.get(..head_len)?;
    let tail = expr.get(head_len..)?;
    tail.eq_ignore_ascii_case(suffix).then_some(head)
}

fn ends_with_ci(expr: &str, suffix: &str) -> bool {
    strip_suffix_ci(expr, suffix).is_some()
}

/// Whether the whole expression carries a comma at
/// parenthesis depth zero. Such a comma groups thousands
/// (`1,234`); inside a multi-argument call it would be
/// reinterpreted as an argument separator, so wrapping
/// that value as a first argument needs parentheses.
fn has_top_level_comma(expr: &str) -> bool {
    let mut depth = 0usize;
    for c in expr.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => return true,
            _ => {}
        }
    }
    false
}

/// The identifier at the end of `expr`, with the byte index
/// where it starts, if the expression ends with one. A digit
/// prefix is implicit multiplication, not part of the name
/// (`2sin` ends with `sin`); a digit suffix is part of it
/// (`log10`, `e5`). A pure number ends with no identifier.
fn trailing_identifier(expr: &str) -> Option<(&str, usize)> {
    let bytes = expr.as_bytes();
    let mut seg_start = bytes.len();
    while seg_start > 0
        && (bytes[seg_start - 1].is_ascii_alphanumeric() || bytes[seg_start - 1] == b'_')
    {
        seg_start -= 1;
    }
    let offset = expr[seg_start..].find(|c: char| c.is_ascii_alphabetic() || c == '_')?;
    Some((&expr[seg_start + offset..], seg_start + offset))
}

/// Whether appending digit `d` to `name` continues spelling a
/// digit-suffixed function name (`log` + `2`, `log1` + `0`
/// for `log10`, `atan` + `2`, `besselj` + `0`), as opposed to
/// supplying that function's argument. Only the names that
/// contain a digit need listing; every other function name
/// is decided by [`is_function`].
fn digit_continues_function_name(name: &str, d: u8) -> bool {
    const DIGIT_NAMES: &[&str] = &[
        "log2", "log10", "log1p", "exp2", "expm1", "atan2", "besselj0", "besselj1", "besseli0",
        "besseli1", "expinte1",
    ];
    let name = name.to_ascii_lowercase();
    DIGIT_NAMES.iter().any(|full| {
        full.len() > name.len()
            && full.starts_with(name.as_str())
            && full.as_bytes()[name.len()] == b'0' + d
    })
}

/// Whether a trailing `mod` (starting at `name_start`) is the
/// infix keyword after a complete operand (`5 mod`), rather
/// than the `mod(a, b)` function at an operand start.
fn mod_is_infix(expr: &str, name_start: usize) -> bool {
    expr[..name_start]
        .trim_end()
        .chars()
        .last()
        .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, ')' | '!' | '%' | '.'))
}

/// Whether the innermost unclosed `(` in `expr` directly
/// follows a multi-argument function name. Plain parentheses
/// and single-argument calls return false.
fn innermost_open_is_multi_arg(expr: &str) -> bool {
    let bytes = expr.as_bytes();
    let mut stack: Vec<bool> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => {
                // Identifier immediately before the paren, if any.
                let mut j = i;
                while j > 0 && (bytes[j - 1].is_ascii_alphanumeric() || bytes[j - 1] == b'_') {
                    j -= 1;
                }
                let name = expr[j..i].trim_start_matches(|c: char| c.is_ascii_digit());
                stack.push(!name.is_empty() && is_multi_arg_function_ci(name));
            }
            b')' => {
                stack.pop();
            }
            _ => {}
        }
        i += 1;
    }
    stack.last().copied().unwrap_or(false)
}

fn is_single_number(expr: &str) -> bool {
    let s = expr.strip_prefix('-').unwrap_or(expr);
    !s.is_empty() && s.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// Maximum parenthesis nesting depth in `expr`.
fn paren_depth(expr: &str) -> usize {
    let mut depth = 0usize;
    let mut max = 0usize;
    for c in expr.chars() {
        match c {
            '(' => {
                depth += 1;
                max = max.max(depth);
            }
            ')' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    max
}

/// Whether the trailing `-` of `expr` is unary (at the start,
/// or after an operator / `(` / `,`), as opposed to binary.
fn is_unary_minus(expr: &str) -> bool {
    let head = expr[..expr.len() - 1].trim_end();
    head.is_empty()
        || matches!(
            head.chars().last(),
            Some('+' | '-' | '*' | '/' | '^' | '(' | ',')
        )
        || ends_with_ci(head, "mod")
}

/// `-(...)` with the parenthesis actually spanning the whole
/// expression: returns the inner text. `-(2)+(3)` is not a
/// negated group and returns None (stripping its outer
/// characters would corrupt it to `2)+(3`).
fn strip_negated_parens(expr: &str) -> Option<&str> {
    let rest = expr.strip_prefix("-(")?.strip_suffix(')')?;
    let mut depth = 0i32;
    for (i, c) in expr.char_indices().skip(1) {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 && i != expr.len() - 1 {
                    return None;
                }
            }
            _ => {}
        }
    }
    (depth == 0).then_some(rest)
}

fn is_single_primary(expr: &str) -> bool {
    // A negative number is not a primary for `^2` purposes:
    // -5 squared must wrap to (-5)^2, since -5^2 is -(5^2).
    if is_single_number(expr) && !expr.starts_with('-') {
        return true;
    }
    if ["pi", "e", "tau", "phi"]
        .iter()
        .any(|name| expr.eq_ignore_ascii_case(name))
    {
        return true;
    }
    // Fully parenthesised, or a single function call whose
    // parenthesis spans to the end.
    if expr.ends_with(')') {
        if let Some(open) = expr.find('(') {
            let name = &expr[..open];
            if open == 0 || is_function_ci(name) {
                let mut depth = 0i32;
                for (i, c) in expr.char_indices() {
                    match c {
                        '(' => depth += 1,
                        ')' => {
                            depth -= 1;
                            if depth == 0 && i != expr.len() - 1 {
                                return false;
                            }
                        }
                        _ => {}
                    }
                }
                return depth == 0;
            }
        }
    }
    false
}

pub fn error_label(e: &CalcError) -> String {
    // Embedded names/messages are bounded and control-free:
    // the label lands on the display and in accessibility
    // announcements, so a hostile identifier must not flood
    // or inject control characters into either.
    fn bounded(s: &str) -> String {
        let mut out: String = s
            .chars()
            .take(32)
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        if s.chars().count() > 32 {
            out.push('…');
        }
        out
    }
    match e {
        CalcError::DivideByZero => "Cannot divide by zero".into(),
        CalcError::Overflow => "Result out of range".into(),
        CalcError::Domain(what) => format!("Domain error: {}", bounded(what)),
        CalcError::UnbalancedParen => "Unbalanced parenthesis".into(),
        CalcError::UnknownName(n) => format!("Unknown name: {}", bounded(n)),
        CalcError::WrongArity(what) => format!("Wrong arguments: {}", bounded(what)),
        CalcError::Empty => "Nothing to calculate".into(),
        CalcError::UnexpectedEnd => "Incomplete expression".into(),
        CalcError::UnexpectedChar(c, _) => {
            format!("Unexpected character: {}", bounded(&c.to_string()))
        }
    }
}

/// Keep only characters the engine understands (paste path).
/// Common calculator glyphs are translated, not dropped:
/// dropping `×` from `2×3` would silently merge it into `23`.
/// Unknown characters become a space for the same reason:
/// dropping `&` from `2&3` would merge it into `23`, while
/// `2 3` is refused by the engine — an honest error instead
/// of a silent value change. (This also turns pasted tabs,
/// newlines and other whitespace into plain spaces.)
/// Output is capped at [`MAX_SANITIZED_CHARS`] characters.
pub fn sanitize(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        i += 1;
        // Superscript exponent run (`5²`, `5⁻¹`): a power,
        // not a droppable edge glyph. The whole run is one
        // exponent: an optional leading sign then digits. A
        // sign anywhere else (`5²⁻¹` manufactured `5^2^-1`),
        // a sign with no digits, or a run with no base to
        // raise (`²`, `2+²`) becomes a dangling caret the
        // engine refuses, never a fabricated power operator.
        if matches!(c, '⁰' | '¹' | '²' | '³' | '⁴'..='⁹' | '⁻' | '⁺') {
            let mut run = vec![c];
            while let Some(&n) = chars.get(i) {
                if matches!(n, '⁰' | '¹' | '²' | '³' | '⁴'..='⁹' | '⁻' | '⁺') {
                    run.push(n);
                    i += 1;
                } else {
                    break;
                }
            }
            let digits = run.iter().filter(|c| !matches!(c, '⁻' | '⁺')).count();
            let sign_ok = run
                .iter()
                .enumerate()
                .all(|(idx, c)| !matches!(c, '⁻' | '⁺') || idx == 0);
            let has_base = out
                .chars()
                .last()
                .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, ')' | '!' | '%'));
            if digits > 0 && sign_ok && has_base {
                out.push('^');
                for c in run {
                    out.push(match c {
                        '⁰' => '0',
                        '¹' => '1',
                        '²' => '2',
                        '³' => '3',
                        '⁻' => '-',
                        '⁺' => '+',
                        _ => (b'0' + (c as u32 - '⁰' as u32) as u8) as char,
                    });
                }
            } else {
                // A dangling caret the engine refuses; a space
                // separator would trim away at the end and the
                // base alone would evaluate (`5²⁻¹` as `5`).
                out.push('^');
            }
        } else {
            match c {
                c if c.is_ascii_alphanumeric()
                    || matches!(
                        c,
                        '.' | '+' | '-' | '*' | '/' | '^' | '(' | ')' | '%' | '!' | ',' | '_'
                    ) =>
                {
                    out.push(c)
                }
                // Spaces separate tokens but carry no value:
                // collapse runs and drop leading padding so
                // padding cannot eat the whole cap.
                ' ' => {
                    if !out.is_empty() && !out.ends_with(' ') {
                        out.push(' ');
                    }
                }
                '×' | '✕' | '✖' | '·' | '＊' => out.push('*'),
                '÷' | '／' => out.push('/'),
                '−' | '–' | '—' | '－' => out.push('-'),
                '＋' => out.push('+'),
                '．' => out.push('.'),
                '，' => out.push(','),
                '（' => out.push('('),
                '）' => out.push(')'),
                '％' => out.push('%'),
                '！' => out.push('!'),
                '＾' => out.push('^'),
                'π' => out.push_str("pi"),
                'τ' => out.push_str("tau"),
                'φ' => out.push_str("phi"),
                // `√(9)` is sqrt(9); a bare `√9` must
                // stay the engine's bare-root glyph, not merge
                // into the unknown identifier `sqrt9`.
                '√' => {
                    let next = chars[i..].iter().find(|n| **n != ' ');
                    if matches!(next, Some('(') | Some('（')) {
                        out.push_str("sqrt");
                    } else {
                        out.push('√');
                    }
                }
                '０'..='９' => out.push((b'0' + (c as u32 - '０' as u32) as u8) as char),
                _ if c.is_whitespace() => {
                    if !out.is_empty() && !out.ends_with(' ') {
                        out.push(' ');
                    }
                }
                _ => {
                    // Unknown glyph. It may only act as a
                    // space separator between two value
                    // tokens (`2&3` -> `2 3`, which the engine
                    // refuses as juxtaposition). Anywhere else
                    // a space would silently drop it and the
                    // rest would evaluate (`$5`, `5€`, `90°`,
                    // `sin(90°)`, `5€+3` all read as bare
                    // expressions), so it becomes a `#` the
                    // engine refuses, like the dangling caret
                    // for a baseless superscript.
                    let prev = out.trim_end().chars().last();
                    let next = chars[i..].iter().find(|n| !n.is_whitespace());
                    let prev_is_value = prev
                        .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, ')' | '!' | '%'));
                    let next_is_value = next.is_some_and(|c| {
                        c.is_ascii_alphanumeric()
                            || matches!(c, '.' | '(' | '（' | '√' | 'π' | 'τ' | 'φ' | '０'..='９')
                    });
                    if prev_is_value && next_is_value {
                        if !out.ends_with(' ') {
                            out.push(' ');
                        }
                    } else if !out.ends_with('#') {
                        if prev_is_value && !out.ends_with(' ') {
                            out.push(' ');
                        }
                        out.push('#');
                    }
                }
            }
        }
        if out.len() > MAX_SANITIZED_CHARS {
            break;
        }
    }
    out.trim().chars().take(MAX_SANITIZED_CHARS).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn type_str(c: &mut Calculator, s: &str) {
        for ch in s.chars() {
            c.type_char(ch);
        }
    }

    #[test]
    fn keypad_flow_and_chaining() {
        let mut c = Calculator::new();
        type_str(&mut c, "12+7");
        assert_eq!(c.display(), "19");
        c.press(Key::Equals);
        assert_eq!(c.display(), "19");
        assert_eq!(c.history.len(), 1);
        assert_eq!(c.history[0].expression, "12+7");
        // Operator chains from the result.
        type_str(&mut c, "*2=");
        assert_eq!(c.display(), "38");
        // Digit after equals starts fresh.
        type_str(&mut c, "5");
        assert_eq!(c.expression(), "5");
    }

    #[test]
    fn editing_rules() {
        let mut c = Calculator::new();
        type_str(&mut c, "007");
        assert_eq!(c.expression(), "7");
        type_str(&mut c, "..5");
        assert_eq!(c.expression(), "7.5");
        c.press(Key::Backspace);
        assert_eq!(c.expression(), "7.");
        c.press(Key::ClearEntry);
        assert_eq!(c.expression(), "");
        type_str(&mut c, "12+34");
        c.press(Key::ClearEntry);
        assert_eq!(c.expression(), "12+");
        // Operator replacement.
        type_str(&mut c, "*");
        assert_eq!(c.expression(), "12*");
        c.press(Key::Clear);
        assert_eq!(c.expression(), "");
        assert_eq!(c.display(), "0");
    }

    #[test]
    fn scientific_wrapping() {
        let mut c = Calculator::new();
        type_str(&mut c, "2+3");
        c.press(Key::Square);
        assert_eq!(c.expression(), "(2+3)^2");
        c.press(Key::Equals);
        assert_eq!(c.display(), "25");
        c.press(Key::Clear);
        type_str(&mut c, "9+7");
        c.press(Key::Func("sqrt"));
        assert_eq!(c.expression(), "sqrt(9+7)");
        assert_eq!(c.display(), "4");
        // Function at operand start inserts an open call; equals
        // auto-closes the parenthesis.
        c.press(Key::Clear);
        c.press(Key::Func("sin"));
        type_str(&mut c, "30");
        c.press(Key::Equals);
        assert_eq!(c.history.last().unwrap().expression, "sin(30)");
        assert_eq!(c.display(), "0.5");
    }

    #[test]
    fn negate_percent_reciprocal() {
        let mut c = Calculator::new();
        type_str(&mut c, "50");
        c.press(Key::Percent);
        assert_eq!(c.display(), "0.5");
        c.press(Key::Clear);
        type_str(&mut c, "5");
        c.press(Key::Negate);
        assert_eq!(c.expression(), "-5");
        c.press(Key::Negate);
        assert_eq!(c.expression(), "5");
        c.press(Key::Reciprocal);
        assert_eq!(c.expression(), "1/(5)");
        assert_eq!(c.display(), "0.2");
    }

    #[test]
    fn memory_and_angle() {
        let mut c = Calculator::new();
        type_str(&mut c, "40+2");
        c.press(Key::MemoryStore);
        assert_eq!(c.memory(), Some(42.0));
        c.press(Key::Clear);
        type_str(&mut c, "8");
        c.press(Key::MemoryAdd);
        assert_eq!(c.memory(), Some(50.0));
        c.press(Key::Clear);
        c.press(Key::MemoryRecall);
        assert_eq!(c.expression(), "50");
        c.press(Key::MemoryClear);
        assert_eq!(c.memory(), None);
        assert_eq!(c.angle, AngleMode::Deg);
        c.press(Key::ToggleAngle);
        assert_eq!(c.angle, AngleMode::Rad);
    }

    #[test]
    fn errors_surface_and_recover() {
        let mut c = Calculator::new();
        type_str(&mut c, "1/0=");
        assert_eq!(c.error(), Some("Cannot divide by zero"));
        assert_eq!(c.history.len(), 0);
        // Typing a digit clears the error and starts over.
        type_str(&mut c, "9");
        assert_eq!(c.error(), None);
    }

    #[test]
    fn multi_arg_typing_paste_and_backspace() {
        let mut c = Calculator::new();
        type_str(&mut c, "min(9,4)+max(1,2)=");
        assert_eq!(c.display(), "6");
        assert_eq!(c.history.last().unwrap().expression, "min(9,4)+max(1,2)");
        // Paste path keeps the separator comma.
        c.set_expression("gcd(48, 36)");
        assert_eq!(c.display(), "12");
        // Backspace removes a multi-arg function name whole.
        c.clear_history();
        c.press(Key::Clear);
        type_str(&mut c, "nthroot(");
        c.press(Key::Backspace);
        assert_eq!(c.expression(), "");
    }

    #[test]
    fn multi_arg_keys_wrap_insert_and_separate() {
        let mut c = Calculator::new();
        // At an operand start the key inserts an open call; the
        // comma key separates arguments, equals auto-closes.
        c.press(Key::MultiFunc("hypot"));
        type_str(&mut c, "3");
        assert!(c.comma_available());
        c.press(Key::Comma);
        type_str(&mut c, "4");
        c.press(Key::Equals);
        assert_eq!(c.history.last().unwrap().expression, "hypot(3,4)");
        assert_eq!(c.display(), "5");
        // After equals, the result becomes the first argument.
        c.press(Key::MultiFunc("min"));
        assert_eq!(c.expression(), "min(5,");
        type_str(&mut c, "9");
        c.press(Key::Comma);
        type_str(&mut c, "2=");
        assert_eq!(c.display(), "2");
        // After a complete expression it wraps as first argument.
        c.press(Key::Clear);
        type_str(&mut c, "48+12");
        c.press(Key::MultiFunc("gcd"));
        assert_eq!(c.expression(), "gcd(48+12,");
        type_str(&mut c, "45=");
        assert_eq!(c.display(), "15");
        // Nested: comma belongs to the innermost multi-arg call,
        // and is inert inside a nested single-argument call.
        c.press(Key::Clear);
        c.press(Key::MultiFunc("max"));
        c.press(Key::Func("sqrt"));
        type_str(&mut c, "16");
        assert!(!c.comma_available(), "inside sqrt( the comma is inert");
        c.press(Key::Comma);
        assert_eq!(c.expression(), "max(sqrt(16");
        c.press(Key::RParen);
        assert!(c.comma_available());
        c.press(Key::Comma);
        type_str(&mut c, "3=");
        assert_eq!(c.display(), "4");
        // Outside any call the comma key does nothing (typed
        // commas still group thousands through type_char).
        c.press(Key::Clear);
        type_str(&mut c, "1234");
        assert!(!c.comma_available());
        c.press(Key::Comma);
        assert_eq!(c.expression(), "1234");
        // After an operator the key inserts an open call inline.
        c.press(Key::Clear);
        type_str(&mut c, "1+");
        c.press(Key::MultiFunc("ncr"));
        type_str(&mut c, "5");
        c.press(Key::Comma);
        type_str(&mut c, "2=");
        assert_eq!(c.display(), "11");
    }

    #[test]
    fn new_function_tokens_edit_whole() {
        let mut c = Calculator::new();
        type_str(&mut c, "clamp(15,0,10)=");
        assert_eq!(c.display(), "10");
        c.press(Key::Clear);
        type_str(&mut c, "sec(");
        c.press(Key::Backspace);
        assert_eq!(c.expression(), "");
        type_str(&mut c, "egamma");
        c.press(Key::Backspace);
        assert_eq!(c.expression(), "");
        // phi/egamma count as operands for postfix keys.
        type_str(&mut c, "phi");
        c.press(Key::Factorial);
        assert_eq!(c.expression(), "phi!");
    }

    #[test]
    fn demo_is_real_evaluated_state() {
        let c = Calculator::demo();
        assert_eq!(c.history.len(), 4);
        assert_eq!(c.memory(), Some(42.0));
        assert_eq!(c.display(), "7,924");
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    fn type_str(c: &mut Calculator, s: &str) {
        for ch in s.chars() {
            c.type_char(ch);
        }
    }

    #[test]
    fn expression_length_and_depth_caps() {
        let mut c = Calculator::new();
        c.set_expression(&"1+".repeat(1000));
        assert_eq!(c.expression().chars().count(), MAX_EXPRESSION_CHARS);
        // Typing past the cap is refused, not truncated mid-token.
        c.set_expression(&"9".repeat(MAX_EXPRESSION_CHARS));
        c.press(Key::Digit(1));
        assert_eq!(c.expression().len(), MAX_EXPRESSION_CHARS);
        // Wrapping past the depth cap is refused whole.
        c.set_expression(&format!("{}1", "(".repeat(MAX_PAREN_DEPTH)));
        c.press(Key::Func("sqrt"));
        assert!(!c.expression().starts_with("sqrt"));
        // Over-deep pasted input is kept for editing but never
        // handed to the recursive-descent engine.
        c.set_expression(&format!("{}1{}", "(".repeat(200), ")".repeat(200)));
        assert_eq!(c.current_value(), None);
        c.press(Key::Equals);
        assert_eq!(c.error(), Some("Expression nested too deeply"));
        assert!(c.history.is_empty());
        // Backspace still works on it (shrinking always allowed).
        let before = c.expression().len();
        c.press(Key::Backspace);
        assert_eq!(c.expression().len(), before - 1);
        // History expressions always fit the 500-char store cap:
        // max-length expression at max depth, auto-closed.
        c.set_expression(&format!(
            "{}1{}",
            "(".repeat(MAX_PAREN_DEPTH),
            "+1".repeat(180)
        ));
        c.press(Key::Equals);
        if let Some(entry) = c.history.last() {
            assert!(entry.expression.len() <= 500, "{}", entry.expression.len());
        }
    }

    #[test]
    fn memory_is_always_finite_and_recall_never_merges_digits() {
        let mut c = Calculator::new();
        c.set_memory(Some(f64::INFINITY));
        assert_eq!(c.memory(), None);
        c.set_memory(Some(f64::NAN));
        assert_eq!(c.memory(), None);
        c.set_memory(Some(1e308));
        type_str(&mut c, "1e308");
        c.press(Key::MemoryAdd);
        assert_eq!(c.memory(), Some(1e308), "overflow keeps old register");
        assert_eq!(c.error(), Some("Result out of range"));
        // Recall replaces the typed number instead of merging.
        c.set_memory(Some(50.0));
        c.press(Key::Clear);
        type_str(&mut c, "2");
        c.press(Key::MemoryRecall);
        assert_eq!(c.expression(), "50");
        // Recall after a complete operand multiplies.
        c.press(Key::Clear);
        type_str(&mut c, "(2)");
        c.press(Key::MemoryRecall);
        assert_eq!(c.expression(), "(2)*50");
        assert_eq!(c.display(), "100");
        // Memory keys on an empty expression do not conjure a
        // zero register.
        let mut c = Calculator::new();
        c.press(Key::MemoryStore);
        c.press(Key::MemoryAdd);
        assert_eq!(c.memory(), None);
    }

    #[test]
    fn wrapping_keys_transform_the_displayed_value() {
        let mut c = Calculator::new();
        // Negate unwrap only for a genuinely negated group.
        c.set_expression("-(2)+(3)");
        c.press(Key::Negate);
        assert_eq!(c.expression(), "-(-(2)+(3))");
        assert_eq!(c.display(), "-1");
        c.set_expression("-(2+3)");
        c.press(Key::Negate);
        assert_eq!(c.expression(), "2+3");
        // Squaring a negative squares the value, not the term.
        c.set_expression("-5");
        c.press(Key::Square);
        assert_eq!(c.expression(), "(-5)^2");
        assert_eq!(c.display(), "25");
        // Wrapping auto-closes instead of unbalancing further.
        c.set_expression("(2+3");
        c.press(Key::Func("sqrt"));
        assert_eq!(c.expression(), "sqrt((2+3))");
        // Reciprocal of an incomplete expression is inert.
        c.set_expression("2+");
        c.press(Key::Reciprocal);
        assert_eq!(c.expression(), "2+");
        // Bogus function/constant names inject nothing.
        c.press(Key::Clear);
        c.press(Key::Func("evil("));
        c.press(Key::MultiFunc("sqrt"));
        c.press(Key::Constant("hax"));
        assert_eq!(c.expression(), "");
    }

    #[test]
    fn constants_are_operands_and_never_merge() {
        let mut c = Calculator::new();
        c.press(Key::Constant("phi"));
        c.press(Key::Add);
        type_str(&mut c, "1=");
        assert_eq!(c.history.last().unwrap().expression, "phi+1");
        c.press(Key::Clear);
        c.press(Key::Constant("pi"));
        c.press(Key::Digit(5));
        assert_eq!(c.expression(), "pi*5");
        c.press(Key::Clear);
        c.press(Key::Constant("pi"));
        c.press(Key::Constant("tau"));
        assert_eq!(c.expression(), "pi*tau");
        // Typing a function after a constant inserts the product.
        c.press(Key::Clear);
        type_str(&mut c, "pisin(30)=");
        assert_eq!(c.history.last().unwrap().expression, "pi*sin(30)");
        // An incomplete exponent is not an operand.
        c.press(Key::Clear);
        type_str(&mut c, "1e");
        c.press(Key::Percent);
        assert_eq!(c.expression(), "1e");
        type_str(&mut c, "3=");
        assert_eq!(c.display(), "1,000");
    }

    #[test]
    fn unary_minus_after_operators_and_commas() {
        let mut c = Calculator::new();
        type_str(&mut c, "2*-3=");
        assert_eq!(c.display(), "-6");
        c.press(Key::Clear);
        type_str(&mut c, "2^-2=");
        assert_eq!(c.display(), "0.25");
        c.press(Key::Clear);
        type_str(&mut c, "min(2,-3)=");
        assert_eq!(c.display(), "-3");
        // Replacing a dangling unary minus never stacks operators.
        c.press(Key::Clear);
        type_str(&mut c, "2*-");
        c.press(Key::Add);
        assert_eq!(c.expression(), "2+");
        c.press(Key::Clear);
        type_str(&mut c, "(-");
        c.press(Key::Add);
        assert_eq!(c.expression(), "(");
        // Operator replacement still works for binary operators.
        c.press(Key::Clear);
        type_str(&mut c, "12+");
        c.press(Key::Mul);
        assert_eq!(c.expression(), "12*");
    }

    #[test]
    fn number_token_covers_exponent_and_grouping() {
        let mut c = Calculator::new();
        c.set_expression("2+1.5e3");
        c.press(Key::ClearEntry);
        assert_eq!(c.expression(), "2+");
        c.set_expression("1,234");
        c.press(Key::ClearEntry);
        assert_eq!(c.expression(), "");
        // Dot inside an exponent is inert.
        c.set_expression("1e5");
        c.press(Key::Dot);
        assert_eq!(c.expression(), "1e5");
        // Backspace removes any known function whole, and
        // named constants whole.
        c.press(Key::Clear);
        type_str(&mut c, "floor(");
        c.press(Key::Backspace);
        assert_eq!(c.expression(), "");
        type_str(&mut c, "2+phi");
        c.press(Key::Backspace);
        assert_eq!(c.expression(), "2+");
    }

    #[test]
    fn sanitize_translates_glyphs_and_caps() {
        assert_eq!(sanitize("2×3÷4−1"), "2*3/4-1");
        assert_eq!(sanitize("π+√(9)"), "pi+sqrt(9)");
        assert_eq!(sanitize("１２＋３"), "12+3");
        assert_eq!(sanitize(&"1".repeat(5000)).len(), MAX_SANITIZED_CHARS);
        let mut c = Calculator::new();
        c.set_expression("2×3");
        assert_eq!(c.display(), "6");
    }

    #[test]
    fn equals_and_error_label_bounds() {
        let mut c = Calculator::new();
        type_str(&mut c, "2+3==");
        assert_eq!(c.history.len(), 1, "repeated equals does not re-record");
        // A history vec pre-grown past the cap (pub field) is
        // drained back to the cap on the next equals.
        for i in 0..(HISTORY_CAP + 50) {
            c.history.push(HistoryEntry {
                expression: "1".into(),
                result: i as f64,
            });
        }
        type_str(&mut c, "4=");
        assert_eq!(c.history.len(), HISTORY_CAP);
        // Error labels bound and de-control embedded text.
        let label = error_label(&CalcError::UnknownName(format!(
            "{}\n\x1b[31m",
            "x".repeat(200)
        )));
        assert!(label.chars().count() < 60, "{label:?}");
        assert!(!label.contains('\n') && !label.contains('\x1b'));
    }
    #[test]
    fn implicit_constant_operand_and_fresh_after_error() {
        let mut c = Calculator::new();
        for ch in "2pi+1".chars() {
            c.type_char(ch);
        }
        assert_eq!(c.expression(), "2pi+1");
        c.press(Key::Equals);
        assert!(c.error().is_none(), "{:?}", c.error());
        // Comma available inside 2min(3,4).
        let mut c = Calculator::new();
        c.set_expression("2min(3");
        assert!(c.comma_available());
        c.press(Key::Backspace);
        c.press(Key::Backspace);
        assert_eq!(c.expression(), "2");
        // Digit after error starts fresh.
        let mut c = Calculator::new();
        c.set_expression("1/0");
        c.press(Key::Equals);
        assert!(c.error().is_some());
        c.press(Key::Digit(9));
        assert_eq!(c.expression(), "9");
        // Digit after closed operand multiplies.
        let mut c = Calculator::new();
        c.set_expression("(2)");
        c.press(Key::Digit(3));
        assert_eq!(c.expression(), "(2)*3");
        // Preview auto-closes.
        let mut c = Calculator::new();
        c.set_expression("sin(30");
        assert_eq!(c.display(), "0.5");
        // Negate guard + clear-entry token.
        let mut c = Calculator::new();
        c.set_expression("2+");
        c.press(Key::Negate);
        assert_eq!(c.expression(), "2+");
        c.set_expression("2+pi");
        c.press(Key::ClearEntry);
        assert_eq!(c.expression(), "2+");
    }
}
