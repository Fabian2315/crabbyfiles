//! Spreadsheet what-if analysis (Leap-36): scenario
//! manager, goal seek and data tables over one shared
//! model — the surface behind the Sheets what-if panel,
//! the `--whatif` CLI and the `sheets_what_if_evaluate` /
//! `sheets_what_if_goal_seek` agent verbs.
//!
//! A model is a named formula over named variables
//! (`revenue - cost * units`), evaluated by a small safe
//! expression parser (numbers, variables, `+ - * / ^`,
//! parentheses, unary minus, `min`/`max`/`abs`/`sqrt`).
//! Scenarios are named variable overrides compared against
//! the base case; goal seek bisects one variable to a
//! target result inside stated bounds; a data table sweeps
//! one variable (optionally crossed with a second) over
//! stated values. Bounds refuse rather than clamp: unknown
//! variables, division by zero, non-finite results, a goal
//! with no sign change in bounds, and oversized
//! formulas/tables all refuse. Nothing here writes to a
//! sheet by itself — applying a scenario is a separate,
//! confirmation-gated step that names the exact values.
//! Persistence is strict atomic owner-only (0600); symlink
//! / corrupt / oversized sidecars are refused.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const WHAT_IF_FILE: &str = "what-if.txt";
pub const MAX_WHAT_IF_BYTES: usize = 256 * 1024;
pub const MAX_FORMULA_CHARS: usize = 512;
pub const MAX_VARIABLES: usize = 64;
pub const MAX_SCENARIOS: usize = 64;
pub const MAX_TABLE_VALUES: usize = 64;
pub const MAX_TABLE_CELLS: usize = 1024;
pub const MAX_NAME_CHARS: usize = 64;
const MAX_DEPTH: usize = 64;

fn valid_name(text: &str, what: &str) -> Result<(), String> {
    if text.is_empty()
        || text.chars().count() > MAX_NAME_CHARS
        || !text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == ' ')
        || text.trim() != text
    {
        return Err(format!(
            "what-if {what} {text:?} is not a valid name (letters, digits, space, _ and -, max {MAX_NAME_CHARS})"
        ));
    }
    Ok(())
}

fn valid_var(text: &str) -> Result<(), String> {
    if text.is_empty()
        || text.len() > MAX_NAME_CHARS
        || !text.chars().next().unwrap().is_ascii_alphabetic() && !text.starts_with('_')
        || !text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(format!(
            "what-if variable {text:?} is not a valid identifier"
        ));
    }
    Ok(())
}

fn finite(value: f64, what: &str) -> Result<f64, String> {
    if value.is_finite() {
        Ok(value)
    } else {
        Err(format!("what-if {what} is not finite; refusing"))
    }
}

// ---------------------------------------------------------- expressions

#[derive(Clone, Debug, PartialEq)]
enum Expr {
    Num(f64),
    Var(String),
    Neg(Box<Expr>),
    Bin(char, Box<Expr>, Box<Expr>),
    Call(String, Vec<Expr>),
}

struct Parser<'a> {
    chars: Vec<char>,
    pos: usize,
    depth: usize,
    _src: &'a str,
}

impl Parser<'_> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn bump(&mut self) -> Option<char> {
        let c = self.peek();
        if c.is_some() {
            self.pos += 1;
        }
        c
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(c) if c.is_whitespace()) {
            self.pos += 1;
        }
    }
    fn expr(&mut self) -> Result<Expr, String> {
        let mut lhs = self.term()?;
        loop {
            self.skip_ws();
            match self.peek() {
                Some(op @ ('+' | '-')) => {
                    self.bump();
                    let rhs = self.term()?;
                    lhs = Expr::Bin(op, Box::new(lhs), Box::new(rhs));
                }
                _ => return Ok(lhs),
            }
        }
    }
    fn term(&mut self) -> Result<Expr, String> {
        let mut lhs = self.power()?;
        loop {
            self.skip_ws();
            match self.peek() {
                Some(op @ ('*' | '/')) => {
                    self.bump();
                    let rhs = self.power()?;
                    lhs = Expr::Bin(op, Box::new(lhs), Box::new(rhs));
                }
                _ => return Ok(lhs),
            }
        }
    }
    fn power(&mut self) -> Result<Expr, String> {
        let base = self.unary()?;
        self.skip_ws();
        if self.peek() == Some('^') {
            self.bump();
            let exp = self.power()?;
            return Ok(Expr::Bin('^', Box::new(base), Box::new(exp)));
        }
        Ok(base)
    }
    fn unary(&mut self) -> Result<Expr, String> {
        self.skip_ws();
        if self.peek() == Some('-') {
            self.bump();
            return Ok(Expr::Neg(Box::new(self.unary()?)));
        }
        if self.peek() == Some('+') {
            self.bump();
            return self.unary();
        }
        self.atom()
    }
    fn atom(&mut self) -> Result<Expr, String> {
        self.skip_ws();
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err("what-if formula nests too deeply; refusing".into());
        }
        let out = match self.peek() {
            Some('(') => {
                self.bump();
                let inner = self.expr()?;
                self.skip_ws();
                if self.bump() != Some(')') {
                    return Err("what-if formula is missing a closing parenthesis".into());
                }
                inner
            }
            Some(c) if c.is_ascii_digit() || c == '.' => {
                let start = self.pos;
                while matches!(self.peek(), Some(c) if c.is_ascii_digit() || c == '.') {
                    self.pos += 1;
                }
                // Optional exponent, only when well-formed.
                if matches!(self.peek(), Some('e' | 'E')) {
                    let save = self.pos;
                    self.pos += 1;
                    if matches!(self.peek(), Some('+' | '-')) {
                        self.pos += 1;
                    }
                    if matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                        while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                            self.pos += 1;
                        }
                    } else {
                        self.pos = save;
                    }
                }
                let text: String = self.chars[start..self.pos].iter().collect();
                let value: f64 = text
                    .parse()
                    .map_err(|_| format!("what-if number {text:?} is malformed"))?;
                Expr::Num(finite(value, "number")?)
            }
            Some(c) if c.is_ascii_alphabetic() || c == '_' => {
                let start = self.pos;
                while matches!(self.peek(), Some(c) if c.is_ascii_alphanumeric() || c == '_') {
                    self.pos += 1;
                }
                let name: String = self.chars[start..self.pos].iter().collect();
                self.skip_ws();
                if self.peek() == Some('(') {
                    if !matches!(name.as_str(), "min" | "max" | "abs" | "sqrt") {
                        return Err(format!(
                            "what-if function {name:?} is not supported (min|max|abs|sqrt)"
                        ));
                    }
                    self.bump();
                    let mut args = vec![self.expr()?];
                    loop {
                        self.skip_ws();
                        if self.peek() == Some(',') {
                            self.bump();
                            args.push(self.expr()?);
                        } else {
                            break;
                        }
                    }
                    self.skip_ws();
                    if self.bump() != Some(')') {
                        return Err(format!(
                            "what-if call {name}(...) is missing a closing parenthesis"
                        ));
                    }
                    let want = match name.as_str() {
                        "abs" | "sqrt" => 1,
                        _ => 2,
                    };
                    if args.len() != want {
                        return Err(format!(
                            "what-if {name} takes {want} argument(s), got {}",
                            args.len()
                        ));
                    }
                    Expr::Call(name, args)
                } else {
                    valid_var(&name)?;
                    Expr::Var(name)
                }
            }
            other => {
                return Err(format!(
                    "what-if formula has an unexpected character {other:?}"
                ))
            }
        };
        self.depth -= 1;
        Ok(out)
    }
}

fn parse_formula(formula: &str) -> Result<Expr, String> {
    if formula.trim().is_empty() || formula.chars().count() > MAX_FORMULA_CHARS {
        return Err(format!(
            "what-if formula is empty or over {MAX_FORMULA_CHARS} chars; refusing"
        ));
    }
    if formula.chars().any(|c| c.is_control()) {
        return Err("what-if formula holds control characters".into());
    }
    let mut parser = Parser {
        chars: formula.chars().collect(),
        pos: 0,
        depth: 0,
        _src: formula,
    };
    let expr = parser.expr()?;
    parser.skip_ws();
    if parser.pos != parser.chars.len() {
        return Err("what-if formula has trailing characters; refusing".into());
    }
    Ok(expr)
}

fn eval(expr: &Expr, vars: &BTreeMap<String, f64>) -> Result<f64, String> {
    let value = match expr {
        Expr::Num(n) => *n,
        Expr::Var(name) => *vars
            .get(name)
            .ok_or_else(|| format!("what-if variable {name:?} has no value; refusing"))?,
        Expr::Neg(inner) => -eval(inner, vars)?,
        Expr::Bin(op, lhs, rhs) => {
            let (a, b) = (eval(lhs, vars)?, eval(rhs, vars)?);
            match op {
                '+' => a + b,
                '-' => a - b,
                '*' => a * b,
                '/' => {
                    if b == 0.0 {
                        return Err("what-if division by zero; refusing".into());
                    }
                    a / b
                }
                '^' => a.powf(b),
                _ => unreachable!(),
            }
        }
        Expr::Call(name, args) => {
            let values: Vec<f64> = args
                .iter()
                .map(|a| eval(a, vars))
                .collect::<Result<_, _>>()?;
            match name.as_str() {
                "min" => values[0].min(values[1]),
                "max" => values[0].max(values[1]),
                "abs" => values[0].abs(),
                "sqrt" => {
                    if values[0] < 0.0 {
                        return Err("what-if sqrt of a negative value; refusing".into());
                    }
                    values[0].sqrt()
                }
                _ => unreachable!(),
            }
        }
    };
    finite(value, "result")
}

fn collect_vars(expr: &Expr, out: &mut Vec<String>) {
    match expr {
        Expr::Var(name) => {
            if !out.contains(name) {
                out.push(name.clone());
            }
        }
        Expr::Neg(inner) => collect_vars(inner, out),
        Expr::Bin(_, a, b) => {
            collect_vars(a, out);
            collect_vars(b, out);
        }
        Expr::Call(_, args) => {
            for arg in args {
                collect_vars(arg, out);
            }
        }
        Expr::Num(_) => {}
    }
}

pub fn fmt_num(value: f64) -> String {
    if value == value.trunc() && value.abs() < 1e15 {
        format!("{}", value as i64)
    } else {
        let text = format!("{value:.6}");
        text.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

// ---------------------------------------------------------- model

#[derive(Clone, Debug, PartialEq)]
pub struct Scenario {
    pub name: String,
    pub overrides: BTreeMap<String, f64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct WhatIfModel {
    pub name: String,
    pub formula: String,
    pub variables: BTreeMap<String, f64>,
    pub scenarios: Vec<Scenario>,
}

impl WhatIfModel {
    pub fn new(
        name: &str,
        formula: &str,
        variables: BTreeMap<String, f64>,
    ) -> Result<WhatIfModel, String> {
        valid_name(name, "model name")?;
        let expr = parse_formula(formula)?;
        if variables.len() > MAX_VARIABLES {
            return Err(format!(
                "what-if model over {MAX_VARIABLES} variables; refusing"
            ));
        }
        for (var, value) in &variables {
            valid_var(var)?;
            finite(*value, "variable value")?;
        }
        let mut used = Vec::new();
        collect_vars(&expr, &mut used);
        for var in &used {
            if !variables.contains_key(var) {
                return Err(format!(
                    "what-if formula uses {var:?} but no base value was given; refusing"
                ));
            }
        }
        let model = WhatIfModel {
            name: name.into(),
            formula: formula.into(),
            variables,
            scenarios: Vec::new(),
        };
        model.evaluate()?;
        Ok(model)
    }

    pub fn evaluate(&self) -> Result<f64, String> {
        eval(&parse_formula(&self.formula)?, &self.variables)
    }

    pub fn evaluate_with(&self, overrides: &BTreeMap<String, f64>) -> Result<f64, String> {
        let mut vars = self.variables.clone();
        for (var, value) in overrides {
            valid_var(var)?;
            finite(*value, "override value")?;
            if !vars.contains_key(var) {
                return Err(format!(
                    "what-if override names unknown variable {var:?}; refusing"
                ));
            }
            vars.insert(var.clone(), *value);
        }
        eval(&parse_formula(&self.formula)?, &vars)
    }

    pub fn add_scenario(
        &mut self,
        name: &str,
        overrides: BTreeMap<String, f64>,
    ) -> Result<String, String> {
        valid_name(name, "scenario name")?;
        if overrides.is_empty() {
            return Err("what-if scenario overrides nothing; refusing".into());
        }
        // Validate by evaluating before recording anything.
        let result = self.evaluate_with(&overrides)?;
        if let Some(existing) = self.scenarios.iter_mut().find(|s| s.name == name) {
            existing.overrides = overrides;
        } else {
            if self.scenarios.len() >= MAX_SCENARIOS {
                return Err(format!(
                    "what-if model already has {MAX_SCENARIOS} scenarios; refusing"
                ));
            }
            self.scenarios.push(Scenario {
                name: name.into(),
                overrides,
            });
        }
        Ok(format!("scenario {name}: result {}", fmt_num(result)))
    }

    /// Scenario comparison lines: base vs each scenario,
    /// exact overrides and deltas named.
    pub fn scenario_lines(&self) -> Result<Vec<String>, String> {
        let base = self.evaluate()?;
        let mut lines = vec![
            format!("What-if model {}: {}", self.name, self.formula),
            format!(
                "Base: {} = {}",
                self.variables
                    .iter()
                    .map(|(k, v)| format!("{k}={}", fmt_num(*v)))
                    .collect::<Vec<_>>()
                    .join(", "),
                fmt_num(base)
            ),
        ];
        if self.scenarios.is_empty() {
            lines.push("No scenarios recorded yet.".into());
        }
        for scenario in &self.scenarios {
            let result = self.evaluate_with(&scenario.overrides)?;
            lines.push(format!(
                "Scenario {}: {} => {} (delta {})",
                scenario.name,
                scenario
                    .overrides
                    .iter()
                    .map(|(k, v)| format!("{k}={}", fmt_num(*v)))
                    .collect::<Vec<_>>()
                    .join(", "),
                fmt_num(result),
                fmt_num(result - base)
            ));
        }
        lines.push(
            "Preview only: no sheet cell changes until a scenario is applied with confirmation."
                .into(),
        );
        Ok(lines)
    }

    /// The apply plan for one scenario: exact variable
    /// values that would be written, nothing applied yet.
    pub fn apply_plan(&self, scenario_name: &str) -> Result<Vec<String>, String> {
        let scenario = self
            .scenarios
            .iter()
            .find(|s| s.name == scenario_name)
            .ok_or_else(|| format!("no what-if scenario named {scenario_name:?}"))?;
        let result = self.evaluate_with(&scenario.overrides)?;
        let mut lines = vec![format!(
            "Apply plan: scenario {} of model {} ({})",
            scenario.name, self.name, self.formula
        )];
        for (var, value) in &scenario.overrides {
            lines.push(format!(
                "Set {var}: {} -> {}",
                fmt_num(self.variables[var]),
                fmt_num(*value)
            ));
        }
        lines.push(format!("Result after apply: {}", fmt_num(result)));
        lines.push(
            "Confirmation writes exactly these variable values to the model record; sheet cells are not rewritten by this plan."
                .into(),
        );
        Ok(lines)
    }

    pub fn apply_scenario(&mut self, scenario_name: &str) -> Result<String, String> {
        let scenario = self
            .scenarios
            .iter()
            .find(|s| s.name == scenario_name)
            .ok_or_else(|| format!("no what-if scenario named {scenario_name:?}"))?
            .clone();
        for (var, value) in &scenario.overrides {
            self.variables.insert(var.clone(), *value);
        }
        Ok(format!(
            "applied scenario {}: result {}",
            scenario.name,
            fmt_num(self.evaluate()?)
        ))
    }

    /// Goal seek: bisect `variable` inside `[lo, hi]` until
    /// the formula hits `target`. Refuses when the target is
    /// not bracketed (no sign change) — never extrapolates.
    pub fn goal_seek(
        &self,
        variable: &str,
        target: f64,
        lo: f64,
        hi: f64,
    ) -> Result<GoalSeekResult, String> {
        valid_var(variable)?;
        finite(target, "goal target")?;
        finite(lo, "goal lower bound")?;
        finite(hi, "goal upper bound")?;
        if !self.variables.contains_key(variable) {
            return Err(format!(
                "what-if goal seek names unknown variable {variable:?}"
            ));
        }
        if lo >= hi {
            return Err(format!(
                "what-if goal bounds [{}, {}] are empty or reversed; refusing",
                fmt_num(lo),
                fmt_num(hi)
            ));
        }
        let at = |value: f64| {
            let mut overrides = BTreeMap::new();
            overrides.insert(variable.to_string(), value);
            self.evaluate_with(&overrides)
        };
        let (mut a, mut b) = (lo, hi);
        let (mut fa, fb) = (at(a)? - target, at(b)? - target);
        if fa == 0.0 {
            return Ok(GoalSeekResult {
                variable: variable.into(),
                value: a,
                result: target,
                iterations: 0,
            });
        }
        if fb == 0.0 {
            return Ok(GoalSeekResult {
                variable: variable.into(),
                value: b,
                result: target,
                iterations: 0,
            });
        }
        if fa.signum() == fb.signum() {
            return Err(format!(
                "what-if goal {} is not bracketed: {}={} gives {}, {}={} gives {}; refusing to extrapolate",
                fmt_num(target),
                variable,
                fmt_num(lo),
                fmt_num(fa + target),
                variable,
                fmt_num(hi),
                fmt_num(fb + target)
            ));
        }
        let mut iterations = 0u32;
        let mut mid = a;
        for _ in 0..200 {
            iterations += 1;
            mid = (a + b) / 2.0;
            let fm = at(mid)? - target;
            if fm.abs() <= 1e-9 * (1.0 + target.abs()) || (b - a).abs() <= 1e-12 {
                break;
            }
            if fm.signum() == fa.signum() {
                a = mid;
                fa = fm;
            } else {
                b = mid;
            }
        }
        Ok(GoalSeekResult {
            variable: variable.into(),
            value: mid,
            result: at(mid)?,
            iterations,
        })
    }

    /// One-variable data table, optionally crossed with a
    /// second variable. Bounded cells; refuses oversize.
    pub fn data_table(
        &self,
        variable: &str,
        values: &[f64],
        second: Option<(&str, &[f64])>,
    ) -> Result<Vec<String>, String> {
        valid_var(variable)?;
        if !self.variables.contains_key(variable) {
            return Err(format!(
                "what-if data table names unknown variable {variable:?}"
            ));
        }
        if values.is_empty() || values.len() > MAX_TABLE_VALUES {
            return Err(format!(
                "what-if data table needs 1..={MAX_TABLE_VALUES} values; refusing"
            ));
        }
        for value in values {
            finite(*value, "table value")?;
        }
        let mut lines = vec![format!(
            "Data table for model {} ({})",
            self.name, self.formula
        )];
        match second {
            None => {
                lines.push(format!("{variable} | result"));
                for value in values {
                    let mut overrides = BTreeMap::new();
                    overrides.insert(variable.to_string(), *value);
                    lines.push(format!(
                        "{} | {}",
                        fmt_num(*value),
                        fmt_num(self.evaluate_with(&overrides)?)
                    ));
                }
            }
            Some((var2, values2)) => {
                valid_var(var2)?;
                if var2 == variable {
                    return Err("what-if data table variables must differ".into());
                }
                if !self.variables.contains_key(var2) {
                    return Err(format!(
                        "what-if data table names unknown variable {var2:?}"
                    ));
                }
                if values2.is_empty() || values2.len() > MAX_TABLE_VALUES {
                    return Err(format!(
                        "what-if data table needs 1..={MAX_TABLE_VALUES} second values; refusing"
                    ));
                }
                if values.len() * values2.len() > MAX_TABLE_CELLS {
                    return Err(format!(
                        "what-if data table of {} cells over the {MAX_TABLE_CELLS} cap; refusing",
                        values.len() * values2.len()
                    ));
                }
                for value in values2 {
                    finite(*value, "table value")?;
                }
                lines.push(format!(
                    "{variable} \\ {var2} | {}",
                    values2
                        .iter()
                        .map(|v| fmt_num(*v))
                        .collect::<Vec<_>>()
                        .join(" | ")
                ));
                for value in values {
                    let mut cells = Vec::new();
                    for value2 in values2 {
                        let mut overrides = BTreeMap::new();
                        overrides.insert(variable.to_string(), *value);
                        overrides.insert(var2.to_string(), *value2);
                        cells.push(fmt_num(self.evaluate_with(&overrides)?));
                    }
                    lines.push(format!("{} | {}", fmt_num(*value), cells.join(" | ")));
                }
            }
        }
        lines.push("Preview only: the table writes no sheet cells.".into());
        Ok(lines)
    }

    /// Labelled demo fixture (in-memory only).
    pub fn demo() -> WhatIfModel {
        let mut vars = BTreeMap::new();
        vars.insert("price".into(), 25.0);
        vars.insert("units".into(), 400.0);
        vars.insert("cost".into(), 12.0);
        let mut model = WhatIfModel::new("Margin", "units * (price - cost)", vars)
            .expect("demo model is valid");
        let mut growth = BTreeMap::new();
        growth.insert("units".into(), 600.0);
        let _ = model.add_scenario("Growth", growth);
        let mut discount = BTreeMap::new();
        discount.insert("price".into(), 20.0);
        discount.insert("units".into(), 550.0);
        let _ = model.add_scenario("Discount", discount);
        model
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-what-if v1\n");
        out.push_str(&format!(
            "model: {}|{}\n",
            esc(&self.name),
            esc(&self.formula)
        ));
        for (var, value) in &self.variables {
            out.push_str(&format!("var: {}|{}\n", esc(var), fmt_num(*value)));
        }
        for scenario in &self.scenarios {
            let overrides = scenario
                .overrides
                .iter()
                .map(|(k, v)| format!("{}={}", esc(k), fmt_num(*v)))
                .collect::<Vec<_>>()
                .join(",");
            out.push_str(&format!(
                "scenario: {}|{}\n",
                esc(&scenario.name),
                overrides
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<WhatIfModel, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-what-if v1") {
            return Err("what-if file has an unknown header".into());
        }
        let mut model: Option<(String, String)> = None;
        let mut vars = BTreeMap::new();
        let mut scenarios: Vec<(String, BTreeMap<String, f64>)> = Vec::new();
        for line in lines {
            if let Some(rest) = line.strip_prefix("model: ") {
                if model.is_some() {
                    return Err("what-if file repeats the model record; refusing".into());
                }
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 2 {
                    return Err(format!("what-if model record {line:?} is malformed"));
                }
                model = Some((unesc(parts[0])?, unesc(parts[1])?));
            } else if let Some(rest) = line.strip_prefix("var: ") {
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 2 {
                    return Err(format!("what-if var record {line:?} is malformed"));
                }
                let var = unesc(parts[0])?;
                let value: f64 = parts[1]
                    .parse()
                    .map_err(|_| format!("what-if var record {line:?} has a bad value"))?;
                if vars
                    .insert(var.clone(), finite(value, "variable value")?)
                    .is_some()
                {
                    return Err(format!("what-if file repeats variable {var:?}; refusing"));
                }
            } else if let Some(rest) = line.strip_prefix("scenario: ") {
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 2 {
                    return Err(format!("what-if scenario record {line:?} is malformed"));
                }
                let mut overrides = BTreeMap::new();
                for pair in parts[1].split(',') {
                    let (var, value) = pair
                        .split_once('=')
                        .ok_or_else(|| format!("what-if scenario record {line:?} is malformed"))?;
                    let value: f64 = value
                        .parse()
                        .map_err(|_| format!("what-if scenario record {line:?} has a bad value"))?;
                    overrides.insert(unesc(var)?, finite(value, "override value")?);
                }
                scenarios.push((unesc(parts[0])?, overrides));
            } else {
                return Err(format!("what-if file has an unknown record {line:?}"));
            }
        }
        let (name, formula) = model.ok_or("what-if file has no model record")?;
        let mut built = WhatIfModel::new(&name, &formula, vars)?;
        for (scenario_name, overrides) in scenarios {
            if built.scenarios.iter().any(|s| s.name == scenario_name) {
                return Err(format!(
                    "what-if file repeats scenario {scenario_name:?}; refusing"
                ));
            }
            built.add_scenario(&scenario_name, overrides)?;
        }
        Ok(built)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct GoalSeekResult {
    pub variable: String,
    pub value: f64,
    pub result: f64,
    pub iterations: u32,
}

impl GoalSeekResult {
    pub fn line(&self, target: f64) -> String {
        format!(
            "Goal seek: {} = {} gives {} (target {}, {} bisection step(s)); preview only, nothing applied",
            self.variable,
            fmt_num(self.value),
            fmt_num(self.result),
            fmt_num(target),
            self.iterations
        )
    }
}

/// Parse `x=1,y=2.5` variable assignments (CLI/agent spec).
pub fn parse_assignments(spec: &str) -> Result<BTreeMap<String, f64>, String> {
    let mut out = BTreeMap::new();
    if spec.trim().is_empty() {
        return Ok(out);
    }
    for pair in spec.split(',') {
        let (var, value) = pair
            .split_once('=')
            .ok_or_else(|| format!("what-if assignment {pair:?} wants name=value"))?;
        valid_var(var.trim())?;
        let value: f64 = value
            .trim()
            .parse()
            .map_err(|_| format!("what-if assignment {pair:?} has a bad number"))?;
        if out
            .insert(var.trim().to_string(), finite(value, "variable value")?)
            .is_some()
        {
            return Err(format!("what-if assignment repeats {var:?}; refusing"));
        }
    }
    if out.len() > MAX_VARIABLES {
        return Err(format!(
            "what-if assignments over {MAX_VARIABLES} variables; refusing"
        ));
    }
    Ok(out)
}

fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace(',', "%2C")
        .replace('=', "%3D")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unesc(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("bad escape at end of what-if file".into());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "bad escape in what-if file".to_string())?;
            out.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| format!("bad escape %{hex} in what-if file"))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "what-if file is not UTF-8".to_string())
}

pub fn what_if_path(dir: &Path) -> PathBuf {
    dir.join(WHAT_IF_FILE)
}

pub fn load_what_if(dir: &Path) -> Result<Option<WhatIfModel>, String> {
    let path = what_if_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "what-if {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_WHAT_IF_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_WHAT_IF_BYTES {
        return Err(format!("what-if file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("what-if file {} is not UTF-8", path.display()))?;
    WhatIfModel::decode(&text).map(Some)
}

pub fn save_what_if(dir: &Path, model: &WhatIfModel) -> Result<PathBuf, String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = what_if_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "what-if {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".what-if.tmp-{}-{}",
        std::process::id(),
        SAVE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(model.encode().as_bytes())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
            Ok(path)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluate_scenarios_and_apply_plan() {
        let mut model = WhatIfModel::demo();
        assert_eq!(model.evaluate().unwrap(), 5200.0);
        let lines = model.scenario_lines().unwrap().join("\n");
        assert!(lines.contains("Scenario Growth"), "{lines}");
        assert!(lines.contains("delta 2600"), "{lines}");
        assert!(lines.contains("Scenario Discount"), "{lines}");
        let plan = model.apply_plan("Growth").unwrap().join("\n");
        assert!(plan.contains("Set units: 400 -> 600"), "{plan}");
        assert!(model.apply_plan("Missing").is_err());
        let applied = model.apply_scenario("Growth").unwrap();
        assert!(applied.contains("7800"), "{applied}");
        assert_eq!(model.variables["units"], 600.0);
    }

    #[test]
    fn goal_seek_brackets_and_refuses_unbracketed() {
        let model = WhatIfModel::demo();
        // units * 13 = 7800 -> units 600.
        let seek = model.goal_seek("units", 7800.0, 0.0, 2000.0).unwrap();
        assert!((seek.value - 600.0).abs() < 0.01, "{seek:?}");
        assert!(seek.line(7800.0).contains("preview only"));
        // Target beyond the bracket refuses, never extrapolates.
        assert!(model.goal_seek("units", 999_999.0, 0.0, 2000.0).is_err());
        assert!(model.goal_seek("units", 1.0, 10.0, 10.0).is_err());
        assert!(model.goal_seek("nope", 1.0, 0.0, 1.0).is_err());
    }

    #[test]
    fn data_table_one_and_two_variables() {
        let model = WhatIfModel::demo();
        let lines = model
            .data_table("units", &[100.0, 400.0], None)
            .unwrap()
            .join("\n");
        assert!(lines.contains("100 | 1300"), "{lines}");
        assert!(lines.contains("400 | 5200"), "{lines}");
        let grid = model
            .data_table("units", &[100.0], Some(("price", &[20.0, 25.0])))
            .unwrap()
            .join("\n");
        assert!(grid.contains("100 | 800 | 1300"), "{grid}");
        assert!(model.data_table("units", &[], None).is_err());
        assert!(model
            .data_table("units", &[1.0], Some(("units", &[2.0])))
            .is_err());
        let many: Vec<f64> = (0..65).map(|i| i as f64).collect();
        assert!(model.data_table("units", &many, None).is_err());
    }

    #[test]
    fn parser_refusals_and_functions() {
        let mut vars = BTreeMap::new();
        vars.insert("x".into(), 9.0);
        let model = WhatIfModel::new(
            "F",
            "sqrt(x) + max(x, 2) - min(x, 4) + abs(-1)",
            vars.clone(),
        )
        .unwrap();
        assert_eq!(model.evaluate().unwrap(), 3.0 + 9.0 - 4.0 + 1.0);
        assert!(WhatIfModel::new("F", "x / 0", vars.clone()).is_err());
        assert!(WhatIfModel::new("F", "y + 1", vars.clone()).is_err());
        assert!(WhatIfModel::new("F", "evil(x)", vars.clone()).is_err());
        assert!(WhatIfModel::new("F", "x +", vars.clone()).is_err());
        assert!(WhatIfModel::new("F", "x; drop", vars).is_err());
        assert!(parse_assignments("x=1,x=2").is_err());
        assert_eq!(parse_assignments("x=1.5").unwrap()["x"], 1.5);
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let model = WhatIfModel::demo();
        assert_eq!(WhatIfModel::decode(&model.encode()).unwrap(), model);
        assert!(WhatIfModel::decode("nope\n").is_err());
        assert!(WhatIfModel::decode(&format!("{}junk\n", model.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-office-what-if-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_what_if(&dir).unwrap(), None);
        save_what_if(&dir, &model).unwrap();
        assert_eq!(load_what_if(&dir).unwrap(), Some(model.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(what_if_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, model.encode()).unwrap();
            fs::remove_file(what_if_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, what_if_path(&dir)).unwrap();
            assert!(load_what_if(&dir).is_err());
            assert!(save_what_if(&dir, &model).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
