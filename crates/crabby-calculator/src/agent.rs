//! Semantic agent API: a UI-free facade over the calculator for
//! agents and automation, following the suite pattern (see
//! crabby-services): explicit permissions, confirmation for
//! state-changing control actions, and an audit entry for every
//! evaluation and control attempt, allowed or refused.
//!
//! This is a library facade, not a network service: nothing here
//! opens a socket. A future suite agent bus can expose it once
//! transport + caller authentication exist; until then the GUI
//! and tests are the only callers, which the README labels.

use crate::analysis::{
    breakdown_between, business_days_between, parse_dataset, summarize, Date, Summary,
};
use crate::calc::{Calculator, HistoryEntry};
use crate::convert::{convert, convert_named, find_unit, parse_quantity, BitOp, WordSize};
use crate::engine::{evaluate, evaluate_with_x, is_multi_arg_function, AngleMode};
use crate::graph::{find_roots, integrate};

/// Shared suite types (crabby-agent-types), re-exported under the
/// historical names. `can_read_sensitive` is unused by the
/// calculator (nothing here is sensitive) and stays false.
pub use crabby_agent_types::{ActionInfo, AgentPermissions, AuditEntry};

/// Audit trail bound: refusal spam must not grow memory
/// without limit. Oldest entries drop, counted by
/// `audit_dropped()` so hosts can tell the head is incomplete.
pub const MAX_AUDIT_ENTRIES: usize = 1024;
/// Agent expression size cap, in bytes.
pub const MAX_EXPRESSION_BYTES: usize = 4096;
/// Agent expression recursion cap: parenthesis nesting plus
/// unary/power/bare-function chains (see `recursion_depth`).
pub const MAX_EXPRESSION_DEPTH: usize = 64;
/// Category/unit name cap for `convert`, in bytes. Real names
/// are far shorter; this bounds audit/error echo of caller text.
pub const MAX_CONVERT_NAME_BYTES: usize = 128;

/// [`AgentApi::health`] result: counts/caps/flags, no content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Health {
    pub history_entries: usize,
    pub memory_set: bool,
    pub angle_mode: &'static str,
    pub audit_entries: usize,
    pub audit_dropped: u64,
    pub max_expression_bytes: usize,
    pub max_expression_depth: usize,
    pub can_control: bool,
    pub require_confirmation: bool,
}

/// Expression evaluation in `x` (radians) for agent verbs
/// that optimise over an interval.
fn evaluate_with_x_for_agent(expr: &str, x: f64) -> Option<f64> {
    evaluate_with_x(expr, AngleMode::Rad, x).ok()
}

pub struct AgentApi {
    pub calc: Calculator,
    pub permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
    audit_dropped: u64,
}

impl AgentApi {
    pub fn new(calc: Calculator, permissions: AgentPermissions) -> Self {
        Self {
            calc,
            permissions,
            audit: Vec::new(),
            audit_dropped: 0,
        }
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        // Caller text (expressions, unit names) lands in audit
        // details: strip control characters so an escape/newline
        // cannot inject into host logs, and cap the length.
        let detail = sanitize(&detail, 512);
        let undo = sanitize(undo, 256);
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            self.audit.remove(0);
            self.audit_dropped = self.audit_dropped.saturating_add(1);
        }
        self.audit
            .push(AuditEntry::new(now, action, detail, ok, &undo));
    }

    /// Entries dropped from the head of the bounded audit trail.
    pub fn audit_dropped(&self) -> u64 {
        self.audit_dropped
    }

    /// Evaluate an expression without touching the visible
    /// calculator state; the attempt is audited either way.
    pub fn evaluate(&mut self, expr: &str, mode: AngleMode, now: i64) -> Result<f64, String> {
        if !self.permissions.can_read {
            // Record length only: copying unbounded caller
            // text into the audit detail allocates it whole
            // before the log sanitizer truncates.
            self.log(
                now,
                "evaluate",
                format!("denied: expression of {} bytes", expr.len()),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the calculator".into());
        }
        // Bound agent input before the recursive-descent engine:
        // unbounded length / recursion is a stack and CPU vector
        // once a bus exposes this facade. Parenthesis depth alone
        // is not the recursion: unary chains (`----1`), power
        // chains (`2^2^2^...`) and bare-function chains
        // (`sqrt sqrt sqrt 16`) recurse without any parenthesis.
        if expr.len() > MAX_EXPRESSION_BYTES || recursion_depth(expr) > MAX_EXPRESSION_DEPTH {
            self.log(
                now,
                "evaluate",
                "expression too large/deep".into(),
                false,
                "no state changed",
            );
            return Err("expression too large or too deeply nested".into());
        }
        match evaluate(expr, mode) {
            Ok(v) => {
                self.log(
                    now,
                    "evaluate",
                    format!("{expr} = {v}"),
                    true,
                    "no state changed",
                );
                Ok(v)
            }
            Err(e) => {
                self.log(
                    now,
                    "evaluate",
                    format!("{expr}: {e}"),
                    false,
                    "no state changed",
                );
                Err(e.to_string())
            }
        }
    }

    pub fn convert(
        &mut self,
        category: &str,
        value: f64,
        from: &str,
        to: &str,
        now: i64,
    ) -> Result<f64, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "convert",
                format!("denied: category of {} bytes", category.len()),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the calculator".into());
        }
        if [category, from, to]
            .iter()
            .any(|name| name.is_empty() || name.len() > MAX_CONVERT_NAME_BYTES)
        {
            self.log(
                now,
                "convert",
                "refused: category/unit name empty or too long".into(),
                false,
                "no state changed",
            );
            return Err("category/unit name empty or too long".into());
        }
        if !value.is_finite() {
            self.log(
                now,
                "convert",
                format!("refused: non-finite value {value} {from} -> {to} ({category})"),
                false,
                "no state changed",
            );
            return Err("conversion value is not finite".into());
        }
        let result = convert_named(category, value, from, to).and_then(|v| {
            // Linear/affine conversion of a finite value can still
            // overflow to infinity (or NaN via 0 * inf factors in
            // reciprocal categories); never hand that back as a
            // successful number.
            if v.is_finite() {
                Ok(v)
            } else {
                Err("conversion result is not finite".into())
            }
        });
        self.log(
            now,
            "convert",
            format!(
                "{value} {from} -> {to} ({category}): {:?}",
                result
                    .as_ref()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|e| e.clone())
            ),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    fn read_gate(&mut self, action: &str, now: i64) -> Result<(), String> {
        if !self.permissions.can_read {
            self.log(
                now,
                action,
                "refused: read denied".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the calculator".into());
        }
        Ok(())
    }

    fn bounded_expr(&mut self, action: &str, expr: &str, now: i64) -> Result<(), String> {
        if expr.len() > MAX_EXPRESSION_BYTES || recursion_depth(expr) > MAX_EXPRESSION_DEPTH {
            self.log(
                now,
                action,
                "expression too large/deep".into(),
                false,
                "no state changed",
            );
            return Err("expression too large or too deeply nested".into());
        }
        Ok(())
    }

    /// Convert a typed quantity (`"26.2 mi"`, `"5 ft 9 in"`)
    /// to a named unit in the same category.
    pub fn convert_typed(&mut self, text: &str, to: &str, now: i64) -> Result<f64, String> {
        self.read_gate("convert_typed", now)?;
        if text.len() > MAX_EXPRESSION_BYTES || to.len() > MAX_CONVERT_NAME_BYTES {
            self.log(
                now,
                "convert_typed",
                "refused: input too long".into(),
                false,
                "no state changed",
            );
            return Err("input too long".into());
        }
        let result = parse_quantity(text).and_then(|(value, cat, from)| {
            let to_idx =
                find_unit(cat, to).ok_or_else(|| format!("unknown unit {to:?} in {}", cat.name))?;
            convert(cat, value, from, to_idx)
                .filter(|v| v.is_finite())
                .ok_or_else(|| "conversion undefined or out of range".to_string())
        });
        self.log(
            now,
            "convert_typed",
            format!(
                "{text} -> {to}: {:?}",
                result
                    .as_ref()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|e| e.clone())
            ),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Summary statistics for a typed dataset (bounded by the
    /// dataset parser's own cap).
    pub fn stats(&mut self, dataset: &str, now: i64) -> Result<Summary, String> {
        self.read_gate("stats", now)?;
        if dataset.len() > 64 * 1024 {
            self.log(
                now,
                "stats",
                "refused: dataset too long".into(),
                false,
                "no state changed",
            );
            return Err("dataset too long".into());
        }
        let result = parse_dataset(dataset).and_then(|values| {
            let summary =
                summarize(&values).ok_or_else(|| "dataset not summarisable".to_string())?;
            // The library summary documents sum/range/iqr and
            // the variances as honestly infinite when the true
            // value leaves f64 range, but the facade invariant
            // is that a successful verb never hands back a
            // non-finite number: refuse the whole summary
            // rather than report e.g. sum = inf for
            // [1e308, 1e308] whose mean is finite.
            let fields: [(&str, Option<f64>); 14] = [
                ("sum", Some(summary.sum)),
                ("mean", Some(summary.mean)),
                ("median", Some(summary.median)),
                ("min", Some(summary.min)),
                ("max", Some(summary.max)),
                ("range", Some(summary.range)),
                ("variance_population", Some(summary.variance_population)),
                ("variance_sample", summary.variance_sample),
                ("stdev_population", Some(summary.stdev_population)),
                ("stdev_sample", summary.stdev_sample),
                ("q1", Some(summary.q1)),
                ("q3", Some(summary.q3)),
                ("iqr", Some(summary.iqr)),
                (
                    "modes",
                    summary.modes.iter().copied().find(|m| !m.is_finite()),
                ),
            ];
            let overflowed: Vec<&str> = fields
                .iter()
                .filter(|(_, v)| v.is_some_and(|v| !v.is_finite()))
                .map(|(name, _)| *name)
                .collect();
            if overflowed.is_empty() {
                Ok(summary)
            } else {
                Err(format!(
                    "summary statistics overflow the finite range: {} not finite for this dataset",
                    overflowed.join(", ")
                ))
            }
        });
        self.log(
            now,
            "stats",
            match &result {
                Ok(s) => format!("n={} mean={} median={}", s.count, s.mean, s.median),
                Err(e) => e.clone(),
            },
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Roots of an expression in x over [lo, hi] (numeric,
    /// tangential touches included).
    pub fn graph_roots(
        &mut self,
        expr: &str,
        lo: f64,
        hi: f64,
        now: i64,
    ) -> Result<Vec<f64>, String> {
        self.read_gate("graph_roots", now)?;
        self.bounded_expr("graph_roots", expr, now)?;
        if !lo.is_finite() || !hi.is_finite() || hi <= lo {
            self.log(
                now,
                "graph_roots",
                "refused: bad range".into(),
                false,
                "no state changed",
            );
            return Err("range must be finite with lo < hi".into());
        }
        let roots = find_roots(expr, lo, hi);
        self.log(
            now,
            "graph_roots",
            format!("{expr} on [{lo}, {hi}]: {} root(s)", roots.len()),
            true,
            "no state changed",
        );
        Ok(roots)
    }

    /// Definite integral of an expression in x (adaptive
    /// Simpson; convergent endpoint singularities supported).
    pub fn graph_integrate(
        &mut self,
        expr: &str,
        lo: f64,
        hi: f64,
        now: i64,
    ) -> Result<f64, String> {
        self.read_gate("graph_integrate", now)?;
        self.bounded_expr("graph_integrate", expr, now)?;
        let result = integrate(expr, lo, hi)
            .ok_or_else(|| "integral undefined, divergent, or out of range".to_string());
        self.log(
            now,
            "graph_integrate",
            format!("integral {expr} [{lo}, {hi}]: {:?}", result),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Date difference: (signed days, business days,
    /// years/months/days breakdown when from <= to).
    pub fn date_diff(
        &mut self,
        from: Date,
        to: Date,
        now: i64,
    ) -> Result<(i64, i64, Option<(i64, i64, i64)>), String> {
        self.read_gate("date_diff", now)?;
        // Date fields are pub, so a struct literal can carry
        // month 13 / day 40; re-validate instead of
        // fabricating a day count for a non-date.
        let valid = |d: Date| Date::new(d.year, d.month, d.day) == Some(d);
        if !valid(from) || !valid(to) {
            self.log(
                now,
                "date_diff",
                "refused: invalid calendar date".into(),
                false,
                "no state changed",
            );
            return Err("date_diff needs valid calendar dates".into());
        }
        let out = (
            from.days_until(to),
            business_days_between(from, to),
            breakdown_between(from, to),
        );
        self.log(
            now,
            "date_diff",
            format!("{} -> {}: {} days", from.label(), to.label(), out.0),
            true,
            "no state changed",
        );
        Ok(out)
    }

    /// Programmer-mode bitwise operation within a word size
    /// (8/16/32/64). Op names match the GUI labels.
    pub fn programmer(
        &mut self,
        op: &str,
        a: u64,
        b: u64,
        bits: u32,
        now: i64,
    ) -> Result<u64, String> {
        self.read_gate("programmer", now)?;
        let word = match bits {
            8 => WordSize::Bits8,
            16 => WordSize::Bits16,
            32 => WordSize::Bits32,
            64 => WordSize::Bits64,
            _ => {
                self.log(
                    now,
                    "programmer",
                    format!("refused: word size {bits}"),
                    false,
                    "no state changed",
                );
                return Err("word size must be 8, 16, 32 or 64".into());
            }
        };
        // Bound the op before copying/echoing it: real op
        // names are at most 5 bytes, so a hostile megabyte
        // "op" is refused without allocating its uppercase
        // copy or flooding the error/audit with it.
        if op.len() > 16 {
            self.log(
                now,
                "programmer",
                "refused: op name too long".into(),
                false,
                "no state changed",
            );
            return Err("unknown programmer op".into());
        }
        let bit_op = match op.to_ascii_uppercase().as_str() {
            "AND" => BitOp::And,
            "OR" => BitOp::Or,
            "XOR" => BitOp::Xor,
            "NOT" => BitOp::Not,
            "<<" | "SHL" => BitOp::Shl,
            ">>" | "SHR" => BitOp::Shr,
            ">>>" | "SAR" => BitOp::Sar,
            "ROL" => BitOp::Rol,
            "ROR" => BitOp::Ror,
            "NAND" => BitOp::Nand,
            "NOR" => BitOp::Nor,
            "XNOR" => BitOp::Xnor,
            "BSWAP" => BitOp::ByteSwap,
            _ => {
                self.log(
                    now,
                    "programmer",
                    format!("refused: unknown op {op:?}"),
                    false,
                    "no state changed",
                );
                return Err(format!("unknown programmer op {op:?}"));
            }
        };
        let value = bit_op.apply(a, b, word);
        self.log(
            now,
            "programmer",
            format!("{} {a} {b} ({bits}-bit) = {value}", bit_op.label()),
            true,
            "no state changed",
        );
        Ok(value)
    }

    /// Prime factorisation of an exact integer (2..=2^53) as
    /// sorted (prime, exponent) pairs.
    pub fn factor(&mut self, n: u64, now: i64) -> Result<Vec<(u64, u32)>, String> {
        self.read_gate("factor", now)?;
        let result = if !(2..=9_007_199_254_740_992).contains(&n) {
            Err("factor needs an integer in 2..=2^53".to_string())
        } else {
            crate::engine::prime_factorization(n).ok_or_else(|| "factorisation failed".to_string())
        };
        self.log(
            now,
            "factor",
            format!(
                "{n}: {:?}",
                result
                    .as_ref()
                    .map(|f| f
                        .iter()
                        .map(|(p, e)| if *e == 1 {
                            p.to_string()
                        } else {
                            format!("{p}^{e}")
                        })
                        .collect::<Vec<_>>()
                        .join(" * "))
                    .unwrap_or_else(|e| e.clone())
            ),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// One-way ANOVA over groups typed as datasets separated
    /// by `;` (e.g. `"1,2,3; 4,5,6; 7,8,9"`).
    pub fn anova(&mut self, text: &str, now: i64) -> Result<crate::analysis::Anova, String> {
        self.read_gate("anova", now)?;
        if text.len() > 64 * 1024 {
            self.log(
                now,
                "anova",
                "refused: input too long".into(),
                false,
                "no state changed",
            );
            return Err("input too long".into());
        }
        let result = (|| {
            let groups: Vec<Vec<f64>> = text
                .split(';')
                .map(|g| parse_dataset(g.trim()))
                .collect::<Result<_, _>>()?;
            if groups.len() < 2 {
                return Err("anova needs at least two groups separated by ';'".to_string());
            }
            let refs: Vec<&[f64]> = groups.iter().map(|g| g.as_slice()).collect();
            crate::analysis::one_way_anova(&refs).ok_or_else(|| {
                "anova undefined (empty/constant groups or no within-group degrees of freedom)"
                    .to_string()
            })
        })();
        self.log(
            now,
            "anova",
            match &result {
                Ok(a) => format!(
                    "F({},{}) = {} p = {}",
                    a.df_between, a.df_within, a.f_statistic, a.p_value
                ),
                Err(e) => e.clone(),
            },
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Roots of a*x^2 + b*x + c = 0, complex pair included.
    pub fn quadratic(
        &mut self,
        a: f64,
        b: f64,
        c: f64,
        now: i64,
    ) -> Result<crate::analysis::QuadraticRoots, String> {
        self.read_gate("quadratic", now)?;
        let result = crate::analysis::quadratic_roots(a, b, c)
            .ok_or_else(|| "quadratic coefficients must be finite with roots in range".to_string());
        self.log(
            now,
            "quadratic",
            format!("{a}x^2 + {b}x + {c}: {:?}", result),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Exact rational parse/normalise (Leap-4): `"22/7"`,
    /// `"-1.25"` (exact  -5/4), `"3e-2"`. Returns the
    /// normalised rational; overflow/hostile input errors.
    pub fn rational(&mut self, text: &str, now: i64) -> Result<crate::numeric::Rational, String> {
        self.read_gate("rational", now)?;
        let result = crate::numeric::Rational::parse(text).ok_or_else(|| {
            "not an exact rational literal (p/q, integer, or finite decimal)".to_string()
        });
        self.log(
            now,
            "rational",
            match &result {
                Ok(r) => format!("{text} = {r}"),
                Err(e) => e.clone(),
            },
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Solve a small linear system typed as rows separated by
    /// `;` with the right-hand side after `|`, e.g.
    /// `"2,1; 1,3 | 5,10"`. Singular systems error honestly.
    pub fn matrix_solve(&mut self, text: &str, now: i64) -> Result<Vec<f64>, String> {
        self.read_gate("matrix_solve", now)?;
        if text.len() > 64 * 1024 {
            self.log(
                now,
                "matrix_solve",
                "refused: input too long".into(),
                false,
                "no state changed",
            );
            return Err("input too long".into());
        }
        let result = (|| {
            let (matrix_part, rhs_part) = text.split_once('|').ok_or_else(|| {
                "matrix_solve needs rows ';'-separated and rhs after '|'".to_string()
            })?;
            let rows: Vec<Vec<f64>> = matrix_part
                .split(';')
                .map(|r| parse_dataset(r.trim()))
                .collect::<Result<_, _>>()?;
            let refs: Vec<&[f64]> = rows.iter().map(|r| r.as_slice()).collect();
            let matrix = crate::numeric::Matrix::from_rows(&refs)
                .ok_or_else(|| "invalid matrix (ragged, non-finite, or over 32x32)".to_string())?;
            let rhs = parse_dataset(rhs_part.trim())?;
            matrix
                .solve(&rhs)
                .ok_or_else(|| "system is singular or ill-conditioned".to_string())
        })();
        self.log(
            now,
            "matrix_solve",
            match &result {
                Ok(x) => format!("solution {x:?}"),
                Err(e) => e.clone(),
            },
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Least-squares polynomial fit: xs and ys as typed
    /// datasets, degree capped at 10.
    pub fn poly_fit(
        &mut self,
        xs_text: &str,
        ys_text: &str,
        degree: usize,
        now: i64,
    ) -> Result<crate::numeric::PolyFit, String> {
        self.read_gate("poly_fit", now)?;
        if xs_text.len() > 64 * 1024 || ys_text.len() > 64 * 1024 {
            self.log(
                now,
                "poly_fit",
                "refused: input too long".into(),
                false,
                "no state changed",
            );
            return Err("input too long".into());
        }
        let result = (|| {
            let xs = parse_dataset(xs_text)?;
            let ys = parse_dataset(ys_text)?;
            crate::numeric::polynomial_regression(&xs, &ys, degree).ok_or_else(|| {
                "poly_fit undefined (mismatched/short data, degree over 10, or singular)"
                    .to_string()
            })
        })();
        self.log(
            now,
            "poly_fit",
            match &result {
                Ok(f) => format!(
                    "degree {degree} fit R^2 = {} rmse = {}",
                    f.r_squared, f.rmse
                ),
                Err(e) => e.clone(),
            },
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Safeguarded (Illinois) root of an expression in x on a
    /// sign-changing bracket.
    pub fn root_bracket(
        &mut self,
        expr: &str,
        lo: f64,
        hi: f64,
        now: i64,
    ) -> Result<crate::numeric::RootResult, String> {
        self.read_gate("root_bracket", now)?;
        if expr.len() > MAX_EXPRESSION_BYTES || recursion_depth(expr) > MAX_EXPRESSION_DEPTH {
            self.log(
                now,
                "root_bracket",
                "expression too large/deep".into(),
                false,
                "no state changed",
            );
            return Err("expression too large or too deeply nested".into());
        }
        let result = crate::numeric::illinois_root(expr, lo, hi, 1e-12)
            .ok_or_else(|| "no sign-changing bracket or evaluation failed".to_string());
        self.log(
            now,
            "root_bracket",
            match &result {
                Ok(r) => format!("{expr} root {} residual {}", r.root, r.residual),
                Err(e) => e.clone(),
            },
            result.is_ok(),
            "no state changed",
        );
        result
    }

    fn parse_matrix_text(text: &str) -> Result<crate::numeric::Matrix, String> {
        if text.len() > 64 * 1024 {
            return Err("input too long".into());
        }
        let rows: Vec<Vec<f64>> = text
            .split(';')
            .map(|r| parse_dataset(r.trim()))
            .collect::<Result<_, _>>()?;
        let refs: Vec<&[f64]> = rows.iter().map(|r| r.as_slice()).collect();
        crate::numeric::Matrix::from_rows(&refs)
            .ok_or_else(|| "invalid matrix (ragged, non-finite, or over 32x32)".to_string())
    }

    /// Eigenvalues of a symmetric matrix typed as
    /// `';'`-separated rows, e.g. `"2,1; 1,2"` -> `[3, 1]`.
    /// Non-symmetric input errors honestly.
    pub fn eigenvalues(&mut self, text: &str, now: i64) -> Result<Vec<f64>, String> {
        self.read_gate("eigenvalues", now)?;
        let result = Self::parse_matrix_text(text).and_then(|m| {
            m.symmetric_eigen()
                .map(|e| e.values)
                .ok_or_else(|| "matrix is not symmetric".to_string())
        });
        self.log(
            now,
            "eigenvalues",
            match &result {
                Ok(v) => format!("eigenvalues {v:?}"),
                Err(e) => e.clone(),
            },
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Least-squares solution of an overdetermined system in
    /// the `matrix_solve` format (`';'` rows, rhs after
    /// `'|'`). Rank-deficient systems error instead of
    /// returning one arbitrary minimiser.
    pub fn least_squares(
        &mut self,
        text: &str,
        now: i64,
    ) -> Result<crate::numeric::LeastSquares, String> {
        self.read_gate("least_squares", now)?;
        let result = (|| {
            let (matrix_part, rhs_part) = text.split_once('|').ok_or_else(|| {
                "least_squares needs rows ';'-separated and rhs after '|'".to_string()
            })?;
            let matrix = Self::parse_matrix_text(matrix_part)?;
            let rhs = parse_dataset(rhs_part.trim())?;
            matrix
                .least_squares(&rhs)
                .ok_or_else(|| "system is rank-deficient or ill-conditioned".to_string())
        })();
        self.log(
            now,
            "least_squares",
            match &result {
                Ok(ls) => format!("solution {:?} residual {}", ls.x, ls.residual_norm),
                Err(e) => e.clone(),
            },
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Brent minimisation of an expression in `x` on
    /// `[lo, hi]`; a pole inside the interval errors rather
    /// than reporting a huge finite "minimum".
    pub fn minimize(
        &mut self,
        expr: &str,
        lo: f64,
        hi: f64,
        now: i64,
    ) -> Result<crate::numeric::Optimum, String> {
        self.read_gate("minimize", now)?;
        if expr.len() > MAX_EXPRESSION_BYTES || recursion_depth(expr) > MAX_EXPRESSION_DEPTH {
            self.log(
                now,
                "minimize",
                "expression too large/deep".into(),
                false,
                "no state changed",
            );
            return Err("expression too large or too deeply nested".into());
        }
        let result = crate::numeric::brent_minimize(expr, lo, hi, 1e-12)
            .ok_or_else(|| "minimisation failed (bad interval or evaluation failed)".to_string());
        self.log(
            now,
            "minimize",
            match &result {
                Ok(o) => format!("{expr} minimum {} at x = {}", o.fx, o.x),
                Err(e) => e.clone(),
            },
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Natural-cubic-spline interpolation: xs and ys as
    /// typed datasets, evaluated at `x`. Extrapolation
    /// outside the node range errors.
    pub fn interpolate(
        &mut self,
        xs_text: &str,
        ys_text: &str,
        x: f64,
        now: i64,
    ) -> Result<f64, String> {
        self.read_gate("interpolate", now)?;
        if xs_text.len() > 64 * 1024 || ys_text.len() > 64 * 1024 {
            self.log(
                now,
                "interpolate",
                "refused: input too long".into(),
                false,
                "no state changed",
            );
            return Err("input too long".into());
        }
        let result = (|| {
            let xs = parse_dataset(xs_text)?;
            let ys = parse_dataset(ys_text)?;
            crate::numeric::CubicSpline::new(&xs, &ys)
                .and_then(|s| s.eval(x))
                .ok_or_else(|| {
                    "interpolate undefined (nodes not strictly increasing, or x outside range)"
                        .to_string()
                })
        })();
        self.log(
            now,
            "interpolate",
            match &result {
                Ok(v) => format!("spline at {x} = {v}"),
                Err(e) => e.clone(),
            },
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Bond price/duration/convexity (Leap-6): coupon and yield
    /// are annual decimals, settling on a coupon date.
    pub fn bond(
        &mut self,
        coupon_rate: f64,
        yield_rate: f64,
        periods: u32,
        periods_per_year: u32,
        now: i64,
    ) -> Result<crate::applied::BondAnalytics, String> {
        self.read_gate("bond", now)?;
        let result =
            crate::applied::bond_analytics(coupon_rate, yield_rate, periods, periods_per_year)
                .ok_or_else(|| {
                    "bond needs coupon >= 0, yield > -1, periods >= 1, periods/year in 1..=365"
                        .to_string()
                });
        self.log(
            now,
            "bond",
            match &result {
                Ok(b) => format!(
                    "coupon {coupon_rate} yield {yield_rate}: price {} duration {}",
                    b.price, b.macaulay_duration
                ),
                Err(e) => e.clone(),
            },
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Compound-unit conversion with dimensional checking
    /// (Leap-6): `convert_compound(36.0, "km/h", "m/s")` = 10;
    /// incompatible dimensions error instead of answering.
    pub fn convert_compound(
        &mut self,
        value: f64,
        from: &str,
        to: &str,
        now: i64,
    ) -> Result<f64, String> {
        self.read_gate("convert_compound", now)?;
        let result = if from.len() > MAX_CONVERT_NAME_BYTES || to.len() > MAX_CONVERT_NAME_BYTES {
            Err("unit expression too long".to_string())
        } else {
            crate::convert::convert_compound(value, from, to)
        };
        self.log(
            now,
            "convert_compound",
            match &result {
                Ok(v) => format!("{value} {from} = {v} {to}"),
                Err(e) => e.clone(),
            },
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// All roots of a cubic (Leap-6), complex pair included.
    pub fn cubic(
        &mut self,
        a: f64,
        b: f64,
        c: f64,
        d: f64,
        now: i64,
    ) -> Result<Vec<crate::numeric::Complex>, String> {
        self.read_gate("cubic", now)?;
        let result = crate::applied::cubic_roots(a, b, c, d).ok_or_else(|| {
            "cubic needs finite coefficients with a != 0 and roots in range".to_string()
        });
        self.log(
            now,
            "cubic",
            match &result {
                Ok(roots) => format!(
                    "{a}x^3 + {b}x^2 + {c}x + {d}: {}",
                    roots
                        .iter()
                        .map(|r| r.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                Err(e) => e.clone(),
            },
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Checksum validation (Leap-6): kind is `luhn`, `isbn10`,
    /// `isbn13`. Validation only; nothing is looked up.
    pub fn checksum(&mut self, kind: &str, text: &str, now: i64) -> Result<bool, String> {
        self.read_gate("checksum", now)?;
        let result = if text.len() > 4096 {
            Err("input too long".to_string())
        } else {
            match kind {
                "luhn" => Ok(crate::applied::luhn_valid(text)),
                "isbn10" => Ok(crate::applied::isbn10_valid(text)),
                "isbn13" => Ok(crate::applied::isbn13_valid(text)),
                _ => Err("checksum kind must be luhn, isbn10, or isbn13".to_string()),
            }
        };
        self.log(
            now,
            "checksum",
            match &result {
                Ok(valid) => format!("{kind} valid={valid}"),
                Err(e) => e.clone(),
            },
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Add days (or business days, skipping weekends and an
    /// optional `;`-separated ISO holiday list) to an ISO date
    /// (Leap-6). Returns the resulting ISO date string.
    pub fn date_add(
        &mut self,
        iso_date: &str,
        days: i64,
        business_days: bool,
        holidays: &str,
        now: i64,
    ) -> Result<String, String> {
        self.read_gate("date_add", now)?;
        let result = (|| {
            if iso_date.len() > 64 || holidays.len() > 64 * 1024 {
                return Err("input too long".to_string());
            }
            // unsigned_abs: i64::MIN.abs() panics/wraps.
            if days.unsigned_abs() > 3_650_000 {
                return Err("day offset out of range".to_string());
            }
            let date = crate::applied::parse_iso_date(iso_date)
                .ok_or_else(|| "not an ISO date (YYYY-MM-DD)".to_string())?;
            let result = if business_days {
                let holiday_dates: Vec<Date> = if holidays.trim().is_empty() {
                    Vec::new()
                } else {
                    holidays
                        .split(';')
                        .map(|h| {
                            crate::applied::parse_iso_date(h.trim())
                                .ok_or_else(|| format!("not an ISO holiday date: {h:?}"))
                        })
                        .collect::<Result<_, _>>()?
                };
                crate::applied::add_business_days_with_holidays(date, days, &holiday_dates)
                    .ok_or_else(|| "business-day addition out of range".to_string())?
            } else {
                date.add_days(days)
            };
            Ok(format!(
                "{:04}-{:02}-{:02}",
                result.year, result.month, result.day
            ))
        })();
        self.log(
            now,
            "date_add",
            match &result {
                Ok(d) => format!("{iso_date} + {days}d = {d}"),
                Err(e) => e.clone(),
            },
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Modular arithmetic (Leap-7): `kind` is "inverse",
    /// "sqrt" (Tonelli-Shanks, prime modulus) or "order".
    /// Audit records kind and modulus only.
    pub fn modular(
        &mut self,
        kind: &str,
        a: i128,
        modulus: u64,
        now: i64,
    ) -> Result<Option<u64>, String> {
        self.read_gate("modular", now)?;
        let result = match kind {
            "inverse" => Ok(crate::leap7::mod_inverse(a, modulus)),
            "sqrt" => Ok(crate::leap7::mod_sqrt_prime(a, modulus)),
            "order" => Ok(u64::try_from(a)
                .ok()
                .and_then(|a| crate::leap7::multiplicative_order(a, modulus))),
            _ => Err("modular kind must be inverse, sqrt, or order".to_string()),
        };
        self.log(
            now,
            "modular",
            // Never echo an unknown kind whole: it is
            // unbounded caller text.
            match kind {
                "inverse" | "sqrt" | "order" => format!("{kind} mod {modulus}"),
                _ => format!("unknown kind of {} bytes mod {modulus}", kind.len()),
            },
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// String metric (Leap-7): `kind` is "levenshtein",
    /// "damerau", "jaro_winkler" or "similarity"; returns
    /// the value as f64. Audit records kind and input
    /// lengths only, never the text itself.
    pub fn string_metric(
        &mut self,
        kind: &str,
        a: &str,
        b: &str,
        now: i64,
    ) -> Result<Option<f64>, String> {
        self.read_gate("string_metric", now)?;
        // The metric cap is 512 chars (at most 2048 bytes);
        // refuse longer input here instead of letting the
        // callee collect it whole, and report it as an error
        // rather than Ok(None) "no value".
        if a.len() > 4096 || b.len() > 4096 || kind.len() > 64 {
            self.log(
                now,
                "string_metric",
                "refused: input too long".into(),
                false,
                "no state changed",
            );
            return Err("string_metric input too long".into());
        }
        let result = match kind {
            "levenshtein" => Ok(crate::leap7::levenshtein(a, b).map(|v| v as f64)),
            "damerau" => Ok(crate::leap7::damerau_levenshtein(a, b).map(|v| v as f64)),
            "jaro_winkler" => Ok(crate::leap7::jaro_winkler(a, b)),
            "similarity" => Ok(crate::leap7::edit_similarity(a, b)),
            _ => Err(
                "string_metric kind must be levenshtein, damerau, jaro_winkler, or similarity"
                    .to_string(),
            ),
        };
        self.log(
            now,
            "string_metric",
            format!("{kind} lens {} {}", a.chars().count(), b.chars().count()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Optimal coin change (Leap-7) for a comma-separated
    /// denomination list. Audit records counts only.
    pub fn coin_change(
        &mut self,
        denominations: &str,
        amount: u64,
        now: i64,
    ) -> Result<Option<Vec<u64>>, String> {
        self.read_gate("coin_change", now)?;
        let result = (|| {
            if denominations.len() > 1024 {
                return Err("denomination list too long".to_string());
            }
            let denoms: Vec<u64> = denominations
                .split(',')
                .map(|part| part.trim().parse::<u64>())
                .collect::<Result<_, _>>()
                .map_err(|_| "denominations must be comma-separated integers".to_string())?;
            Ok(crate::leap7::optimal_change(&denoms, amount).map(|(_, coins)| coins))
        })();
        self.log(
            now,
            "coin_change",
            format!("amount {amount}"),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Option price (Leap-8): `kind` is "call" or "put";
    /// Black-Scholes with annual decimal rate/volatility.
    /// Audit records kind only, never the inputs.
    #[allow(clippy::too_many_arguments)]
    pub fn option_price(
        &mut self,
        kind: &str,
        spot: f64,
        strike: f64,
        rate: f64,
        vol: f64,
        years: f64,
        now: i64,
    ) -> Result<crate::leap8::OptionQuote, String> {
        self.read_gate("option_price", now)?;
        let parsed = match kind {
            "call" => Some(crate::leap8::OptionKind::Call),
            "put" => Some(crate::leap8::OptionKind::Put),
            _ => None,
        };
        let result = parsed
            .and_then(|k| crate::leap8::black_scholes(k, spot, strike, rate, vol, years))
            .ok_or_else(|| {
                "option_price needs kind call|put, spot/strike > 0, vol >= 0, years >= 0"
                    .to_string()
            });
        self.log(
            now,
            "option_price",
            match kind {
                "call" | "put" => format!("{kind} option"),
                _ => format!("unknown kind of {} bytes", kind.len()),
            },
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Next prime strictly above `n` (Leap-8, exact for the
    /// full u64 range); `None` past the largest u64 prime.
    pub fn next_prime(&mut self, n: u64, now: i64) -> Result<Option<u64>, String> {
        self.read_gate("next_prime", now)?;
        let result = crate::leap8::next_prime(n);
        self.log(
            now,
            "next_prime",
            "next prime".into(),
            true,
            "no state changed",
        );
        Ok(result)
    }

    /// Boolean expression classification (Leap-8): returns
    /// `(variables, satisfying_assignments, total_rows)`.
    /// Audit records lengths/counts only, never the text.
    pub fn boolean_table(
        &mut self,
        expr: &str,
        now: i64,
    ) -> Result<(Vec<char>, usize, usize), String> {
        self.read_gate("boolean_table", now)?;
        let result = crate::leap8::boolean_truth_table(expr)
            .map(|(vars, results)| {
                let satisfying = results.iter().filter(|&&r| r).count();
                (vars, satisfying, results.len())
            })
            .ok_or_else(|| {
                "boolean_table needs a valid expression with at most 10 variables".to_string()
            });
        self.log(
            now,
            "boolean_table",
            format!("expr len {}", expr.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Convex hull area (Leap-8) for `x,y;x,y;...` points.
    /// Audit records the point count only.
    pub fn hull_area(&mut self, points: &str, now: i64) -> Result<f64, String> {
        self.read_gate("hull_area", now)?;
        let result = (|| {
            if points.len() > 64 * 1024 {
                return Err("input too long".to_string());
            }
            let mut pts = Vec::new();
            for part in points.split(';') {
                let mut it = part.split(',');
                let x: f64 = it
                    .next()
                    .and_then(|v| v.trim().parse().ok())
                    .ok_or_else(|| "points must be x,y;x,y;...".to_string())?;
                let y: f64 = it
                    .next()
                    .and_then(|v| v.trim().parse().ok())
                    .ok_or_else(|| "points must be x,y;x,y;...".to_string())?;
                if it.next().is_some() {
                    return Err("points must be x,y;x,y;...".to_string());
                }
                pts.push(
                    crate::leap8::Point::new(x, y)
                        .ok_or_else(|| "points must be finite".to_string())?,
                );
            }
            let hull =
                crate::leap8::convex_hull(&pts).ok_or_else(|| "too many points".to_string())?;
            if hull.len() < 3 {
                return Ok(0.0);
            }
            crate::leap8::polygon_area_abs(&hull)
                .ok_or_else(|| "hull area out of range".to_string())
        })();
        self.log(
            now,
            "hull_area",
            format!("points text len {}", points.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Rational-root factorisation (Leap-9): ascending integer
    /// coefficients `c0,c1,...,cn`; returns `(roots, remaining)`
    /// with roots as exact `p/q` strings and the remaining
    /// factor formatted. Audit records the degree only.
    pub fn ratpoly_roots(
        &mut self,
        coefficients: &str,
        now: i64,
    ) -> Result<(Vec<String>, String), String> {
        self.read_gate("ratpoly_roots", now)?;
        let result = (|| {
            if coefficients.len() > 4096 {
                return Err("input too long".to_string());
            }
            let mut coeffs = Vec::new();
            for part in coefficients.split(',') {
                coeffs.push(
                    part.trim()
                        .parse::<i128>()
                        .map_err(|_| "coefficients must be integers c0,c1,...".to_string())?,
                );
            }
            let poly = crate::leap9::RatPoly::from_ints(&coeffs)
                .ok_or_else(|| "polynomial degree too large".to_string())?;
            let (roots, rest) = poly
                .factor_rational_roots()
                .ok_or_else(|| "factorisation overflowed exact arithmetic".to_string())?;
            let roots = roots
                .iter()
                .map(|r| {
                    if r.denominator() == 1 {
                        format!("{}", r.numerator())
                    } else {
                        format!("{}/{}", r.numerator(), r.denominator())
                    }
                })
                .collect();
            Ok((roots, rest.format()))
        })();
        self.log(
            now,
            "ratpoly_roots",
            format!("coeffs text len {}", coefficients.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Spectral peak (Leap-9): Hann-windowed strongest tone
    /// `(frequency_hz, amplitude)` of a comma-separated signal.
    /// Audit records the sample count only.
    pub fn spectral_peak(
        &mut self,
        signal: &str,
        sample_rate: f64,
        now: i64,
    ) -> Result<(f64, f64), String> {
        self.read_gate("spectral_peak", now)?;
        let result = (|| {
            if signal.len() > 64 * 1024 {
                return Err("input too long".to_string());
            }
            let mut samples = Vec::new();
            for part in signal.split(',') {
                samples.push(
                    part.trim()
                        .parse::<f64>()
                        .map_err(|_| "signal must be comma-separated numbers".to_string())?,
                );
            }
            crate::leap9::spectral_peak(&samples, sample_rate).ok_or_else(|| {
                "spectral_peak needs 4..=4096 finite samples and a positive sample rate".to_string()
            })
        })();
        self.log(
            now,
            "spectral_peak",
            format!("signal text len {}", signal.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Shannon entropy in bits (Leap-9) of a comma-separated
    /// probability distribution. Audit records length only.
    pub fn entropy(&mut self, probabilities: &str, now: i64) -> Result<f64, String> {
        self.read_gate("entropy", now)?;
        let result = (|| {
            if probabilities.len() > 64 * 1024 {
                return Err("input too long".to_string());
            }
            let mut values = Vec::new();
            for part in probabilities.split(',') {
                values.push(
                    part.trim()
                        .parse::<f64>()
                        .map_err(|_| "probabilities must be comma-separated".to_string())?,
                );
            }
            crate::leap9::entropy_bits(&values)
                .ok_or_else(|| "probabilities must be non-negative and sum to 1".to_string())
        })();
        self.log(
            now,
            "entropy",
            format!("probabilities text len {}", probabilities.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Dimensional compatibility (Leap-9) of two unit
    /// expressions such as `kg*m/s^2` and `N`.
    pub fn units_compatible(&mut self, a: &str, b: &str, now: i64) -> Result<bool, String> {
        self.read_gate("units_compatible", now)?;
        let result = crate::leap9::units_compatible(a, b)
            .ok_or_else(|| "unknown or malformed unit expression".to_string());
        self.log(
            now,
            "units_compatible",
            format!("unit text lens {} {}", a.len(), b.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Pell equation (Leap-10): fundamental solution `(x, y)`
    /// of `x^2 - d*y^2 = 1`.
    pub fn pell_solution(&mut self, d: u64, now: i64) -> Result<(i128, i128), String> {
        self.read_gate("pell_solution", now)?;
        let result = crate::leap10::pell_fundamental(d).ok_or_else(|| {
            "d must be a non-square in range with an i128 fundamental unit".to_string()
        });
        self.log(
            now,
            "pell_solution",
            format!("d {d}"),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// M/M/c queue metrics (Leap-10): arrival rate, per-server
    /// service rate, server count.
    pub fn mmc_queue(
        &mut self,
        lambda: f64,
        mu: f64,
        servers: u32,
        now: i64,
    ) -> Result<crate::leap10::QueueMetrics, String> {
        self.read_gate("mmc_queue", now)?;
        let result = crate::leap10::mmc_queue(lambda, mu, servers).ok_or_else(|| {
            "queue needs positive finite rates, servers >= 1, lambda < servers*mu".to_string()
        });
        self.log(
            now,
            "mmc_queue",
            format!("servers {servers}"),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Max flow (Leap-10): edges as `from>to:capacity`
    /// separated by `;`, node count inferred. Returns
    /// `(value, min_cut_capacity)` — equal by max-flow/min-cut.
    pub fn max_flow(
        &mut self,
        edges: &str,
        source: usize,
        sink: usize,
        now: i64,
    ) -> Result<(f64, f64), String> {
        self.read_gate("max_flow", now)?;
        let result = (|| {
            if edges.len() > 64 * 1024 {
                return Err("input too long".to_string());
            }
            let mut parsed = Vec::new();
            // Checked: a hostile usize::MAX node index must
            // refuse, not overflow the node count (panic in
            // debug, wrap to a tiny network in release).
            let mut nodes = source
                .max(sink)
                .checked_add(1)
                .ok_or_else(|| "node index out of range".to_string())?;
            for part in edges.split(';').filter(|p| !p.trim().is_empty()) {
                let (ends, cap) = part
                    .split_once(':')
                    .ok_or_else(|| "edges must be from>to:capacity;...".to_string())?;
                let (from, to) = ends
                    .split_once('>')
                    .ok_or_else(|| "edges must be from>to:capacity;...".to_string())?;
                let from: usize = from
                    .trim()
                    .parse()
                    .map_err(|_| "bad node index".to_string())?;
                let to: usize = to
                    .trim()
                    .parse()
                    .map_err(|_| "bad node index".to_string())?;
                let capacity: f64 = cap.trim().parse().map_err(|_| "bad capacity".to_string())?;
                let need = from
                    .max(to)
                    .checked_add(1)
                    .ok_or_else(|| "node index out of range".to_string())?;
                nodes = nodes.max(need);
                parsed.push(crate::leap10::FlowEdge { from, to, capacity });
            }
            let flow = crate::leap10::max_flow(nodes, &parsed, source, sink)
                .ok_or_else(|| "invalid flow network".to_string())?;
            let cut = crate::leap10::min_cut_edges(&parsed, &flow)
                .ok_or_else(|| "invalid flow network".to_string())?;
            let cut_capacity: f64 = cut.iter().map(|&i| parsed[i].capacity).sum();
            Ok((flow.value, cut_capacity))
        })();
        self.log(
            now,
            "max_flow",
            format!("edges text len {}", edges.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Mean hitting times (Leap-10) for a Markov chain given
    /// as rows of comma-separated probabilities separated
    /// by `;`.
    pub fn markov_hitting_times(
        &mut self,
        matrix: &str,
        target: usize,
        now: i64,
    ) -> Result<Vec<f64>, String> {
        self.read_gate("markov_hitting_times", now)?;
        let result = (|| {
            if matrix.len() > 64 * 1024 {
                return Err("input too long".to_string());
            }
            let mut rows = Vec::new();
            for row in matrix.split(';').filter(|r| !r.trim().is_empty()) {
                let mut values = Vec::new();
                for part in row.split(',') {
                    values.push(part.trim().parse::<f64>().map_err(|_| {
                        "matrix must be rows of comma-separated probabilities separated by ;"
                            .to_string()
                    })?);
                }
                rows.push(values);
            }
            crate::leap10::markov_mean_hitting_times(&rows, target).ok_or_else(|| {
                "chain must be row-stochastic and reach the target almost surely".to_string()
            })
        })();
        self.log(
            now,
            "markov_hitting_times",
            format!("matrix text len {}", matrix.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Kaplan–Meier median survival (Leap-11): comma-separated
    /// times, a trailing `+` marks right-censoring, e.g.
    /// `1,2,2.5+,3,4+`. Audit records length only.
    pub fn kaplan_meier_median(&mut self, data: &str, now: i64) -> Result<f64, String> {
        self.read_gate("kaplan_meier_median", now)?;
        let result =
            (|| {
                if data.len() > 64 * 1024 {
                    return Err("input too long".to_string());
                }
                let mut times = Vec::new();
                let mut events = Vec::new();
                for part in data.split(',').filter(|p| !p.trim().is_empty()) {
                    let part = part.trim();
                    let (num, censored) = match part.strip_suffix('+') {
                        Some(stripped) => (stripped, true),
                        None => (part, false),
                    };
                    times.push(num.trim().parse::<f64>().map_err(|_| {
                        "times must be comma-separated, + for censored".to_string()
                    })?);
                    events.push(!censored);
                }
                let curve = crate::leap11::kaplan_meier(&times, &events)
                    .ok_or_else(|| "times must be non-negative and finite".to_string())?;
                crate::leap11::median_survival(&curve).ok_or_else(|| {
                    "median survival is not identified (curve stays above 0.5)".to_string()
                })
            })();
        self.log(
            now,
            "kaplan_meier_median",
            format!("data text len {}", data.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Routh–Hurwitz stability (Leap-11) of a characteristic
    /// polynomial given as comma-separated coefficients,
    /// highest degree first. Returns `(stable, rhp_poles)`.
    pub fn routh_stable(&mut self, coeffs: &str, now: i64) -> Result<(bool, usize), String> {
        self.read_gate("routh_stable", now)?;
        let result = (|| {
            if coeffs.len() > 64 * 1024 {
                return Err("input too long".to_string());
            }
            let mut values = Vec::new();
            for part in coeffs.split(',') {
                values.push(
                    part.trim()
                        .parse::<f64>()
                        .map_err(|_| "coefficients must be comma-separated".to_string())?,
                );
            }
            let stable = crate::leap11::routh_hurwitz_stable(&values)
                .ok_or_else(|| "invalid characteristic polynomial".to_string())?;
            let rhp = crate::leap11::routh_rhp_poles(&values)
                .ok_or_else(|| "invalid characteristic polynomial".to_string())?;
            Ok((stable, rhp))
        })();
        self.log(
            now,
            "routh_stable",
            format!("coeffs text len {}", coeffs.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Zero-sum 2x2 game value (Leap-11): payoffs as
    /// `a,b;c,d`. Returns `(value, row_mix, col_mix)` where
    /// the mixes are P(first strategy).
    pub fn zero_sum_value(&mut self, payoffs: &str, now: i64) -> Result<(f64, f64, f64), String> {
        self.read_gate("zero_sum_value", now)?;
        let result = (|| {
            if payoffs.len() > 4096 {
                return Err("input too long".to_string());
            }
            let mut rows = Vec::new();
            for row in payoffs.split(';') {
                let mut values = Vec::new();
                for part in row.split(',') {
                    values.push(
                        part.trim()
                            .parse::<f64>()
                            .map_err(|_| "payoffs must be a,b;c,d".to_string())?,
                    );
                }
                rows.push(values);
            }
            let sol = crate::leap11::zero_sum_2x2(&rows)
                .ok_or_else(|| "payoffs must be a finite 2x2 matrix a,b;c,d".to_string())?;
            Ok((sol.value, sol.row_mix, sol.col_mix))
        })();
        self.log(
            now,
            "zero_sum_value",
            format!("payoffs text len {}", payoffs.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// SECDED(8,4) encode (Leap-11) of a data nibble 0..=15.
    pub fn secded_encode(&mut self, nibble: u8, now: i64) -> Result<u8, String> {
        self.read_gate("secded_encode", now)?;
        let result = crate::leap11::secded84_encode(nibble)
            .ok_or_else(|| "nibble must be in 0..=15".to_string());
        self.log(
            now,
            "secded_encode",
            format!("nibble {nibble}"),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Exact factorial (Leap-12 arbitrary precision) as a
    /// decimal string; refuses past the limb cap.
    pub fn bigint_factorial(&mut self, n: u32, now: i64) -> Result<String, String> {
        self.read_gate("bigint_factorial", now)?;
        let result = crate::leap12::bigint_factorial(n)
            .map(|v| v.to_decimal_string())
            .ok_or_else(|| "factorial exceeds the arbitrary-precision cap".to_string());
        self.log(
            now,
            "bigint_factorial",
            format!("n {n}"),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Heat-equation diffusion (Leap-12 explicit FTCS) of a
    /// comma-separated initial profile, ends held at their
    /// initial values. Refuses the unstable step regime.
    pub fn heat_diffusion(
        &mut self,
        initial: &str,
        alpha: f64,
        dx: f64,
        dt: f64,
        steps: usize,
        now: i64,
    ) -> Result<Vec<f64>, String> {
        self.read_gate("heat_diffusion", now)?;
        let result = (|| {
            if initial.len() > 64 * 1024 {
                return Err("input too long".to_string());
            }
            let mut values = Vec::new();
            for part in initial.split(',') {
                values.push(
                    part.trim()
                        .parse::<f64>()
                        .map_err(|_| "initial profile must be comma-separated".to_string())?,
                );
            }
            let boundary = crate::leap12::Boundary::Dirichlet(
                *values.first().ok_or("empty profile")?,
                *values.last().ok_or("empty profile")?,
            );
            crate::leap12::heat_explicit(&values, alpha, dx, dt, steps, boundary)
                .map(|sol| sol.values)
                .ok_or_else(|| {
                    "invalid profile or unstable step (need alpha*dt/dx^2 <= 1/2)".to_string()
                })
        })();
        self.log(
            now,
            "heat_diffusion",
            format!("profile text len {}, steps {steps}", initial.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// HMM log-likelihood (Leap-12). Spec format:
    /// `initial | transition rows | emission rows | observations`
    /// with rows separated by `;` and entries by `,`, e.g.
    /// `0.6,0.4 | 0.7,0.3;0.4,0.6 | 0.9,0.1;0.2,0.8 | 0,1,1`.
    pub fn hmm_log_likelihood(&mut self, spec: &str, now: i64) -> Result<f64, String> {
        self.read_gate("hmm_log_likelihood", now)?;
        let result = (|| {
            if spec.len() > 64 * 1024 {
                return Err("input too long".to_string());
            }
            let sections: Vec<&str> = spec.split('|').collect();
            if sections.len() != 4 {
                return Err(
                    "spec must be initial | transition | emission | observations".to_string(),
                );
            }
            let parse_row = |text: &str| -> Result<Vec<f64>, String> {
                text.split(',')
                    .map(|part| {
                        part.trim()
                            .parse::<f64>()
                            .map_err(|_| "probabilities must be comma-separated".to_string())
                    })
                    .collect()
            };
            let parse_matrix = |text: &str| -> Result<Vec<Vec<f64>>, String> {
                text.split(';').map(&parse_row).collect()
            };
            let initial = parse_row(sections[0])?;
            let transition = parse_matrix(sections[1])?;
            let emission = parse_matrix(sections[2])?;
            let mut observations = Vec::new();
            for part in sections[3].split(',') {
                observations.push(
                    part.trim()
                        .parse::<usize>()
                        .map_err(|_| "observations must be symbol indices".to_string())?,
                );
            }
            let model = crate::leap12::Hmm::new(initial, transition, emission)
                .ok_or_else(|| "rows must be stochastic distributions".to_string())?;
            model.log_likelihood(&observations).ok_or_else(|| {
                "observation sequence has zero probability under the model".to_string()
            })
        })();
        self.log(
            now,
            "hmm_log_likelihood",
            format!("spec text len {}", spec.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Global minimisation (Leap-12 differential evolution,
    /// seeded) of an expression in `x` over `[lo, hi]`,
    /// radians. Returns `(x, value)`. Unlike `minimize`
    /// (local Brent), this searches the whole interval.
    pub fn global_minimize(
        &mut self,
        expr: &str,
        lo: f64,
        hi: f64,
        seed: u64,
        evaluations: usize,
        now: i64,
    ) -> Result<(f64, f64), String> {
        self.read_gate("global_minimize", now)?;
        if expr.len() > MAX_EXPRESSION_BYTES || recursion_depth(expr) > MAX_EXPRESSION_DEPTH {
            self.log(
                now,
                "global_minimize",
                "expression too large/deep".into(),
                false,
                "no state changed",
            );
            return Err("expression too large or too deeply nested".into());
        }
        let mut objective = |x: &[f64]| evaluate_with_x_for_agent(expr, x[0]).unwrap_or(f64::NAN);
        let result =
            crate::leap12::differential_evolution(&mut objective, &[(lo, hi)], seed, evaluations)
                .map(|opt| (opt.x[0], opt.value))
                .ok_or_else(|| {
                    "global minimisation failed (bad interval, budget, or evaluation)".to_string()
                });
        self.log(
            now,
            "global_minimize",
            format!("{expr} on [{lo}, {hi}], seed {seed}"),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// AR forecast (Leap-12): OLS autoregression of the
    /// given order on comma-separated data, then a
    /// recursive multi-step forecast.
    pub fn ar_forecast(
        &mut self,
        data: &str,
        order: usize,
        horizon: usize,
        now: i64,
    ) -> Result<Vec<f64>, String> {
        self.read_gate("ar_forecast", now)?;
        let result = (|| {
            if data.len() > 64 * 1024 {
                return Err("input too long".to_string());
            }
            let mut values = Vec::new();
            for part in data.split(',') {
                values.push(
                    part.trim()
                        .parse::<f64>()
                        .map_err(|_| "data must be comma-separated".to_string())?,
                );
            }
            let fit = crate::leap12::ar_ols_fit(&values, order, true)
                .ok_or_else(|| "cannot fit AR model to this data/order".to_string())?;
            crate::leap12::ar_forecast(&values, fit.intercept, &fit.coefficients, horizon)
                .ok_or_else(|| "forecast diverged or horizon out of range".to_string())
        })();
        self.log(
            now,
            "ar_forecast",
            format!("data text len {}, order {order}", data.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Arbitrary-precision decimal square root (Leap-13) of
    /// a decimal literal, to `scale` fractional digits,
    /// returned as exact decimal text.
    pub fn decimal_sqrt(&mut self, text: &str, scale: usize, now: i64) -> Result<String, String> {
        self.read_gate("decimal_sqrt", now)?;
        let result = (|| {
            if text.len() > 4096 {
                return Err("input too long".to_string());
            }
            let value = crate::leap13::BigDecimal::parse(text)
                .ok_or_else(|| "not a decimal literal".to_string())?;
            value
                .sqrt(scale, crate::leap13::RoundingMode::HalfEven)
                .map(|v| v.to_plain_string())
                .ok_or_else(|| "sqrt undefined (negative or scale over cap)".to_string())
        })();
        self.log(
            now,
            "decimal_sqrt",
            format!("decimal text len {}, scale {scale}", text.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Symbolic derivative (Leap-13) of an expression in
    /// `x`, returned as simplified expression text.
    pub fn symbolic_derivative(&mut self, expr: &str, now: i64) -> Result<String, String> {
        self.read_gate("symbolic_derivative", now)?;
        let result = crate::leap13::Expr::parse(expr)
            .and_then(|e| e.differentiate())
            .map(|d| d.to_string())
            .ok_or_else(|| "cannot parse/differentiate expression".to_string());
        self.log(
            now,
            "symbolic_derivative",
            format!("expression text len {}", expr.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Singular values (Leap-13 SVD, descending) of a
    /// matrix typed as `;`-separated rows of
    /// comma-separated entries, e.g. `"1,2;3,4"`.
    pub fn singular_values(&mut self, text: &str, now: i64) -> Result<Vec<f64>, String> {
        self.read_gate("singular_values", now)?;
        let result = (|| {
            if text.len() > 64 * 1024 {
                return Err("input too long".to_string());
            }
            let rows: Vec<Vec<f64>> = text
                .split(';')
                .map(|r| parse_dataset(r.trim()))
                .collect::<Result<_, _>>()?;
            crate::leap13::svd(&rows)
                .map(|s| s.s)
                .ok_or_else(|| "invalid matrix (ragged, non-finite, or oversized)".to_string())
        })();
        self.log(
            now,
            "singular_values",
            format!("matrix text len {}", text.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Arbitrary-precision binary-float square root (Leap-14)
    /// of a decimal literal at `precision` bits, rendered to
    /// 50 fractional digits.
    pub fn bigfloat_sqrt(
        &mut self,
        text: &str,
        precision: usize,
        now: i64,
    ) -> Result<String, String> {
        self.read_gate("bigfloat_sqrt", now)?;
        let result = (|| {
            if text.len() > 4096 {
                return Err("input too long".to_string());
            }
            let value = crate::leap14::BigFloat::parse(
                text,
                precision,
                crate::leap14::FloatRounding::NearestEven,
            )
            .ok_or_else(|| "not a decimal literal or precision out of range".to_string())?;
            value
                .sqrt()
                .and_then(|v| v.to_decimal_string(50))
                .ok_or_else(|| "sqrt undefined (negative)".to_string())
        })();
        self.log(
            now,
            "bigfloat_sqrt",
            format!("decimal text len {}, precision {precision}", text.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Distinct real roots (Leap-14 Sturm isolation) of a
    /// polynomial with ascending integer coefficients
    /// `c0,c1,...,cn`, as isolating intervals `(lo, hi]`.
    pub fn sturm_roots(&mut self, coefficients: &str, now: i64) -> Result<Vec<(f64, f64)>, String> {
        self.read_gate("sturm_roots", now)?;
        let result = (|| {
            if coefficients.len() > 4096 {
                return Err("input too long".to_string());
            }
            let mut coeffs = Vec::new();
            for part in coefficients.split(',') {
                coeffs.push(
                    part.trim()
                        .parse::<i128>()
                        .map_err(|_| "coefficients must be integers c0,c1,...".to_string())?,
                );
            }
            let poly = crate::leap9::RatPoly::from_ints(&coeffs)
                .ok_or_else(|| "polynomial degree too large".to_string())?;
            let intervals = crate::leap14::poly_isolate_roots(&poly, 30)
                .ok_or_else(|| "root isolation overflowed exact arithmetic".to_string())?;
            Ok(intervals
                .iter()
                .map(|(lo, hi)| (lo.to_f64(), hi.to_f64()))
                .collect())
        })();
        self.log(
            now,
            "sturm_roots",
            format!("coeffs text len {}", coefficients.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Historical VaR and expected shortfall (Leap-14) of a
    /// comma-separated return series at `confidence`.
    pub fn var_es(
        &mut self,
        returns: &str,
        confidence: f64,
        now: i64,
    ) -> Result<(f64, f64), String> {
        self.read_gate("var_es", now)?;
        let result = (|| {
            if returns.len() > 64 * 1024 {
                return Err("input too long".to_string());
            }
            let mut values = Vec::new();
            for part in returns.split(',') {
                values.push(
                    part.trim()
                        .parse::<f64>()
                        .map_err(|_| "returns must be comma-separated".to_string())?,
                );
            }
            crate::leap14::historical_var_es(&values, confidence)
                .ok_or_else(|| "need >= 2 finite returns and 0 < confidence < 1".to_string())
        })();
        self.log(
            now,
            "var_es",
            format!(
                "returns text len {}, confidence {confidence}",
                returns.len()
            ),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Point count (Leap-15) of `y^2 = x^3 + a x + b` over
    /// `F_p`, including the point at infinity.
    pub fn ec_count_points(&mut self, a: i64, b: i64, p: u64, now: i64) -> Result<u64, String> {
        self.read_gate("ec_count_points", now)?;
        let result = crate::leap15::EcCurve::new(a, b, p)
            .and_then(|curve| curve.count_points())
            .ok_or_else(|| "need prime p > 3 (capped), nonsingular curve".to_string());
        self.log(
            now,
            "ec_count_points",
            format!("a {a}, b {b}, p {p}"),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// LLL-reduced basis (Leap-15) of an integer lattice
    /// typed as `;`-separated rows of comma-separated
    /// entries, returned in the same format.
    pub fn lll_reduce(&mut self, text: &str, now: i64) -> Result<String, String> {
        self.read_gate("lll_reduce", now)?;
        let result = (|| {
            if text.len() > 64 * 1024 {
                return Err("input too long".to_string());
            }
            let mut basis: Vec<Vec<i64>> = Vec::new();
            for row in text.split(';') {
                let mut entries = Vec::new();
                for part in row.split(',') {
                    entries.push(
                        part.trim()
                            .parse::<i64>()
                            .map_err(|_| "basis entries must be integers".to_string())?,
                    );
                }
                basis.push(entries);
            }
            let reduced = crate::leap15::lll_reduce(&basis, 0.99)
                .ok_or_else(|| "invalid or dependent basis".to_string())?;
            Ok(reduced
                .iter()
                .map(|row| {
                    row.iter()
                        .map(|v| v.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .collect::<Vec<_>>()
                .join(";"))
        })();
        self.log(
            now,
            "lll_reduce",
            format!("basis text len {}", text.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Exact integer convolution (Leap-15 NTT) of two
    /// comma-separated integer sequences.
    pub fn ntt_convolution(&mut self, a: &str, b: &str, now: i64) -> Result<Vec<i128>, String> {
        self.read_gate("ntt_convolution", now)?;
        let parse = |text: &str| -> Result<Vec<i64>, String> {
            if text.len() > 64 * 1024 {
                return Err("input too long".to_string());
            }
            text.split(',')
                .map(|part| {
                    part.trim()
                        .parse::<i64>()
                        .map_err(|_| "entries must be integers".to_string())
                })
                .collect()
        };
        let result = (|| {
            let a = parse(a)?;
            let b = parse(b)?;
            crate::leap15::ntt_convolution(&a, &b)
                .ok_or_else(|| "convolution too large for exact NTT bound".to_string())
        })();
        self.log(
            now,
            "ntt_convolution",
            format!("a len {}, b len {}", a.len(), b.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Affine-arithmetic enclosure (Leap-15) of `x / x` for
    /// `x` in `[lo, hi]` — tight around 1 where plain
    /// interval division would give `[lo/hi, hi/lo]`.
    pub fn affine_self_division(
        &mut self,
        lo: f64,
        hi: f64,
        now: i64,
    ) -> Result<(f64, f64), String> {
        self.read_gate("affine_self_division", now)?;
        let result = (|| {
            let x = crate::leap15::AffineForm::variable(0, lo, hi)
                .ok_or_else(|| "need finite lo <= hi".to_string())?;
            let quotient = x
                .div(&x, 1, 2)
                .ok_or_else(|| "interval must not contain 0".to_string())?;
            Ok(quotient.interval())
        })();
        self.log(
            now,
            "affine_self_division",
            format!("lo {lo}, hi {hi}"),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// All complex roots (Leap-16 Aberth-Ehrlich) of a
    /// polynomial with ascending real coefficients
    /// `c0,c1,...,cn`, as `(re, im)` pairs.
    pub fn complex_roots(
        &mut self,
        coefficients: &str,
        now: i64,
    ) -> Result<Vec<(f64, f64)>, String> {
        self.read_gate("complex_roots", now)?;
        let result = (|| {
            if coefficients.len() > 4096 {
                return Err("input too long".to_string());
            }
            let mut coeffs = Vec::new();
            for part in coefficients.split(',') {
                coeffs.push(
                    part.trim()
                        .parse::<f64>()
                        .map_err(|_| "coefficients must be numbers c0,c1,...".to_string())?,
                );
            }
            let set = crate::leap16::real_poly_complex_roots(&coeffs, 500).ok_or_else(|| {
                "invalid polynomial (zero, non-finite, or degree too large)".to_string()
            })?;
            if !set.converged {
                return Err("root iteration did not converge".to_string());
            }
            Ok(set.roots.iter().map(|r| (r.re, r.im)).collect())
        })();
        self.log(
            now,
            "complex_roots",
            format!("coeffs text len {}", coefficients.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Point on a clamped uniform B-spline (Leap-16) at
    /// parameter `u` in `[0, 1]`, control points typed as
    /// `x,y;x,y;...`.
    pub fn bspline_eval(
        &mut self,
        control: &str,
        degree: usize,
        u: f64,
        now: i64,
    ) -> Result<(f64, f64), String> {
        self.read_gate("bspline_eval", now)?;
        let result = (|| {
            if control.len() > 64 * 1024 {
                return Err("input too long".to_string());
            }
            let mut points = Vec::new();
            for pair in control.split(';') {
                let mut parts = pair.split(',');
                let x = parts
                    .next()
                    .and_then(|v| v.trim().parse::<f64>().ok())
                    .ok_or_else(|| "control points must be x,y;x,y;...".to_string())?;
                let y = parts
                    .next()
                    .and_then(|v| v.trim().parse::<f64>().ok())
                    .ok_or_else(|| "control points must be x,y;x,y;...".to_string())?;
                if parts.next().is_some() {
                    return Err("control points must be x,y;x,y;...".to_string());
                }
                points.push((x, y));
            }
            let curve = crate::leap16::BSpline::clamped_uniform(degree, points)
                .ok_or_else(|| "invalid degree or control points".to_string())?;
            curve.eval(u).ok_or_else(|| "u outside [0, 1]".to_string())
        })();
        self.log(
            now,
            "bspline_eval",
            format!("control text len {}, degree {degree}, u {u}", control.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Gaussian-process posterior (Leap-16) mean/variance at
    /// `x` for 1-D training data `xs`/`ys` (comma-separated),
    /// squared-exponential kernel with the given length scale
    /// and unit signal sd.
    pub fn gp_predict(
        &mut self,
        xs: &str,
        ys: &str,
        length_scale: f64,
        x: f64,
        now: i64,
    ) -> Result<(f64, f64), String> {
        self.read_gate("gp_predict", now)?;
        let parse = |text: &str| -> Result<Vec<f64>, String> {
            if text.len() > 64 * 1024 {
                return Err("input too long".to_string());
            }
            text.split(',')
                .map(|part| {
                    part.trim()
                        .parse::<f64>()
                        .map_err(|_| "entries must be numbers".to_string())
                })
                .collect()
        };
        let result = (|| {
            let xs = parse(xs)?;
            let ys = parse(ys)?;
            let hyper = crate::leap16::GpHyper {
                kernel: crate::leap16::GpKernel::SquaredExponential,
                length_scales: vec![length_scale],
                signal_sd: 1.0,
                noise_sd: 1e-6,
                mean: 0.0,
            };
            let gp = crate::leap16::GaussianProcess::fit_1d(&xs, &ys, &hyper)
                .ok_or_else(|| "invalid training data or length scale".to_string())?;
            gp.predict(&[x])
                .ok_or_else(|| "invalid prediction point".to_string())
        })();
        self.log(
            now,
            "gp_predict",
            format!(
                "xs text len {}, ys text len {}, length_scale {length_scale}, x {x}",
                xs.len(),
                ys.len()
            ),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    // ---- Leap-17..23 agent wiring ----
    // The Leap-17..23 libraries shipped library-only: no agent
    // verb reached them, and `modular`/`string_metric`/
    // `coin_change` were callable but missing from `actions()`
    // (false-ready in reverse: real capability, unadvertised).
    // Every verb below follows the established pattern: read
    // gate, bounded typed-text parsing (length caps before any
    // allocation sized by the input, non-finite numbers refused
    // even though `f64::from_str` accepts `inf`/`NaN`), the
    // library's own `None` refusal surfaced as a typed error
    // (never a fabricated value), and an audit entry carrying
    // input lengths only, never caller content.

    /// Solve a DIMACS CNF formula (Leap-17 DPLL). Returns
    /// `("satisfiable", model, nodes)`, `("unsatisfiable", [],
    /// nodes)`, or `("unknown", [], nodes)` when the node budget
    /// is spent — `unknown` is reported honestly, never as
    /// unsatisfiable.
    pub fn sat_solve(
        &mut self,
        dimacs: &str,
        node_budget: u64,
        now: i64,
    ) -> Result<(String, Vec<bool>, u64), String> {
        self.read_gate("sat_solve", now)?;
        let result = (|| {
            if dimacs.len() > 1_000_000 {
                return Err("input too long".to_string());
            }
            let cnf = crate::leap17::cnf_from_dimacs(dimacs)
                .ok_or_else(|| "invalid DIMACS CNF".to_string())?;
            let solved = crate::leap17::solve_sat(&cnf, node_budget)
                .ok_or_else(|| "invalid formula or node budget".to_string())?;
            Ok(match solved.outcome {
                crate::leap17::SatOutcome::Satisfiable(model) => {
                    ("satisfiable".to_string(), model, solved.nodes)
                }
                crate::leap17::SatOutcome::Unsatisfiable => {
                    ("unsatisfiable".to_string(), Vec::new(), solved.nodes)
                }
                crate::leap17::SatOutcome::Unknown => {
                    ("unknown".to_string(), Vec::new(), solved.nodes)
                }
            })
        })();
        self.log(
            now,
            "sat_solve",
            format!("dimacs text len {}, budget {node_budget}", dimacs.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Count models of a DIMACS CNF formula (Leap-17) up to
    /// `cap`; `exact` is false when the cap or node budget
    /// stopped the count early, so a capped count is never
    /// presented as the true total.
    pub fn sat_count(
        &mut self,
        dimacs: &str,
        cap: u64,
        node_budget: u64,
        now: i64,
    ) -> Result<(u64, bool, u64), String> {
        self.read_gate("sat_count", now)?;
        let result = (|| {
            if dimacs.len() > 1_000_000 {
                return Err("input too long".to_string());
            }
            let cnf = crate::leap17::cnf_from_dimacs(dimacs)
                .ok_or_else(|| "invalid DIMACS CNF".to_string())?;
            let counted = crate::leap17::count_sat_models(&cnf, cap, node_budget)
                .ok_or_else(|| "invalid formula, cap, or node budget".to_string())?;
            Ok((counted.count, counted.exact, counted.nodes))
        })();
        self.log(
            now,
            "sat_count",
            format!("dimacs text len {}, cap {cap}", dimacs.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Seeded k-means (Leap-17) over points typed
    /// `x,y;x,y;...` (any consistent dimension). Returns
    /// `(labels, cluster_sizes, inertia, converged)`; the seed
    /// makes the result reproducible, and non-convergence within
    /// the iteration cap is reported, not hidden.
    pub fn kmeans(
        &mut self,
        points: &str,
        clusters: usize,
        seed: u64,
        now: i64,
    ) -> Result<(Vec<usize>, Vec<usize>, f64, bool), String> {
        self.read_gate("kmeans", now)?;
        let result = (|| {
            let data = parse_point_rows(points)?;
            let fitted = crate::leap17::kmeans(&data, clusters, 300, seed)
                .ok_or_else(|| "invalid points or cluster count".to_string())?;
            if !fitted.inertia.is_finite() {
                return Err("k-means inertia overflowed".to_string());
            }
            Ok((
                fitted.labels,
                fitted.cluster_sizes,
                fitted.inertia,
                fitted.converged,
            ))
        })();
        self.log(
            now,
            "kmeans",
            format!("points text len {}, clusters {clusters}", points.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Vietoris–Rips persistent homology (Leap-17) of points
    /// typed `x,y;x,y;...`: Betti numbers at `scale`, the total
    /// bar count, and total H1 persistence. Essential (infinite)
    /// bars contribute to Betti numbers but not to the finite
    /// persistence sum.
    pub fn persistence_betti(
        &mut self,
        points: &str,
        scale: f64,
        now: i64,
    ) -> Result<(Vec<usize>, usize, f64), String> {
        self.read_gate("persistence_betti", now)?;
        let result = (|| {
            let data = parse_point_rows(points)?;
            let computed = crate::leap17::vietoris_rips_persistence(&data, None)
                .ok_or_else(|| "invalid point cloud".to_string())?;
            let betti = crate::leap17::betti_numbers_at(&computed.bars, scale)
                .ok_or_else(|| "scale must be finite and non-negative".to_string())?;
            let h1 = crate::leap17::total_persistence(&computed.bars, 1, 1.0)
                .ok_or_else(|| "persistence sum overflowed".to_string())?;
            Ok((betti, computed.bars.len(), h1))
        })();
        self.log(
            now,
            "persistence_betti",
            format!("points text len {}, scale {scale}", points.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Clenshaw–Curtis integral (Leap-18) of an expression in
    /// `x` (radians) over `[a, b]` at Chebyshev order `order`.
    /// The expression is length/depth capped exactly like
    /// `evaluate`, and a non-finite sample anywhere on the grid
    /// refuses the whole integral instead of integrating around
    /// a pole.
    pub fn clenshaw_curtis(
        &mut self,
        expr: &str,
        a: f64,
        b: f64,
        order: usize,
        now: i64,
    ) -> Result<f64, String> {
        self.read_gate("clenshaw_curtis", now)?;
        let result = (|| {
            if expr.len() > MAX_EXPRESSION_BYTES || recursion_depth(expr) > MAX_EXPRESSION_DEPTH {
                return Err("expression too large or too deeply nested".to_string());
            }
            if !a.is_finite() || !b.is_finite() || a >= b {
                return Err("interval must be finite with a < b".to_string());
            }
            let grid = crate::leap18::cheb_lobatto_grid(order)
                .ok_or_else(|| "invalid Chebyshev order".to_string())?;
            let mut values = Vec::with_capacity(grid.len());
            for t in grid {
                // Convex combination, not midpoint + half-width:
                // for a = -1e308, b = 1e308 the half-width
                // (b - a) / 2 is inf and every node was
                // inf/NaN, which a clamping expression could
                // launder into a fabricated finite integral.
                // Weights in [0, 1] keep nodes inside [a, b].
                let x = 0.5 * (1.0 - t) * a + 0.5 * (1.0 + t) * b;
                let v = evaluate_with_x_for_agent(expr, x)
                    .ok_or_else(|| "expression is not finite on the grid".to_string())?;
                values.push(v);
            }
            // A pole landing near (not on) a grid node samples
            // as one enormous value among modest neighbours
            // (1/x on [-1, 1] at order 16 hits x ~ 6e-17).
            // Integrating that would return grid noise as fact,
            // so a sample dwarfing the median by 1e9x refuses.
            let mut magnitudes: Vec<f64> = values.iter().map(|v| v.abs()).collect();
            magnitudes.sort_by(|x, y| x.total_cmp(y));
            let median = magnitudes[magnitudes.len() / 2];
            let peak = magnitudes[magnitudes.len() - 1];
            if peak > 1e12 && peak > 1e9 * median.max(1e-300) {
                return Err("expression appears singular on the interval".to_string());
            }
            if values.iter().all(|v| *v == 0.0) {
                // Integral of zero is zero even when the
                // interval width itself overflows (the library
                // forms 0.5 * (b - a) * dot = inf * 0 = NaN).
                return Ok(0.0);
            }
            crate::leap18::clenshaw_curtis_integrate(&values, a, b)
                .filter(|v| v.is_finite())
                .ok_or_else(|| "invalid interval or samples".to_string())
        })();
        self.log(
            now,
            "clenshaw_curtis",
            format!("expr text len {}, [{a}, {b}], order {order}", expr.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Standard bivariate normal CDF `P(X <= h, Y <= k)` with
    /// correlation `rho` (Leap-18). `|rho| >= 1` is refused
    /// rather than clamped to a degenerate answer.
    pub fn bivariate_normal(&mut self, h: f64, k: f64, rho: f64, now: i64) -> Result<f64, String> {
        self.read_gate("bivariate_normal", now)?;
        let result = crate::leap18::bivariate_normal_cdf(h, k, rho)
            .filter(|v| v.is_finite())
            .ok_or_else(|| "need finite h, k and |rho| < 1".to_string());
        self.log(
            now,
            "bivariate_normal",
            format!("h {h}, k {k}, rho {rho}"),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Ear-clipping triangulation (Leap-18) of a simple polygon
    /// typed `x,y;x,y;...`, as index triples into the input.
    /// Self-intersecting polygons are refused.
    pub fn polygon_triangulate(
        &mut self,
        points: &str,
        now: i64,
    ) -> Result<Vec<[usize; 3]>, String> {
        self.read_gate("polygon_triangulate", now)?;
        let result = (|| {
            let rows = parse_point_rows(points)?;
            let mut polygon = Vec::with_capacity(rows.len());
            for row in rows {
                if row.len() != 2 {
                    return Err("polygon points must be x,y pairs".to_string());
                }
                polygon.push(crate::leap8::Point {
                    x: row[0],
                    y: row[1],
                });
            }
            crate::leap18::ear_clip_triangulation(&polygon)
                .ok_or_else(|| "not a simple polygon".to_string())
        })();
        self.log(
            now,
            "polygon_triangulate",
            format!("points text len {}", points.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Leap-19 special functions by name: `airy_ai`, `airy_bi`,
    /// `airy_ai_prime`, `airy_bi_prime`, `fresnel_c`,
    /// `fresnel_s`, `expint_e1`, `sine_integral`,
    /// `cosine_integral`, `dawson`, `dirichlet_eta`,
    /// `elliptic_k`, `elliptic_e` (parameter `m`). Outside a
    /// function's documented domain this errors; it never
    /// extrapolates a series past where it is accurate.
    pub fn special_function(&mut self, kind: &str, x: f64, now: i64) -> Result<f64, String> {
        self.read_gate("special_function", now)?;
        let result = (|| {
            if kind.len() > 64 {
                return Err("unknown special function".to_string());
            }
            let value = match kind {
                "airy_ai" => crate::leap19::airy_ai(x),
                "airy_bi" => crate::leap19::airy_bi(x),
                "airy_ai_prime" => crate::leap19::airy_ai_prime(x),
                "airy_bi_prime" => crate::leap19::airy_bi_prime(x),
                "fresnel_c" => crate::leap19::fresnel_c(x),
                "fresnel_s" => crate::leap19::fresnel_s(x),
                "expint_e1" => crate::leap19::expint_e1(x),
                "sine_integral" => crate::leap19::sine_integral(x),
                "cosine_integral" => crate::leap19::cosine_integral(x),
                "dawson" => crate::leap19::dawson_integral(x),
                "dirichlet_eta" => crate::leap19::dirichlet_eta(x),
                "elliptic_k" => crate::leap19::elliptic_k(x),
                "elliptic_e" => crate::leap19::elliptic_e(x),
                _ => return Err("unknown special function".to_string()),
            };
            value
                .filter(|v| v.is_finite())
                .ok_or_else(|| format!("{kind} is undefined there"))
        })();
        self.log(
            now,
            "special_function",
            format!("kind text len {}, x {x}", kind.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Non-negative least squares (Leap-19 Lawson–Hanson):
    /// matrix rows typed `a,b;c,d;...`, right-hand side `b` as
    /// a comma list. Returns `(x, residual_norm)` with every
    /// `x[i] >= 0` by construction.
    pub fn nnls(&mut self, matrix: &str, rhs: &str, now: i64) -> Result<(Vec<f64>, f64), String> {
        self.read_gate("nnls", now)?;
        let result = (|| {
            let rows = parse_point_rows(matrix)?;
            let b = parse_f64_list(rhs)?;
            crate::leap19::nnls(&rows, &b)
                .filter(|(x, residual)| all_finite(x) && residual.is_finite())
                .ok_or_else(|| "invalid matrix or right-hand side".to_string())
        })();
        self.log(
            now,
            "nnls",
            format!(
                "matrix text len {}, rhs text len {}",
                matrix.len(),
                rhs.len()
            ),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Bin packing (Leap-19): first-fit-decreasing bins (item
    /// indices) plus the exact optimum bin count when the item
    /// count is within the exact search cap (`None` above it —
    /// the heuristic count is never labelled optimal).
    pub fn bin_packing(
        &mut self,
        items: &str,
        capacity: f64,
        now: i64,
    ) -> Result<(Vec<Vec<usize>>, Option<usize>), String> {
        self.read_gate("bin_packing", now)?;
        let result = (|| {
            let sizes = parse_f64_list(items)?;
            let bins = crate::leap19::bin_packing_ffd(&sizes, capacity)
                .ok_or_else(|| "invalid item sizes or capacity".to_string())?;
            let exact = crate::leap19::bin_packing_exact(&sizes, capacity);
            Ok((bins, exact))
        })();
        self.log(
            now,
            "bin_packing",
            format!("items text len {}, capacity {capacity}", items.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Regular-expression match (Leap-20 Thompson NFA; regular
    /// core only, no backreferences): full match of `text`, or
    /// with `search` the leftmost-longest match as a byte range
    /// (`None` inside `Ok` when there is no match; `Err` only
    /// for an invalid/oversized pattern or text).
    pub fn regex_match(
        &mut self,
        pattern: &str,
        text: &str,
        search: bool,
        now: i64,
    ) -> Result<Option<(usize, usize)>, String> {
        self.read_gate("regex_match", now)?;
        let result = (|| {
            if pattern.len() > 4096 || text.len() > 100_000 {
                return Err("pattern or text too long".to_string());
            }
            if search {
                crate::leap20::regex_search(pattern, text)
                    .ok_or_else(|| "invalid pattern or text".to_string())
            } else {
                let matched = crate::leap20::regex_full_match(pattern, text)
                    .ok_or_else(|| "invalid pattern or text".to_string())?;
                Ok(matched.then_some((0, text.len())))
            }
        })();
        self.log(
            now,
            "regex_match",
            format!(
                "pattern text len {}, text len {}, search {search}",
                pattern.len(),
                text.len()
            ),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Divisor apportionment (Leap-20): `votes` comma list,
    /// `seats` total, method one of `jefferson`, `webster`,
    /// `huntington_hill`, `adams`, `hamilton`. The returned
    /// seats always sum to `seats`.
    pub fn apportion(
        &mut self,
        votes: &str,
        seats: usize,
        method: &str,
        now: i64,
    ) -> Result<Vec<usize>, String> {
        self.read_gate("apportion", now)?;
        let result = (|| {
            let counts = parse_u64_list(votes)?;
            let method = match method {
                "jefferson" => crate::leap20::ApportionmentMethod::Jefferson,
                "webster" => crate::leap20::ApportionmentMethod::Webster,
                "huntington_hill" => crate::leap20::ApportionmentMethod::HuntingtonHill,
                "adams" => crate::leap20::ApportionmentMethod::Adams,
                "hamilton" => crate::leap20::ApportionmentMethod::Hamilton,
                _ => return Err("unknown apportionment method".to_string()),
            };
            crate::leap20::apportion(&counts, seats, method)
                .ok_or_else(|| "invalid votes or seat count".to_string())
        })();
        self.log(
            now,
            "apportion",
            format!("votes text len {}, seats {seats}", votes.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Gauss–Legendre quadrature rule (Leap-20 Golub–Welsch)
    /// of order `n` on `[-1, 1]`: `(nodes, weights)`, weights
    /// summing to 2.
    pub fn gauss_legendre_rule(
        &mut self,
        n: usize,
        now: i64,
    ) -> Result<(Vec<f64>, Vec<f64>), String> {
        self.read_gate("gauss_legendre_rule", now)?;
        let result = crate::leap20::gauss_legendre(n)
            .filter(|(nodes, weights)| all_finite(nodes) && all_finite(weights))
            .ok_or_else(|| "order outside the supported range".to_string());
        self.log(
            now,
            "gauss_legendre_rule",
            format!("order {n}"),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Elliptic Kepler equation (Leap-20): eccentric anomaly
    /// for mean anomaly (radians) and eccentricity in `[0, 1)`.
    pub fn kepler(
        &mut self,
        mean_anomaly: f64,
        eccentricity: f64,
        now: i64,
    ) -> Result<f64, String> {
        self.read_gate("kepler", now)?;
        let result = crate::leap20::kepler_solve_elliptic(mean_anomaly, eccentricity)
            .filter(|v| v.is_finite())
            .ok_or_else(|| "need finite mean anomaly and eccentricity in [0, 1)".to_string());
        self.log(
            now,
            "kepler",
            format!("mean {mean_anomaly}, ecc {eccentricity}"),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// SHA-256 hex digest (Leap-21 from-scratch reference
    /// implementation; not constant-time, so not for secret
    /// comparison). The audit entry records only the input
    /// length, never the content or the digest.
    pub fn sha256_hex(&mut self, text: &str, now: i64) -> Result<String, String> {
        self.read_gate("sha256_hex", now)?;
        let result = if text.len() > 1_000_000 {
            Err("input too long".to_string())
        } else {
            crate::leap21::sha256_hex(text.as_bytes()).ok_or_else(|| "input too long".to_string())
        };
        self.log(
            now,
            "sha256_hex",
            format!("text len {}", text.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Suffix array (Leap-21) of the text's bytes.
    pub fn suffix_array(&mut self, text: &str, now: i64) -> Result<Vec<usize>, String> {
        self.read_gate("suffix_array", now)?;
        let result = if text.len() > 100_000 {
            Err("input too long".to_string())
        } else {
            crate::leap21::suffix_array(text.as_bytes()).ok_or_else(|| "input too long".to_string())
        };
        self.log(
            now,
            "suffix_array",
            format!("text len {}", text.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Permutation sign and order (Leap-21) for a permutation
    /// typed as a comma list of `0..n-1` in some order. A
    /// non-permutation (duplicate/missing index) is refused.
    pub fn permutation_info(&mut self, permutation: &str, now: i64) -> Result<(i32, u128), String> {
        self.read_gate("permutation_info", now)?;
        let result = (|| {
            let perm = parse_usize_list(permutation)?;
            let sign = crate::leap21::perm_sign(&perm)
                .ok_or_else(|| "not a permutation of 0..n-1".to_string())?;
            let order = crate::leap21::perm_order(&perm)
                .ok_or_else(|| "permutation order overflowed".to_string())?;
            Ok((sign, order))
        })();
        self.log(
            now,
            "permutation_info",
            format!("permutation text len {}", permutation.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Exact binary knapsack (Leap-21 branch-and-bound):
    /// integer `weights`/`values` comma lists and `capacity`.
    /// Returns `(best_value, chosen_indices)`; the value is
    /// exact (`i128`), and exhausting the node budget is an
    /// error, never a suboptimal answer labelled exact.
    pub fn binary_knapsack(
        &mut self,
        weights: &str,
        values: &str,
        capacity: i64,
        now: i64,
    ) -> Result<(i128, Vec<usize>), String> {
        self.read_gate("binary_knapsack", now)?;
        let result = (|| {
            let weights = parse_i64_list(weights)?;
            let values = parse_i64_list(values)?;
            let (best, chosen, _nodes) =
                crate::leap21::binary_knapsack_bb(&weights, &values, capacity, 200_000)
                    .ok_or_else(|| "invalid items/capacity or node budget exhausted".to_string())?;
            Ok((best, chosen))
        })();
        self.log(
            now,
            "binary_knapsack",
            format!(
                "weights text len {}, values text len {}, capacity {capacity}",
                weights.len(),
                values.len()
            ),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Economic order quantity (Leap-22): returns
    /// `(order_quantity, orders_per_year, cycle_years,
    /// annual_relevant_cost, reorder_point)`.
    pub fn eoq(
        &mut self,
        annual_demand: f64,
        order_cost: f64,
        holding_cost: f64,
        lead_time_years: f64,
        now: i64,
    ) -> Result<(f64, f64, f64, f64, f64), String> {
        self.read_gate("eoq", now)?;
        let result = crate::leap22::eoq(annual_demand, order_cost, holding_cost, lead_time_years)
            .map(|r| {
                (
                    r.order_quantity,
                    r.orders_per_year,
                    r.cycle_years,
                    r.annual_relevant_cost,
                    r.reorder_point,
                )
            })
            .filter(|t| all_finite(&[t.0, t.1, t.2, t.3, t.4]))
            .ok_or_else(|| "EOQ inputs must be positive and finite".to_string());
        self.log(
            now,
            "eoq",
            format!("demand {annual_demand}, order {order_cost}, holding {holding_cost}"),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Newsvendor optimum (Leap-22, normal demand): returns
    /// `(critical_fractile, order_quantity, expected_sales,
    /// expected_leftover, expected_shortage, expected_profit)`.
    pub fn newsvendor(
        &mut self,
        mean: f64,
        sd: f64,
        price: f64,
        cost: f64,
        salvage: f64,
        now: i64,
    ) -> Result<(f64, f64, f64, f64, f64, f64), String> {
        self.read_gate("newsvendor", now)?;
        let result = crate::leap22::newsvendor_normal(mean, sd, price, cost, salvage)
            .map(|r| {
                (
                    r.critical_fractile,
                    r.order_quantity,
                    r.expected_sales,
                    r.expected_leftover,
                    r.expected_shortage,
                    r.expected_profit,
                )
            })
            .filter(|t| all_finite(&[t.0, t.1, t.2, t.3, t.4, t.5]))
            .ok_or_else(|| "invalid newsvendor inputs".to_string());
        self.log(
            now,
            "newsvendor",
            format!("mean {mean}, sd {sd}, price {price}, cost {cost}"),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// SIR final attack rate (Leap-22): fraction ever infected
    /// for basic reproduction number `r0`, initial susceptible
    /// fraction `s0`, and initial removed fraction.
    pub fn sir_final_size(
        &mut self,
        r0: f64,
        s0: f64,
        removed0: f64,
        now: i64,
    ) -> Result<f64, String> {
        self.read_gate("sir_final_size", now)?;
        let result = crate::leap22::sir_final_attack_rate(r0, s0, removed0)
            .filter(|v| v.is_finite())
            .ok_or_else(|| "invalid SIR parameters".to_string());
        self.log(
            now,
            "sir_final_size",
            format!("r0 {r0}, s0 {s0}, removed0 {removed0}"),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Welch PSD peak (Leap-22): dominant frequency and its
    /// power spectral density for a comma-list signal sampled
    /// at `sample_rate`, Hann window, segment length
    /// `segment_len`, 50% overlap. The DC bin is skipped so a
    /// mean offset is never reported as the signal peak.
    pub fn welch_peak(
        &mut self,
        signal: &str,
        sample_rate: f64,
        segment_len: usize,
        now: i64,
    ) -> Result<(f64, f64), String> {
        self.read_gate("welch_peak", now)?;
        let result = (|| {
            let samples = parse_f64_list(signal)?;
            let (freqs, psd) = crate::leap22::welch_psd(
                &samples,
                sample_rate,
                segment_len,
                0.5,
                crate::leap9::Window::Hann,
            )
            .ok_or_else(|| "invalid signal, sample rate, or segment length".to_string())?;
            let mut best: Option<(f64, f64)> = None;
            for (f, p) in freqs.iter().zip(psd.iter()).skip(1) {
                if best.map(|(_, bp)| *p > bp).unwrap_or(true) {
                    best = Some((*f, *p));
                }
            }
            best.filter(|(f, p)| f.is_finite() && p.is_finite())
                .ok_or_else(|| "signal too short for a spectrum".to_string())
        })();
        self.log(
            now,
            "welch_peak",
            format!("signal text len {}, rate {sample_rate}", signal.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Monotone cubic (PCHIP, Leap-23) value and derivative at
    /// `x` for nodes `xs`/`ys` comma lists. Extrapolation
    /// outside the node range is refused.
    pub fn pchip_eval(
        &mut self,
        xs: &str,
        ys: &str,
        x: f64,
        now: i64,
    ) -> Result<(f64, f64), String> {
        self.read_gate("pchip_eval", now)?;
        let result = (|| {
            let xs = parse_f64_list(xs)?;
            let ys = parse_f64_list(ys)?;
            let curve = crate::leap23::Pchip::new(&xs, &ys).ok_or_else(|| {
                "nodes must be strictly increasing with matching values".to_string()
            })?;
            let value = curve
                .eval(x)
                .ok_or_else(|| "x outside the node range".to_string())?;
            let slope = curve
                .derivative(x)
                .ok_or_else(|| "x outside the node range".to_string())?;
            if !value.is_finite() || !slope.is_finite() {
                return Err("interpolated value out of range".to_string());
            }
            Ok((value, slope))
        })();
        self.log(
            now,
            "pchip_eval",
            format!("xs text len {}, ys text len {}, x {x}", xs.len(), ys.len()),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Mohr's circle (Leap-23 plane stress): returns `(center,
    /// radius, sigma1, sigma2, tau_max_in_plane,
    /// tau_max_absolute, theta_p_rad)`.
    pub fn mohr_circle(
        &mut self,
        sigma_x: f64,
        sigma_y: f64,
        tau_xy: f64,
        now: i64,
    ) -> Result<(f64, f64, f64, f64, f64, f64, f64), String> {
        self.read_gate("mohr_circle", now)?;
        let result = crate::leap23::mohr_circle(sigma_x, sigma_y, tau_xy)
            .map(|m| {
                (
                    m.center,
                    m.radius,
                    m.sigma1,
                    m.sigma2,
                    m.tau_max_in_plane,
                    m.tau_max_absolute,
                    m.theta_p_rad,
                )
            })
            .filter(|t| all_finite(&[t.0, t.1, t.2, t.3, t.4, t.5, t.6]))
            .ok_or_else(|| "stresses must be finite and in range".to_string());
        self.log(
            now,
            "mohr_circle",
            format!("sigma_x {sigma_x}, sigma_y {sigma_y}, tau {tau_xy}"),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Dew point (Leap-23 Magnus psychrometrics) in °C for air
    /// temperature °C and relative humidity as a fraction in
    /// `(0, 1]`.
    pub fn dew_point(
        &mut self,
        temp_c: f64,
        relative_humidity: f64,
        now: i64,
    ) -> Result<f64, String> {
        self.read_gate("dew_point", now)?;
        let result = crate::leap23::psychro_dew_point_c(temp_c, relative_humidity)
            .filter(|v| v.is_finite())
            .ok_or_else(|| "need temp in [-60, 80] C and humidity in (0, 1]".to_string());
        self.log(
            now,
            "dew_point",
            format!("temp {temp_c}, rh {relative_humidity}"),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Colebrook pipe friction factor (Leap-23) for Reynolds
    /// number, roughness and diameter (same length units). The
    /// transitional Reynolds band is refused rather than
    /// interpolated, matching the library.
    pub fn pipe_friction(
        &mut self,
        reynolds: f64,
        roughness: f64,
        diameter: f64,
        now: i64,
    ) -> Result<f64, String> {
        self.read_gate("pipe_friction", now)?;
        let result = crate::leap23::pipe_friction_factor_colebrook(reynolds, roughness, diameter)
            .filter(|v| v.is_finite())
            .ok_or_else(|| "invalid or transitional-regime flow inputs".to_string());
        self.log(
            now,
            "pipe_friction",
            format!("re {reynolds}, roughness {roughness}, diameter {diameter}"),
            result.is_ok(),
            "no state changed",
        );
        result
    }

    /// Read-only health summary: counts, caps and policy flags
    /// only — never expression/history content — so a readonly
    /// caller can tell the facade is alive and bounded without
    /// learning what the user calculated.
    pub fn health(&mut self, now: i64) -> Result<Health, String> {
        self.read_gate("health", now)?;
        let health = Health {
            history_entries: self.calc.history.len(),
            memory_set: self.calc.memory().is_some(),
            angle_mode: match self.calc.angle {
                AngleMode::Deg => "deg",
                AngleMode::Rad => "rad",
            },
            audit_entries: self.audit.len(),
            audit_dropped: self.audit_dropped,
            max_expression_bytes: MAX_EXPRESSION_BYTES,
            max_expression_depth: MAX_EXPRESSION_DEPTH,
            can_control: self.permissions.can_control,
            require_confirmation: self.permissions.require_confirmation,
        };
        self.log(
            now,
            "health",
            "health summary read".into(),
            true,
            "no state changed",
        );
        Ok(health)
    }

    pub fn history(&self) -> Result<&[HistoryEntry], String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the calculator".into());
        }
        Ok(&self.calc.history)
    }

    pub fn memory(&self) -> Result<Option<f64>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the calculator".into());
        }
        Ok(self.calc.memory())
    }

    /// What this caller may do, so an agent can plan without
    /// guessing or probing with refused calls.
    pub fn actions(&self) -> Vec<ActionInfo> {
        let control_reason = if !self.permissions.can_control {
            "permission denied: agent has read-only access".to_string()
        } else if self.permissions.require_confirmation {
            "allowed with explicit confirmation".to_string()
        } else {
            "allowed".to_string()
        };
        vec![
            ActionInfo::new(
                "evaluate",
                "Evaluate an expression (angle mode explicit)",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "convert",
                "Convert between units in a category",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "history",
                "Calculation history tape",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "memory",
                "Memory register value",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "health",
                "Health summary: counts, caps and policy flags (no content)",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "convert_typed",
                "Convert a typed quantity to a named unit",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "stats",
                "Summary statistics for a typed dataset",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "graph_roots",
                "Roots of an expression in x over a range",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "graph_integrate",
                "Definite integral of an expression in x",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "date_diff",
                "Days, business days and breakdown between dates",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "programmer",
                "Bitwise operation within a word size",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "factor",
                "Prime factorisation of an exact integer",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "anova",
                "One-way ANOVA over ';'-separated groups",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "quadratic",
                "Roots of a*x^2 + b*x + c (complex pair included)",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "rational",
                "Parse/normalise an exact rational literal",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "matrix_solve",
                "Solve a small linear system (';' rows, rhs after '|')",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "poly_fit",
                "Least-squares polynomial fit (degree <= 10)",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "root_bracket",
                "Safeguarded root of an expression in x on a bracket",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "eigenvalues",
                "Eigenvalues of a symmetric matrix (';' rows)",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "least_squares",
                "Least-squares solution (';' rows, rhs after '|')",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "minimize",
                "Brent minimum of an expression in x on an interval",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "interpolate",
                "Natural cubic spline interpolation at a point",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "bond",
                "Bond price, duration and convexity",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "convert_compound",
                "Convert compound units with dimensional checking",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "cubic",
                "All roots of a cubic (complex pair included)",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "checksum",
                "Validate luhn/isbn10/isbn13 checksums",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "date_add",
                "Add days or business days to an ISO date",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "option_price",
                "Black-Scholes option price and Greeks",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "next_prime",
                "Next prime above an exact integer",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "boolean_table",
                "Boolean expression truth-table summary",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "hull_area",
                "Convex hull area of x,y;x,y points",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "ratpoly_roots",
                "Exact rational roots of an integer polynomial",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "spectral_peak",
                "Strongest tone in a sampled signal",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "entropy",
                "Shannon entropy of a probability distribution",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "units_compatible",
                "Dimensional compatibility of two unit expressions",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "pell_solution",
                "Fundamental solution of x^2 - d*y^2 = 1",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "mmc_queue",
                "M/M/c queue steady-state metrics",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "max_flow",
                "Max flow and min-cut capacity of from>to:capacity edges",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "markov_hitting_times",
                "Mean hitting times for a row-stochastic matrix",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "kaplan_meier_median",
                "Kaplan-Meier median survival of times (+ = censored)",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "routh_stable",
                "Routh-Hurwitz stability and RHP pole count",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "zero_sum_value",
                "Value and optimal mixes of a 2x2 zero-sum game",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "secded_encode",
                "SECDED(8,4) encoding of a data nibble",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "bigint_factorial",
                "Exact arbitrary-precision factorial as decimal text",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "heat_diffusion",
                "Heat-equation diffusion of an initial profile (explicit FTCS)",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "hmm_log_likelihood",
                "Hidden Markov model log-likelihood of observations",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "global_minimize",
                "Seeded differential-evolution global minimum of an expression",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "ar_forecast",
                "OLS autoregression forecast of comma-separated data",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "decimal_sqrt",
                "Arbitrary-precision decimal square root as exact text",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "symbolic_derivative",
                "Symbolic derivative of an expression in x",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "singular_values",
                "Singular values of a matrix (SVD, descending)",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "bigfloat_sqrt",
                "Arbitrary-precision binary-float square root as decimal text",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "sturm_roots",
                "Isolating intervals for distinct real roots (Sturm)",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "var_es",
                "Historical VaR and expected shortfall of a return series",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "ec_count_points",
                "Count points on an elliptic curve over F_p",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "lll_reduce",
                "LLL-reduce an integer lattice basis",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "ntt_convolution",
                "Exact integer convolution via NTT",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "affine_self_division",
                "Affine enclosure of x/x over an interval",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "complex_roots",
                "All complex roots of a real polynomial (Aberth-Ehrlich)",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "bspline_eval",
                "Point on a clamped uniform B-spline curve",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "gp_predict",
                "Gaussian-process posterior mean/variance at a point",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "modular",
                "Modular arithmetic helper (inverse/sqrt/order)",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "string_metric",
                "String distance/similarity metric",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "coin_change",
                "Optimal coin change",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "sat_solve",
                "Solve a DIMACS CNF formula (DPLL)",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "sat_count",
                "Count DIMACS CNF models up to a cap",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "kmeans",
                "Seeded k-means clustering",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "persistence_betti",
                "Vietoris-Rips Betti numbers and H1 persistence",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "clenshaw_curtis",
                "Clenshaw-Curtis integral of an expression",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "bivariate_normal",
                "Bivariate normal CDF",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "polygon_triangulate",
                "Ear-clipping polygon triangulation",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "special_function",
                "Leap-19 special function by name",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "nnls",
                "Non-negative least squares",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "bin_packing",
                "Bin packing (FFD plus exact optimum when capped-in)",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "regex_match",
                "Regular-expression full match or search",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "apportion",
                "Divisor apportionment of seats",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "gauss_legendre_rule",
                "Gauss-Legendre quadrature rule",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "kepler",
                "Elliptic Kepler equation",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "sha256_hex",
                "SHA-256 hex digest (reference, not constant-time)",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "suffix_array",
                "Suffix array of text bytes",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "permutation_info",
                "Permutation sign and order",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "binary_knapsack",
                "Exact binary knapsack",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "eoq",
                "Economic order quantity",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "newsvendor",
                "Newsvendor optimum (normal demand)",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "sir_final_size",
                "SIR final attack rate",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "welch_peak",
                "Welch PSD dominant frequency",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "pchip_eval",
                "Monotone cubic (PCHIP) value and derivative",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "mohr_circle",
                "Mohr's circle plane stress",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "dew_point",
                "Dew point from temperature and humidity",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "pipe_friction",
                "Colebrook pipe friction factor",
                self.permissions.can_read,
                false,
                if self.permissions.can_read {
                    "allowed".into()
                } else {
                    "permission denied: agent may not read".into()
                },
            ),
            ActionInfo::new(
                "clear_history",
                "Clear the calculation history tape",
                self.permissions.can_control,
                self.permissions.can_control && self.permissions.require_confirmation,
                control_reason.clone(),
            )
            .mutating(crabby_agent_types::PermissionLevel::ReadWrite),
            ActionInfo::new(
                "set_memory",
                "Set or clear the memory register",
                self.permissions.can_control,
                self.permissions.can_control && self.permissions.require_confirmation,
                control_reason,
            )
            .mutating(crabby_agent_types::PermissionLevel::ReadWrite),
        ]
    }

    fn gate(&mut self, action: &str, confirmed: bool, now: i64) -> Result<(), String> {
        if !self.permissions.can_control {
            self.log(
                now,
                action,
                "refused: read-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent has read-only access".into());
        }
        if self.permissions.require_confirmation && !confirmed {
            self.log(
                now,
                action,
                "refused: confirmation required".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        Ok(())
    }

    pub fn clear_history(&mut self, confirmed: bool, now: i64) -> Result<usize, String> {
        self.gate("clear_history", confirmed, now)?;
        let n = self.calc.history.len();
        self.calc.clear_history();
        self.log(
            now,
            "clear_history",
            format!("cleared {n} entries"),
            true,
            "history cannot be restored through this facade",
        );
        Ok(n)
    }

    pub fn set_memory(
        &mut self,
        value: Option<f64>,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("set_memory", confirmed, now)?;
        if let Some(v) = value {
            if !v.is_finite() {
                self.log(
                    now,
                    "set_memory",
                    format!("refused: non-finite memory value {v}"),
                    false,
                    "no state changed",
                );
                return Err("memory value is not finite".into());
            }
        }
        let before = self.calc.memory();
        self.calc.set_memory(value);
        self.log(
            now,
            "set_memory",
            format!("memory {before:?} -> {value:?}"),
            true,
            &format!("set memory back to {before:?} to undo"),
        );
        Ok(())
    }

    pub fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }
}

/// Bounded typed-list parsing for the Leap-17..23 agent verbs.
/// Length is capped before splitting, empty entries (including
/// trailing separators) are refused rather than skipped, and
/// non-finite floats are refused even though `f64::from_str`
/// accepts `inf`/`NaN` — a silently dropped or infinite entry
/// would change the problem being solved.
const MAX_AGENT_LIST_BYTES: usize = 64 * 1024;

/// Finite-result invariant for agent verbs: the library entry
/// points guard their own outputs, but the facade must never
/// hand a caller inf/NaN as a successful number even if a
/// library guard regresses (kmeans' inertia check was the
/// precedent; this applies it uniformly).
fn all_finite(values: &[f64]) -> bool {
    values.iter().all(|v| v.is_finite())
}

fn parse_f64_list(text: &str) -> Result<Vec<f64>, String> {
    if text.len() > MAX_AGENT_LIST_BYTES || text.trim().is_empty() {
        return Err("expected a comma-separated number list".to_string());
    }
    let mut out = Vec::new();
    for part in text.split(',') {
        let value: f64 = part
            .trim()
            .parse()
            .map_err(|_| "entries must be numbers".to_string())?;
        if !value.is_finite() {
            return Err("entries must be finite numbers".to_string());
        }
        out.push(value);
    }
    Ok(out)
}

fn parse_i64_list(text: &str) -> Result<Vec<i64>, String> {
    if text.len() > MAX_AGENT_LIST_BYTES || text.trim().is_empty() {
        return Err("expected a comma-separated integer list".to_string());
    }
    text.split(',')
        .map(|part| {
            part.trim()
                .parse::<i64>()
                .map_err(|_| "entries must be integers".to_string())
        })
        .collect()
}

fn parse_u64_list(text: &str) -> Result<Vec<u64>, String> {
    if text.len() > MAX_AGENT_LIST_BYTES || text.trim().is_empty() {
        return Err("expected a comma-separated count list".to_string());
    }
    text.split(',')
        .map(|part| {
            part.trim()
                .parse::<u64>()
                .map_err(|_| "entries must be non-negative integers".to_string())
        })
        .collect()
}

fn parse_usize_list(text: &str) -> Result<Vec<usize>, String> {
    if text.len() > MAX_AGENT_LIST_BYTES || text.trim().is_empty() {
        return Err("expected a comma-separated index list".to_string());
    }
    text.split(',')
        .map(|part| {
            part.trim()
                .parse::<usize>()
                .map_err(|_| "entries must be non-negative integers".to_string())
        })
        .collect()
}

/// Rows of finite numbers: `a,b;c,d;...`. Ragged rows are left
/// for the library entry point to refuse with its own caps.
fn parse_point_rows(text: &str) -> Result<Vec<Vec<f64>>, String> {
    if text.len() > MAX_AGENT_LIST_BYTES || text.trim().is_empty() {
        return Err("expected rows typed a,b;c,d;...".to_string());
    }
    text.split(';').map(parse_f64_list).collect()
}

/// Replace control characters with spaces and truncate to
/// `max_chars` characters (with an ellipsis marker), so caller
/// text in audit entries is bounded and cannot inject escape
/// sequences or fake log lines into host rendering.
fn sanitize(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (i, c) in text.chars().enumerate() {
        if i >= max_chars {
            out.push_str("...");
            break;
        }
        // Beyond Cc controls: bidi overrides/isolates can
        // visually reorder a host log line, line/paragraph
        // separators fake new entries in renderers that honour
        // them, and zero-width/format characters hide content.
        // None of them belong in an audit detail.
        let hostile = c.is_control()
            || matches!(
                c,
                '\u{00ad}'
                    | '\u{061c}'
                    | '\u{180e}'
                    | '\u{200b}'..='\u{200f}'
                    | '\u{2028}'..='\u{202e}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{2066}'..='\u{206f}'
                    | '\u{feff}'
            );
        out.push(if hostile { ' ' } else { c });
    }
    out
}

/// Estimate the recursive-descent parser's recursion depth for
/// an expression: parenthesis nesting plus, per nesting level,
/// the longest run of recursive constructs (unary signs in
/// operand position, `^` power chains, bare function calls like
/// `sqrt sqrt 16`). Binary operators and commas unwind the
/// current level's run, so long flat expressions (`1+1+...`,
/// `sqrt(1)+sqrt(2)+...`) stay shallow. This is a conservative
/// bound for the facade cap, not a parse: malformed input may
/// over-estimate, never under-estimate a real chain.
fn recursion_depth(expr: &str) -> usize {
    // Extra (non-parenthesis) recursion per parenthesis level.
    let mut levels: Vec<usize> = vec![0];
    // Parallel stack: whether each level's parenthesis opens
    // a multi-argument call, where a comma separates
    // arguments instead of grouping thousands inside a
    // number (the engine tokenizer's rule). Without it a
    // grouping comma reset the current run, so a power
    // chain spelled `1^0,001^0,001...` estimated shallow.
    let mut paren_multi: Vec<bool> = vec![false];
    let mut max_depth = 0usize;
    let mut expect_operand = true;
    let chars: Vec<char> = expr.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        i += 1;
        match c {
            c if c.is_whitespace() => {}
            '(' => {
                // Identifier immediately before the paren
                // (whitespace aside), as the tokenizer sees
                // it: `2min(` is a multi-argument call, a
                // digit prefix being implicit multiplication.
                let mut j = i - 1;
                while j > 0 && chars[j - 1].is_whitespace() {
                    j -= 1;
                }
                let name_end = j;
                while j > 0 && (chars[j - 1].is_ascii_alphanumeric() || chars[j - 1] == '_') {
                    j -= 1;
                }
                let name: String = chars[j..name_end]
                    .iter()
                    .collect::<String>()
                    .trim_start_matches(|c: char| c.is_ascii_digit())
                    .to_ascii_lowercase();
                paren_multi.push(is_multi_arg_function(&name));
                levels.push(0);
                expect_operand = true;
            }
            ')' => {
                if levels.len() > 1 {
                    levels.pop();
                    paren_multi.pop();
                }
                expect_operand = false;
            }
            // Unicode operator spellings the engine accepts
            // (U+2212 minus, U+00D7/U+00F7) recurse exactly
            // like their ASCII forms; missing them let a
            // 200-deep `−−−...1` chain sail under the cap.
            '+' | '-' | '−' if expect_operand => {
                *levels.last_mut().unwrap() += 1;
            }
            '+' | '-' | '−' | '*' | '×' | '/' | '÷' | '%' | ',' => {
                *levels.last_mut().unwrap() = 0;
                expect_operand = true;
            }
            '√' => {
                // Bare sqrt function, same recursion as
                // `sqrt sqrt ...` with no parenthesis.
                if expect_operand {
                    *levels.last_mut().unwrap() += 1;
                } else {
                    *levels.last_mut().unwrap() = 1;
                }
                expect_operand = true;
            }
            'π' => {
                if !expect_operand {
                    *levels.last_mut().unwrap() = 0;
                }
                expect_operand = false;
            }
            '^' => {
                *levels.last_mut().unwrap() += 1;
                expect_operand = true;
            }
            '!' => expect_operand = false,
            c if c.is_alphabetic() || c == '_' => {
                let start = i - 1;
                while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                let name: String = chars[start..i]
                    .iter()
                    .collect::<String>()
                    .to_ascii_lowercase();
                if name == "mod" {
                    *levels.last_mut().unwrap() = 0;
                    expect_operand = true;
                } else if matches!(
                    name.as_str(),
                    "pi" | "e" | "tau" | "phi" | "egamma" | "catalan" | "apery" | "x"
                ) {
                    if !expect_operand {
                        // Implicit multiplication factor: the term
                        // loop unwinds between factors.
                        *levels.last_mut().unwrap() = 0;
                    }
                    expect_operand = false;
                } else {
                    // Function name. A following '(' recurses via
                    // the parenthesis level; a bare argument
                    // (`sqrt 16`) recurses with no parenthesis.
                    let next = chars[i..].iter().find(|c| !c.is_whitespace());
                    if next == Some(&'(') {
                        if !expect_operand {
                            *levels.last_mut().unwrap() = 0;
                        }
                    } else if expect_operand {
                        *levels.last_mut().unwrap() += 1;
                    } else {
                        *levels.last_mut().unwrap() = 1;
                    }
                    expect_operand = true;
                }
            }
            c if c.is_ascii_digit() || c == '.' => {
                if !expect_operand {
                    *levels.last_mut().unwrap() = 0;
                }
                // Consume the number, including a thousands
                // grouping run and an exponent sign, so
                // neither is mistaken for a separator or
                // binary operator that unwinds the run.
                // Grouping follows the engine tokenizer:
                // outside a multi-argument call, a first
                // group of 1-3 digits then groups of exactly
                // three, never after a decimal point. A
                // comma that does not group (`min(1,234)`,
                // `1,5`) stays a separator and resets below.
                let mut seen_dot = c == '.';
                let mut seen_comma = false;
                let mut group_digits = usize::from(c.is_ascii_digit());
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
                        i += 1;
                    } else if d == '.' {
                        seen_dot = true;
                        i += 1;
                    } else {
                        break;
                    }
                }
                if i < chars.len() && (chars[i] == 'e' || chars[i] == 'E') {
                    i += 1;
                    if i < chars.len() && (chars[i] == '+' || chars[i] == '-' || chars[i] == '−')
                    {
                        i += 1;
                    }
                    while i < chars.len() && chars[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                expect_operand = false;
            }
            _ => expect_operand = false,
        }
        let depth = (levels.len() - 1) + levels.iter().sum::<usize>();
        max_depth = max_depth.max(depth);
    }
    max_depth
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_default_and_audit() {
        let mut api = AgentApi::new(Calculator::demo(), AgentPermissions::default());
        assert_eq!(api.evaluate("2+3*4", AngleMode::Deg, 100).unwrap(), 14.0);
        assert!(api.evaluate("1/0", AngleMode::Deg, 101).is_err());
        assert_eq!(api.history().unwrap().len(), 4);
        // Control refused, and the refusal is audited.
        assert!(api.clear_history(true, 102).is_err());
        assert_eq!(api.calc.history.len(), 4);
        assert_eq!(api.audit().len(), 3);
        assert!(!api.audit()[2].ok);
        let actions = api.actions();
        assert!(
            actions
                .iter()
                .find(|a| a.name == "evaluate")
                .unwrap()
                .allowed
        );
        assert!(
            !actions
                .iter()
                .find(|a| a.name == "clear_history")
                .unwrap()
                .allowed
        );
    }

    #[test]
    fn control_needs_confirmation_then_works() {
        let perms = AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        };
        let mut api = AgentApi::new(Calculator::demo(), perms);
        assert!(api.set_memory(Some(7.0), false, 200).is_err());
        assert_eq!(api.memory().unwrap(), Some(42.0));
        api.set_memory(Some(7.0), true, 201).unwrap();
        assert_eq!(api.memory().unwrap(), Some(7.0));
        assert!(api.audit().last().unwrap().undo_note.contains("42"));
        assert_eq!(api.clear_history(true, 202).unwrap(), 4);
        assert!(api.history().unwrap().is_empty());
    }

    #[test]
    fn health_counts_only_and_gated() {
        let mut api = AgentApi::new(Calculator::demo(), AgentPermissions::default());
        let h = api.health(10).unwrap();
        assert!(h.history_entries > 0 && h.memory_set);
        assert_eq!(h.max_expression_bytes, MAX_EXPRESSION_BYTES);
        assert!(!h.can_control && h.require_confirmation);
        assert!(api.audit().last().unwrap().ok);
        let mut denied = AgentApi::new(Calculator::new(), AgentPermissions::denied());
        assert!(denied.health(11).is_err());
        assert!(!denied.audit().last().unwrap().ok);
    }

    #[test]
    fn hostile_magnitudes_error_not_hang() {
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::default());
        // Huge factorial/power/gamma/combinatorics must be honest
        // overflow/domain errors, never a hang or infinity result.
        for expr in [
            "999!",
            "10^10^10",
            "gamma(1e9)",
            "ncr(1e9,5e8)",
            "170!",
            "171!",
        ] {
            let r = api.evaluate(expr, AngleMode::Deg, 1);
            if expr == "170!" {
                assert!(r.unwrap().is_finite());
            } else {
                assert!(r.is_err(), "{expr} -> {r:?}");
            }
        }
    }

    #[test]
    fn no_read_permission_blocks_everything() {
        let perms = AgentPermissions::denied();
        let mut api = AgentApi::new(Calculator::new(), perms);
        assert!(api.evaluate("1+1", AngleMode::Deg, 1).is_err());
        assert!(api.history().is_err());
        assert!(api.convert("Length", 1.0, "m", "cm", 2).is_err());
    }
    #[test]
    fn recursion_chains_capped_flat_expressions_allowed() {
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::default());
        // No parentheses, but each recurses in the parser.
        for expr in [
            "-".repeat(200) + "1",
            "2^".repeat(200) + "2",
            "sqrt ".repeat(200) + "16",
            "(".repeat(200) + "1" + &")".repeat(200),
            // Mixed: unary chain inside nesting adds up.
            "-".repeat(40) + &"(".repeat(40) + "1" + &")".repeat(40),
        ] {
            let err = api.evaluate(&expr, AngleMode::Deg, 1).unwrap_err();
            assert!(err.contains("too large or too deeply nested"), "{err}");
        }
        // Long but flat: binary operators and parenthesised calls
        // unwind between factors, so these stay shallow.
        assert_eq!(
            api.evaluate(&("1+".repeat(500) + "1"), AngleMode::Deg, 2)
                .unwrap(),
            501.0
        );
        assert_eq!(
            api.evaluate(&("sqrt(4)+".repeat(100) + "0"), AngleMode::Deg, 3)
                .unwrap(),
            200.0
        );
        assert_eq!(api.evaluate("2^-3", AngleMode::Deg, 4).unwrap(), 0.125);
        assert_eq!(
            api.evaluate("sqrt sqrt 16", AngleMode::Deg, 5).unwrap(),
            2.0
        );
    }

    #[test]
    fn audit_bounded_and_sanitized() {
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::denied());
        // Denied evaluate logs caller text: it must be capped and
        // control-stripped even before the length check runs.
        let hostile = format!("1\u{1b}[31m\n{}", "9".repeat(5000));
        assert!(api.evaluate(&hostile, AngleMode::Deg, 1).is_err());
        let detail = &api.audit()[0].detail;
        assert!(detail.chars().count() <= 515, "{}", detail.len());
        assert!(!detail.chars().any(|c| c.is_control()));
        for i in 0..(MAX_AUDIT_ENTRIES + 5) {
            let _ = api.evaluate("1+1", AngleMode::Deg, i as i64);
        }
        assert_eq!(api.audit().len(), MAX_AUDIT_ENTRIES);
        assert_eq!(api.audit_dropped(), 6);
    }

    #[test]
    fn convert_and_memory_refuse_non_finite() {
        let perms = AgentPermissions {
            can_control: true,
            require_confirmation: false,
            ..AgentPermissions::default()
        };
        let mut api = AgentApi::new(Calculator::demo(), perms);
        assert!(api.convert("Length", f64::INFINITY, "m", "cm", 1).is_err());
        assert!(api.convert("Length", f64::NAN, "m", "cm", 2).is_err());
        // Finite input, overflowing result.
        assert!(api.convert("Length", 1e308, "km", "mm", 3).is_err());
        // Oversized names refused before echoing them in errors.
        let long = "x".repeat(MAX_CONVERT_NAME_BYTES + 1);
        assert!(api.convert(&long, 1.0, "m", "cm", 4).is_err());
        assert!(api.convert("Length", 1.0, "", "cm", 5).is_err());
        assert_eq!(api.convert("Length", 1.0, "m", "cm", 6).unwrap(), 100.0);
        assert!(api.set_memory(Some(f64::INFINITY), true, 7).is_err());
        assert!(api.set_memory(Some(f64::NAN), true, 8).is_err());
        assert_eq!(api.memory().unwrap(), Some(42.0));
        assert!(!api.audit().last().unwrap().ok);
    }

    #[test]
    fn actions_catalog_complete_and_accurate() {
        // Read-only: history/memory listed, control denied and not
        // reported as merely needing confirmation.
        let api = AgentApi::new(Calculator::new(), AgentPermissions::default());
        let actions = api.actions();
        for name in [
            "evaluate",
            "convert",
            "history",
            "memory",
            "health",
            "convert_typed",
            "stats",
            "graph_roots",
            "graph_integrate",
            "date_diff",
            "programmer",
            "factor",
            "anova",
            "quadratic",
        ] {
            assert!(
                actions.iter().find(|a| a.name == name).unwrap().allowed,
                "{name}"
            );
        }
        for name in ["clear_history", "set_memory"] {
            let a = actions.iter().find(|a| a.name == name).unwrap();
            assert!(!a.allowed && !a.requires_confirmation, "{name}");
        }
        // Control with confirmation: flag set. Without: clear.
        let perms = AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        };
        let api = AgentApi::new(Calculator::new(), perms);
        assert!(
            api.actions()
                .iter()
                .find(|a| a.name == "set_memory")
                .unwrap()
                .requires_confirmation
        );
        let perms = AgentPermissions {
            can_control: true,
            require_confirmation: false,
            ..AgentPermissions::default()
        };
        let api = AgentApi::new(Calculator::new(), perms);
        let a = api
            .actions()
            .into_iter()
            .find(|a| a.name == "set_memory")
            .unwrap();
        assert!(a.allowed && !a.requires_confirmation);
        // Denied: nothing allowed.
        let api = AgentApi::new(Calculator::new(), AgentPermissions::denied());
        assert!(api.actions().iter().all(|a| !a.allowed));
    }
    #[test]
    fn extended_read_actions_gated_and_audited() {
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::read_only());
        assert!((api.convert_typed("26.2 mi", "km", 1).unwrap() - 42.1648128).abs() < 1e-9);
        let s = api.stats("2, 4, 4, 4, 5, 5, 7, 9", 2).unwrap();
        assert_eq!(s.count, 8);
        assert!((s.mean - 5.0).abs() < 1e-12);
        let roots = api.graph_roots("(x-1.373)^2", -5.0, 5.0, 3).unwrap();
        assert_eq!(roots.len(), 1);
        assert!((api.graph_integrate("1/sqrt(x)", 0.0, 1.0, 4).unwrap() - 2.0).abs() < 1e-8);
        let (days, business, breakdown) = api
            .date_diff(
                Date::new(2026, 12, 15).unwrap(),
                Date::new(2027, 12, 25).unwrap(),
                5,
            )
            .unwrap();
        assert_eq!(days, 375);
        assert!(business > 250 && business < 280, "{business}");
        assert_eq!(breakdown, Some((1, 0, 10)));
        assert_eq!(api.programmer("ROL", 0x81, 1, 8, 6).unwrap(), 0x03);
        assert!(api.programmer("NOPE", 1, 1, 8, 7).is_err());
        assert!(api.programmer("AND", 1, 1, 24, 8).is_err());
        assert!(api.audit().len() >= 8);
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for want in [
            "convert_typed",
            "stats",
            "graph_roots",
            "graph_integrate",
            "date_diff",
            "programmer",
        ] {
            assert!(names.contains(&want), "{want} in {names:?}");
        }
        // No-read permission refuses every extended action.
        let mut denied = AgentApi::new(Calculator::new(), AgentPermissions::denied());
        assert!(denied.convert_typed("1 mi", "km", 1).is_err());
        assert!(denied.stats("1,2", 1).is_err());
        assert!(denied.graph_roots("x", -1.0, 1.0, 1).is_err());
        assert!(denied.programmer("AND", 1, 1, 8, 1).is_err());
    }

    #[test]
    fn factor_anova_quadratic_actions() {
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::read_only());
        assert_eq!(api.factor(360, 1).unwrap(), vec![(2, 3), (3, 2), (5, 1)]);
        assert!(api.factor(1, 2).is_err());
        assert!(api.factor(u64::MAX, 3).is_err());
        let a = api.anova("1,2,3; 4,5,6; 7,8,9", 4).unwrap();
        assert!((a.f_statistic - 27.0).abs() < 1e-9);
        assert!(api.anova("1,2,3", 5).is_err());
        assert!(api.anova("1,1; 2,2", 6).is_err());
        assert!(api.anova(&"1,".repeat(40_000), 7).is_err());
        assert_eq!(
            api.quadratic(1.0, -3.0, 2.0, 8).unwrap(),
            crate::analysis::QuadraticRoots::TwoReal(1.0, 2.0)
        );
        assert!(api.quadratic(f64::NAN, 1.0, 1.0, 9).is_err());
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for want in ["factor", "anova", "quadratic"] {
            assert!(names.contains(&want), "{want} in {names:?}");
        }
        let mut denied = AgentApi::new(Calculator::new(), AgentPermissions::denied());
        assert!(denied.factor(360, 1).is_err());
        assert!(denied.anova("1,2; 3,4", 1).is_err());
        assert!(denied.quadratic(1.0, 0.0, -1.0, 1).is_err());
    }

    #[test]
    fn leap4_numeric_actions() {
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::read_only());
        assert_eq!(api.rational("22/7", 1).unwrap().to_string(), "22/7");
        assert_eq!(api.rational("-1.25", 2).unwrap().to_string(), "-5/4");
        assert!(api.rational("1/0", 3).is_err());
        let x = api.matrix_solve("2,1; 1,3 | 5,10", 4).unwrap();
        assert!((x[0] - 1.0).abs() < 1e-12 && (x[1] - 3.0).abs() < 1e-12);
        assert!(api.matrix_solve("1,2; 2,4 | 1,2", 5).is_err());
        assert!(api.matrix_solve("1,2", 6).is_err());
        let fit = api.poly_fit("0,1,2,3", "1,3,7,13", 2, 7).unwrap();
        assert!(fit.r_squared > 0.999999);
        assert!(api.poly_fit("0,1", "1", 1, 8).is_err());
        let root = api.root_bracket("x^2 - 2", 0.0, 2.0, 9).unwrap();
        assert!((root.root - 2.0f64.sqrt()).abs() < 1e-9);
        assert!(api.root_bracket("x^2 + 1", -1.0, 1.0, 10).is_err());
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for want in ["rational", "matrix_solve", "poly_fit", "root_bracket"] {
            assert!(names.contains(&want), "{want} in {names:?}");
        }
        let mut denied = AgentApi::new(Calculator::new(), AgentPermissions::denied());
        assert!(denied.rational("1/2", 1).is_err());
        assert!(denied.matrix_solve("1 | 1", 1).is_err());
        assert!(denied.poly_fit("1,2", "1,2", 1, 1).is_err());
        assert!(denied.root_bracket("x", -1.0, 1.0, 1).is_err());
    }

    #[test]
    fn leap5_applied_numeric_actions() {
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::read_only());
        let values = api.eigenvalues("2,1; 1,2", 1).unwrap();
        assert!((values[0] - 3.0).abs() < 1e-12 && (values[1] - 1.0).abs() < 1e-12);
        assert!(api.eigenvalues("1,2; 0,1", 2).is_err()); // not symmetric
        assert!(api.eigenvalues(&"1,".repeat(40_000), 3).is_err());
        let ls = api.least_squares("1,1; 1,2; 1,3 | 3,5,7", 4).unwrap();
        assert!((ls.x[0] - 1.0).abs() < 1e-12 && (ls.x[1] - 2.0).abs() < 1e-12);
        assert!(ls.residual_norm < 1e-12);
        assert!(api.least_squares("1,2; 2,4; 3,6 | 1,2,3", 5).is_err());
        let opt = api.minimize("(x-2)^2 + 1", -5.0, 5.0, 6).unwrap();
        assert!((opt.x - 2.0).abs() < 1e-6 && (opt.fx - 1.0).abs() < 1e-9);
        assert!(api.minimize("1/x", -1.0, 1.0, 7).is_err()); // pole
        assert!(api.minimize(&"x+".repeat(3000), 0.0, 1.0, 8).is_err());
        let v = api.interpolate("0,1,2", "0,1,4", 1.5, 9).unwrap();
        assert!((v - 2.25).abs() < 0.2, "{v}");
        assert!(api.interpolate("0,1,2", "0,1,4", 3.0, 10).is_err()); // no extrapolation
        assert!(api.interpolate("0,0,2", "0,1,4", 1.0, 11).is_err());
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for want in ["eigenvalues", "least_squares", "minimize", "interpolate"] {
            assert!(names.contains(&want), "{want} in {names:?}");
        }
        let mut denied = AgentApi::new(Calculator::new(), AgentPermissions::denied());
        assert!(denied.eigenvalues("1", 1).is_err());
        assert!(denied.least_squares("1 | 1", 1).is_err());
        assert!(denied.minimize("x^2", -1.0, 1.0, 1).is_err());
        assert!(denied.interpolate("0,1", "0,1", 0.5, 1).is_err());
    }

    #[test]
    fn leap6_verbs_read_gated_and_audited() {
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::default());
        let bond = api.bond(0.05, 0.05, 20, 2, 1).unwrap();
        assert!((bond.price - 100.0).abs() < 1e-9);
        assert_eq!(api.convert_compound(36.0, "km/h", "m/s", 2).unwrap(), 10.0);
        assert!(api.convert_compound(1.0, "m", "s", 3).is_err());
        let roots = api.cubic(1.0, -6.0, 11.0, -6.0, 4).unwrap();
        assert_eq!(roots.len(), 3);
        assert!(api.checksum("luhn", "79927398713", 5).unwrap());
        assert!(!api.checksum("isbn13", "978-0-306-40615-8", 6).unwrap());
        assert!(api.checksum("md5", "x", 7).is_err());
        // Friday 2024-06-28 + 1 business day, Monday holiday -> Tue.
        assert_eq!(
            api.date_add("2024-06-28", 1, true, "2024-07-01", 8)
                .unwrap(),
            "2024-07-02"
        );
        assert_eq!(
            api.date_add("2024-01-31", 1, false, "", 9).unwrap(),
            "2024-02-01"
        );
        assert!(api.date_add("not-a-date", 1, false, "", 10).is_err());
        // Every attempt audited; actions advertise the verbs.
        assert_eq!(api.audit().len(), 10);
        let actions = api.actions();
        for name in ["bond", "convert_compound", "cubic", "checksum", "date_add"] {
            assert!(
                actions.iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        // Read-denied caller is refused everywhere.
        let mut denied = AgentApi::new(Calculator::new(), AgentPermissions::denied());
        assert!(denied.bond(0.05, 0.05, 20, 2, 1).is_err());
        assert!(denied.convert_compound(1.0, "m", "km", 2).is_err());
        assert!(denied.cubic(1.0, 0.0, 0.0, -1.0, 3).is_err());
        assert!(denied.checksum("luhn", "79927398713", 4).is_err());
        assert!(denied.date_add("2024-01-01", 1, false, "", 5).is_err());
        assert!(denied
            .actions()
            .iter()
            .filter(|a| ["bond", "cubic"].contains(&a.name))
            .all(|a| !a.allowed));
    }

    #[test]
    fn leap8_agent_verbs_read_gated_and_audited() {
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::read_only());
        let quote = api
            .option_price("call", 100.0, 100.0, 0.05, 0.2, 1.0, 1)
            .unwrap();
        assert!((quote.price - 10.4506).abs() < 1e-3);
        assert!(api
            .option_price("straddle", 100.0, 100.0, 0.05, 0.2, 1.0, 2)
            .is_err());
        assert_eq!(api.next_prime(100, 3).unwrap(), Some(101));
        let (vars, satisfying, rows) = api.boolean_table("a -> b", 4).unwrap();
        assert_eq!(vars, vec!['a', 'b']);
        assert_eq!((satisfying, rows), (3, 4));
        assert!(api.boolean_table("a &", 5).is_err());
        let area = api.hull_area("0,0;4,0;4,4;0,4;2,2", 6).unwrap();
        assert!((area - 16.0).abs() < 1e-12);
        assert!(api.hull_area("0,0;oops", 7).is_err());
        assert_eq!(api.audit().len(), 7);
        let actions = api.actions();
        for name in ["option_price", "next_prime", "boolean_table", "hull_area"] {
            assert!(
                actions.iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        let mut denied = AgentApi::new(Calculator::new(), AgentPermissions::denied());
        assert!(denied
            .option_price("call", 100.0, 100.0, 0.05, 0.2, 1.0, 1)
            .is_err());
        assert!(denied.next_prime(100, 2).is_err());
        assert!(denied.boolean_table("a", 3).is_err());
        assert!(denied.hull_area("0,0;1,0;0,1", 4).is_err());
    }

    #[test]
    fn leap9_agent_verbs_read_gated_and_audited() {
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::read_only());
        let (mut roots, rest) = api.ratpoly_roots("-6,11,-6,1", 1).unwrap();
        roots.sort();
        assert_eq!(roots, vec!["1", "2", "3"]);
        assert_eq!(rest, "1");
        assert!(api.ratpoly_roots("1,oops", 2).is_err());
        let signal: Vec<String> = (0..64)
            .map(|i| format!("{}", (std::f64::consts::TAU * 4.0 * i as f64 / 64.0).sin()))
            .collect();
        let (freq, amp) = api.spectral_peak(&signal.join(","), 64.0, 3).unwrap();
        assert!((freq - 4.0).abs() < 1e-12 && (amp - 1.0).abs() < 0.05);
        assert!((api.entropy("0.5,0.5", 4).unwrap() - 1.0).abs() < 1e-12);
        assert!(api.entropy("0.5,0.6", 5).is_err());
        assert!(api.units_compatible("kg*m/s^2", "N", 6).unwrap());
        assert!(!api.units_compatible("m", "s", 7).unwrap());
        assert!(api.units_compatible("furlong", "m", 8).is_err());
        assert_eq!(api.audit().len(), 8);
        let actions = api.actions();
        for name in [
            "ratpoly_roots",
            "spectral_peak",
            "entropy",
            "units_compatible",
        ] {
            assert!(
                actions.iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        let mut denied = AgentApi::new(Calculator::new(), AgentPermissions::denied());
        assert!(denied.ratpoly_roots("-1,1", 1).is_err());
        assert!(denied.spectral_peak("0,1,0,-1", 4.0, 2).is_err());
        assert!(denied.entropy("0.5,0.5", 3).is_err());
        assert!(denied.units_compatible("m", "m", 4).is_err());
    }

    #[test]
    fn leap10_agent_verbs_read_gated_and_audited() {
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::read_only());
        assert_eq!(api.pell_solution(2, 1).unwrap(), (3, 2));
        assert!(api.pell_solution(4, 2).is_err());
        let m = api.mmc_queue(1.0, 1.0, 2, 3).unwrap();
        assert!((m.prob_wait - 1.0 / 3.0).abs() < 1e-12);
        assert!(api.mmc_queue(2.0, 1.0, 2, 4).is_err());
        let (value, cut) = api
            .max_flow(
                "0>1:16;0>2:13;1>3:12;2>4:14;3>5:20;4>5:4;1>2:10;2>1:4;3>2:9;4>3:7",
                0,
                5,
                5,
            )
            .unwrap();
        assert!((value - 23.0).abs() < 1e-9 && (cut - 23.0).abs() < 1e-9);
        assert!(api.max_flow("0-1:5", 0, 1, 6).is_err());
        let h = api
            .markov_hitting_times("0,1,0;0.25,0,0.75;0,0,1", 2, 7)
            .unwrap();
        assert!((h[1] - 5.0 / 3.0).abs() < 1e-12);
        assert!(api.markov_hitting_times("0.5,0.6;0.5,0.5", 0, 8).is_err());
        assert_eq!(api.audit().len(), 8);
        let actions = api.actions();
        for name in [
            "pell_solution",
            "mmc_queue",
            "max_flow",
            "markov_hitting_times",
        ] {
            assert!(
                actions.iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        let mut denied = AgentApi::new(Calculator::new(), AgentPermissions::denied());
        assert!(denied.pell_solution(2, 1).is_err());
        assert!(denied.mmc_queue(1.0, 1.0, 2, 2).is_err());
        assert!(denied.max_flow("0>1:1", 0, 1, 3).is_err());
        assert!(denied.markov_hitting_times("1,0;0,1", 0, 4).is_err());
    }

    #[test]
    fn leap11_agent_verbs_read_gated_and_audited() {
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::read_only());
        assert_eq!(api.kaplan_meier_median("1,2,2.5+,3,4+", 1).unwrap(), 3.0);
        assert!(api.kaplan_meier_median("1+,2+", 2).is_err());
        assert_eq!(api.routh_stable("1,6,11,6", 3).unwrap(), (true, 0));
        assert_eq!(api.routh_stable("1,2,3,10", 4).unwrap(), (false, 2));
        assert!(api.routh_stable("x,y", 5).is_err());
        let (value, row_mix, col_mix) = api.zero_sum_value("1,-1;-1,1", 6).unwrap();
        assert!(
            value.abs() < 1e-12 && (row_mix - 0.5).abs() < 1e-12 && (col_mix - 0.5).abs() < 1e-12
        );
        assert!(api.zero_sum_value("1,2", 7).is_err());
        assert_eq!(
            api.secded_encode(0b1011, 8).unwrap(),
            crate::leap11::secded84_encode(0b1011).unwrap()
        );
        assert!(api.secded_encode(16, 9).is_err());
        assert_eq!(api.audit().len(), 9);
        let actions = api.actions();
        for name in [
            "kaplan_meier_median",
            "routh_stable",
            "zero_sum_value",
            "secded_encode",
        ] {
            assert!(
                actions.iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        let mut denied = AgentApi::new(Calculator::new(), AgentPermissions::denied());
        assert!(denied.kaplan_meier_median("1,2", 1).is_err());
        assert!(denied.routh_stable("1,1", 2).is_err());
        assert!(denied.zero_sum_value("1,0;0,1", 3).is_err());
        assert!(denied.secded_encode(1, 4).is_err());
    }

    #[test]
    fn leap12_agent_verbs_read_gated_and_audited() {
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::read_only());
        assert_eq!(
            api.bigint_factorial(30, 1).unwrap(),
            "265252859812191058636308480000000"
        );
        assert!(api.bigint_factorial(10_000, 2).is_err());
        let diffused = api.heat_diffusion("0,1,0", 1.0, 1.0, 0.1, 10, 3).unwrap();
        assert_eq!(diffused.len(), 3);
        assert!(diffused[1] > 0.0 && diffused[1] < 1.0);
        assert!(api.heat_diffusion("0,1,0", 1.0, 1.0, 1.0, 10, 4).is_err());
        let ll = api
            .hmm_log_likelihood("0.6,0.4 | 0.7,0.3;0.4,0.6 | 0.9,0.1;0.2,0.8 | 0,1,1", 5)
            .unwrap();
        assert!(ll < 0.0 && ll > -10.0);
        assert!(api.hmm_log_likelihood("0.6,0.4 | 0,1", 6).is_err());
        let (x, value) = api
            .global_minimize("(x-2)^2 + 1", -5.0, 5.0, 7, 4_000, 7)
            .unwrap();
        assert!((x - 2.0).abs() < 0.01 && (value - 1.0).abs() < 0.01);
        assert!(api.global_minimize("x", 5.0, -5.0, 7, 4_000, 8).is_err());
        // AR(1)-ish data: forecast continues the decay pattern.
        let forecast = api
            .ar_forecast("8,4,2,1,0.5,0.25,0.125,0.0625,0.03125,0.015625", 1, 2, 9)
            .unwrap();
        assert_eq!(forecast.len(), 2);
        assert!(forecast[0].abs() < 0.1);
        assert!(api.ar_forecast("1,2", 1, 2, 10).is_err());
        assert_eq!(api.audit().len(), 10);
        let actions = api.actions();
        for name in [
            "bigint_factorial",
            "heat_diffusion",
            "hmm_log_likelihood",
            "global_minimize",
            "ar_forecast",
        ] {
            assert!(
                actions.iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        let mut denied = AgentApi::new(Calculator::new(), AgentPermissions::denied());
        assert!(denied.bigint_factorial(5, 1).is_err());
        assert!(denied.heat_diffusion("0,1,0", 1.0, 1.0, 0.1, 1, 2).is_err());
        assert!(denied.hmm_log_likelihood("1 | 1 | 1 | 0", 3).is_err());
        assert!(denied.global_minimize("x^2", -1.0, 1.0, 1, 100, 4).is_err());
        assert!(denied.ar_forecast("1,2,3,4,5,6", 1, 1, 5).is_err());
    }

    #[test]
    fn leap13_agent_verbs_read_gated_and_audited() {
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::read_only());
        assert_eq!(
            api.decimal_sqrt("2", 20, 1).unwrap(),
            "1.4142135623730950488"
        );
        assert!(api.decimal_sqrt("-2", 20, 2).is_err());
        assert_eq!(api.symbolic_derivative("x^3 + 2x", 3).unwrap(), "3*x^2 + 2");
        assert!(api.symbolic_derivative("foo(x)", 4).is_err());
        let values = api.singular_values("3,0;0,-1", 5).unwrap();
        assert_eq!(values.len(), 2);
        assert!((values[0] - 3.0).abs() < 1e-12);
        assert!((values[1] - 1.0).abs() < 1e-12);
        assert!(api.singular_values("1,2;3", 6).is_err());
        assert_eq!(api.audit().len(), 6);
        let actions = api.actions();
        for name in ["decimal_sqrt", "symbolic_derivative", "singular_values"] {
            assert!(
                actions.iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        let mut denied = AgentApi::new(Calculator::new(), AgentPermissions::denied());
        assert!(denied.decimal_sqrt("2", 10, 1).is_err());
        assert!(denied.symbolic_derivative("x^2", 2).is_err());
        assert!(denied.singular_values("1,0;0,1", 3).is_err());
    }

    #[test]
    fn leap14_agent_verbs_read_gated_and_audited() {
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::read_only());
        assert_eq!(
            api.bigfloat_sqrt("2", 256, 1).unwrap(),
            "1.41421356237309504880168872420969807856967187537695"
        );
        assert!(api.bigfloat_sqrt("-2", 256, 2).is_err());
        assert!(api.bigfloat_sqrt("2", 4, 3).is_err());
        let roots = api.sturm_roots("-6,11,-6,1", 4).unwrap();
        assert_eq!(roots.len(), 3);
        assert!(roots[0].0 < 1.0 && roots[0].1 >= 1.0);
        assert!(api.sturm_roots("1,0,1", 5).unwrap().is_empty());
        assert!(api.sturm_roots("a,b", 6).is_err());
        let (var, es) = api
            .var_es("-0.10,-0.09,-0.08,-0.07,-0.06,-0.05,-0.04,-0.03,-0.02,-0.01,0,0.01,0.02,0.03,0.04,0.05,0.06,0.07,0.08,0.09", 0.95, 7)
            .unwrap();
        assert!((var - 0.0905).abs() < 1e-12 && es >= var);
        assert!(api.var_es("0.01", 0.95, 8).is_err());
        assert_eq!(api.audit().len(), 8);
        let actions = api.actions();
        for name in ["bigfloat_sqrt", "sturm_roots", "var_es"] {
            assert!(
                actions.iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        let mut denied = AgentApi::new(Calculator::new(), AgentPermissions::denied());
        assert!(denied.bigfloat_sqrt("2", 64, 1).is_err());
        assert!(denied.sturm_roots("-2,0,1", 2).is_err());
        assert!(denied.var_es("0.01,-0.02", 0.95, 3).is_err());
    }
    #[test]
    fn leap15_agent_verbs_read_gated_and_audited() {
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::read_only());
        // y^2 = x^3 + x + 1 over F_5 has 9 points.
        assert_eq!(api.ec_count_points(1, 1, 5, 1).unwrap(), 9);
        assert!(api.ec_count_points(0, 0, 5, 2).is_err());
        let reduced = api.lll_reduce("10,0;0,10", 3).unwrap();
        assert_eq!(reduced, "10,0;0,10");
        assert!(api.lll_reduce("1,2;2,4", 4).is_err());
        assert_eq!(
            api.ntt_convolution("1,2,3", "4,5", 5).unwrap(),
            vec![4, 13, 22, 15]
        );
        assert!(api.ntt_convolution("a", "1", 6).is_err());
        let (lo, hi) = api.affine_self_division(1.0, 2.0, 7).unwrap();
        assert!(lo < 1.0 && hi > 1.0 && hi - lo < 0.6);
        assert!(api.affine_self_division(-1.0, 1.0, 8).is_err());
        assert_eq!(api.audit().len(), 8);
        let actions = api.actions();
        for name in [
            "ec_count_points",
            "lll_reduce",
            "ntt_convolution",
            "affine_self_division",
        ] {
            assert!(
                actions.iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        let mut denied = AgentApi::new(Calculator::new(), AgentPermissions::denied());
        assert!(denied.ec_count_points(1, 1, 5, 1).is_err());
        assert!(denied.lll_reduce("1,0;0,1", 2).is_err());
        assert!(denied.ntt_convolution("1", "1", 3).is_err());
        assert!(denied.affine_self_division(1.0, 2.0, 4).is_err());
    }

    #[test]
    fn leap16_agent_verbs_read_gated_and_audited() {
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::read_only());
        // x^2 + 1 -> roots +-i.
        let roots = api.complex_roots("1,0,1", 1).unwrap();
        assert_eq!(roots.len(), 2);
        assert!(roots.iter().all(|r| r.0.abs() < 1e-9 && r.1.abs() > 0.99));
        assert!(api.complex_roots("a,b", 2).is_err());
        // Quadratic Bezier midpoint.
        let mid = api.bspline_eval("0,0;1,2;2,0", 2, 0.5, 3).unwrap();
        assert!((mid.0 - 1.0).abs() < 1e-12 && (mid.1 - 1.0).abs() < 1e-12);
        assert!(api.bspline_eval("0,0;1,2", 5, 0.5, 4).is_err());
        assert!(api.bspline_eval("0,0;1,2;2,0", 2, 1.5, 5).is_err());
        // GP through sine samples predicts near sin at a
        // training point with small variance.
        let (mean, var) = api
            .gp_predict(
                "0,1,2,3",
                "0,0.8414709848,0.9092974268,0.1411200081",
                1.0,
                1.0,
                6,
            )
            .unwrap();
        assert!((mean - 0.8414709848).abs() < 0.01 && var < 0.01);
        assert!(api.gp_predict("0,1", "0", 1.0, 0.5, 7).is_err());
        assert_eq!(api.audit().len(), 7);
        let actions = api.actions();
        for name in ["complex_roots", "bspline_eval", "gp_predict"] {
            assert!(
                actions.iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        let mut denied = AgentApi::new(Calculator::new(), AgentPermissions::denied());
        assert!(denied.complex_roots("1,0,1", 1).is_err());
        assert!(denied.bspline_eval("0,0;1,1", 1, 0.5, 2).is_err());
        assert!(denied.gp_predict("0,1", "0,1", 1.0, 0.5, 3).is_err());
    }
    #[test]
    fn leap17_18_agent_verbs() {
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::read_only());
        let (status, model, _) = api
            .sat_solve("p cnf 2 2\n1 2 0\n-1 0\n", 10_000, 1)
            .unwrap();
        assert_eq!(status, "satisfiable");
        assert_eq!(model, vec![false, true]);
        let (status, model, _) = api.sat_solve("p cnf 1 2\n1 0\n-1 0\n", 10_000, 2).unwrap();
        assert_eq!(status, "unsatisfiable");
        assert!(model.is_empty());
        assert!(api.sat_solve("not dimacs", 10, 3).is_err());
        let (count, exact, _) = api
            .sat_count("p cnf 2 2\n1 2 0\n-1 0\n", 100, 10_000, 4)
            .unwrap();
        assert_eq!((count, exact), (1, true));
        // A cap of 1 on a 4-model formula reports inexact.
        let (count, exact, _) = api.sat_count("p cnf 2 0\n", 1, 10_000, 5).unwrap();
        assert_eq!(count, 1);
        assert!(!exact);
        let (labels, sizes, inertia, converged) =
            api.kmeans("0,0;0.1,0;10,10;10.1,10", 2, 42, 6).unwrap();
        assert_eq!(labels.len(), 4);
        let mut sorted = sizes.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, vec![2, 2]);
        assert!(inertia < 0.1 && converged);
        assert!(api.kmeans("0,0;1", 2, 1, 7).is_err());
        assert!(api.kmeans("0,0;inf,1", 1, 1, 8).is_err());
        let (betti, bars, h1) = api.persistence_betti("0,0;1,0;1,1;0,1", 1.1, 9).unwrap();
        assert_eq!(betti.first(), Some(&1));
        assert_eq!(betti.get(1), Some(&1));
        assert!(bars > 0 && h1 > 0.0);
        assert!(api.persistence_betti("0,0;1,0", -1.0, 10).is_err());
        let integral = api.clenshaw_curtis("exp(x)", 0.0, 1.0, 16, 11).unwrap();
        assert!((integral - (std::f64::consts::E - 1.0)).abs() < 1e-10);
        assert!(api.clenshaw_curtis("1/x", -1.0, 1.0, 16, 12).is_err());
        assert!(api.clenshaw_curtis("exp(x)", 1.0, 0.0, 16, 13).is_err());
        assert!((api.bivariate_normal(0.0, 0.0, 0.0, 14).unwrap() - 0.25).abs() < 1e-6);
        assert!(api.bivariate_normal(0.0, 0.0, 1.0, 15).is_err());
        let tris = api.polygon_triangulate("0,0;2,0;2,2;0,2", 16).unwrap();
        assert_eq!(tris.len(), 2);
        assert!(api.polygon_triangulate("0,0;2,2;2,0;0,2", 17).is_err());
    }

    #[test]
    fn leap19_20_agent_verbs() {
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::read_only());
        let ai0 = api.special_function("airy_ai", 0.0, 1).unwrap();
        assert!((ai0 - 0.355_028_053_887_817).abs() < 1e-12);
        let k0 = api.special_function("elliptic_k", 0.0, 2).unwrap();
        assert!((k0 - std::f64::consts::FRAC_PI_2).abs() < 1e-12);
        // Airy past the old |x| <= 12 cap is valid now (proof22).
        assert!(api.special_function("airy_ai", 100.0, 3).unwrap() > 0.0);
        assert!(api.special_function("nope", 0.0, 4).is_err());
        let (x, residual) = api.nnls("1,0;0,1", "-1,2", 5).unwrap();
        assert_eq!(x, vec![0.0, 2.0]);
        assert!((residual - 1.0).abs() < 1e-12);
        assert!(api.nnls("1,0;0,1", "1", 6).is_err());
        let (bins, exact) = api.bin_packing("5,5,6,4", 10.0, 7).unwrap();
        assert_eq!(bins.len(), 2);
        assert_eq!(exact, Some(2));
        assert!(api.bin_packing("11", 10.0, 8).is_err());
        assert_eq!(
            api.regex_match("a+b", "aaab", false, 9).unwrap(),
            Some((0, 4))
        );
        assert_eq!(api.regex_match("a+b", "aaac", false, 10).unwrap(), None);
        assert_eq!(
            api.regex_match("b+", "aabbb", true, 11).unwrap(),
            Some((2, 5))
        );
        assert!(api.regex_match("(", "x", false, 12).is_err());
        assert_eq!(
            api.apportion("60,40", 10, "jefferson", 13).unwrap(),
            vec![6, 4]
        );
        let hamilton = api.apportion("53,33,14", 10, "hamilton", 14).unwrap();
        assert_eq!(hamilton.iter().sum::<usize>(), 10);
        assert!(api.apportion("60,40", 10, "nope", 15).is_err());
        let (nodes, weights) = api.gauss_legendre_rule(2, 16).unwrap();
        assert!((nodes[0] + 0.577_350_269_189_625_8).abs() < 1e-12);
        assert!((weights.iter().sum::<f64>() - 2.0).abs() < 1e-12);
        assert!(api.gauss_legendre_rule(0, 17).is_err());
        assert_eq!(api.kepler(0.0, 0.5, 18).unwrap(), 0.0);
        let ecc_anom = api.kepler(1.0, 0.5, 19).unwrap();
        assert!((ecc_anom - 0.5 * ecc_anom.sin() - 1.0).abs() < 1e-10);
        assert!(api.kepler(1.0, 1.0, 20).is_err());
    }

    #[test]
    fn leap21_22_23_agent_verbs() {
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::read_only());
        assert_eq!(
            api.sha256_hex("abc", 1).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // Audit records length only, never the hashed content.
        assert!(!api.audit()[0].detail.contains("abc"));
        assert_eq!(
            api.suffix_array("banana", 2).unwrap(),
            vec![5, 3, 1, 0, 4, 2]
        );
        assert_eq!(api.permutation_info("1,0,2", 3).unwrap(), (-1, 2));
        assert!(api.permutation_info("1,1,2", 4).is_err());
        let (best, chosen) = api.binary_knapsack("2,3,4", "3,4,5", 5, 5).unwrap();
        assert_eq!(best, 7);
        assert_eq!(chosen, vec![0, 1]);
        assert!(api.binary_knapsack("2,3", "3", 5, 6).is_err());
        let (qty, _orders, _cycle, _cost, reorder) = api.eoq(1000.0, 50.0, 2.0, 0.1, 7).unwrap();
        assert!((qty - 223.606_797_749_979).abs() < 1e-9);
        assert!((reorder - 100.0).abs() < 1e-9);
        assert!(api.eoq(-1.0, 50.0, 2.0, 0.1, 8).is_err());
        let (fractile, order, ..) = api.newsvendor(100.0, 10.0, 10.0, 6.0, 2.0, 9).unwrap();
        assert!((fractile - 0.5).abs() < 1e-12);
        assert!((order - 100.0).abs() < 1e-9);
        let attack = api.sir_final_size(2.0, 0.99, 0.0, 10).unwrap();
        assert!(attack > 0.7 && attack < 0.9, "{attack}");
        assert!(api.sir_final_size(2.0, 1.5, 0.0, 11).is_err());
        let signal: Vec<String> = (0..256)
            .map(|i| {
                format!(
                    "{}",
                    (2.0 * std::f64::consts::PI * 8.0 * i as f64 / 256.0).sin()
                )
            })
            .collect();
        let (freq, power) = api.welch_peak(&signal.join(","), 256.0, 64, 12).unwrap();
        assert!((freq - 8.0).abs() < 1e-9 && power > 0.0);
        assert!(api.welch_peak("1,2,3", 256.0, 64, 13).is_err());
        let (value, slope) = api.pchip_eval("0,1,2", "0,1,1", 0.5, 14).unwrap();
        assert!(value > 0.0 && value < 1.0 && slope >= 0.0);
        assert!(api.pchip_eval("0,1,2", "0,1,1", 3.0, 15).is_err());
        let (center, radius, s1, s2, ..) = api.mohr_circle(10.0, 0.0, 0.0, 16).unwrap();
        assert_eq!((center, radius, s1, s2), (5.0, 5.0, 10.0, 0.0));
        assert!((api.dew_point(20.0, 1.0, 17).unwrap() - 20.0).abs() < 1e-9);
        let dew = api.dew_point(20.0, 0.5, 18).unwrap();
        assert!(dew > 9.0 && dew < 9.6, "{dew}");
        assert!(api.dew_point(20.0, 0.0, 19).is_err());
        let friction = api.pipe_friction(100_000.0, 0.0, 0.1, 20).unwrap();
        assert!(friction > 0.015 && friction < 0.022, "{friction}");
        // Transitional band is refused, not interpolated.
        assert!(api.pipe_friction(3000.0, 0.0, 0.1, 21).is_err());
    }

    #[test]
    fn leap17_23_actions_advertised_and_read_gated() {
        let api = AgentApi::new(Calculator::new(), AgentPermissions::read_only());
        let actions = api.actions();
        for name in [
            "modular",
            "string_metric",
            "coin_change",
            "sat_solve",
            "sat_count",
            "kmeans",
            "persistence_betti",
            "clenshaw_curtis",
            "bivariate_normal",
            "polygon_triangulate",
            "special_function",
            "nnls",
            "bin_packing",
            "regex_match",
            "apportion",
            "gauss_legendre_rule",
            "kepler",
            "sha256_hex",
            "suffix_array",
            "permutation_info",
            "binary_knapsack",
            "eoq",
            "newsvendor",
            "sir_final_size",
            "welch_peak",
            "pchip_eval",
            "mohr_circle",
            "dew_point",
            "pipe_friction",
        ] {
            assert!(
                actions.iter().any(|a| a.name == name && a.allowed),
                "{name} missing from actions()"
            );
        }
        // No duplicate action names.
        let mut names: Vec<&str> = actions.iter().map(|a| a.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), actions.len());
        let mut denied = AgentApi::new(Calculator::new(), AgentPermissions::denied());
        assert!(denied.sat_solve("p cnf 1 1\n1 0\n", 10, 1).is_err());
        assert!(denied.kmeans("0,0;1,1", 1, 1, 2).is_err());
        assert!(denied.bivariate_normal(0.0, 0.0, 0.0, 3).is_err());
        assert!(denied.special_function("airy_ai", 0.0, 4).is_err());
        assert!(denied.regex_match("a", "a", false, 5).is_err());
        assert!(denied.sha256_hex("abc", 6).is_err());
        assert!(denied.eoq(1000.0, 50.0, 2.0, 0.1, 7).is_err());
        assert!(denied.dew_point(20.0, 0.5, 8).is_err());
        // Every refusal was audited.
        assert_eq!(denied.audit().len(), 8);
        assert!(denied.audit().iter().all(|entry| !entry.ok));
    }
    // ---- Proof/depth round: seeded hostile corpus over the
    // agent facade (single-pass Leap-17..23 verbs included).

    struct AgentLcg(u64);
    impl AgentLcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(2862933555777941757)
                .wrapping_add(3037000493);
            self.0 >> 11
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    #[test]
    fn proof_unicode_recursion_and_sanitize() {
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::read_only());
        // Unicode spellings recurse like ASCII: the depth cap
        // must see them.
        for deep in [
            "−".repeat(200) + "1",
            "√".repeat(200) + "16",
            "-".repeat(200) + "1",
            "sqrt ".repeat(200) + "16",
        ] {
            let err = api.evaluate(&deep, AngleMode::Deg, 1).unwrap_err();
            assert!(err.contains("too large or too deeply nested"), "{err}");
        }
        // Shallow unicode still evaluates.
        assert_eq!(api.evaluate("2×3", AngleMode::Deg, 2).unwrap(), 6.0);
        assert_eq!(api.evaluate("√16", AngleMode::Deg, 3).unwrap(), 4.0);
        assert_eq!(api.evaluate("−5+3", AngleMode::Deg, 4).unwrap(), -2.0);
        // Bidi/format/line-separator injection is stripped
        // from audit details, not just Cc controls.
        let mut denied = AgentApi::new(Calculator::new(), AgentPermissions::denied());
        let hostile = "1\u{202e}2\u{2028}3\u{200b}4\u{2066}5\u{feff}6\u{1b}[31m";
        assert!(denied.evaluate(hostile, AngleMode::Deg, 1).is_err());
        let detail = &denied.audit()[0].detail;
        assert!(
            !detail.chars().any(|c| {
                c.is_control()
                    || matches!(
                        c,
                        '\u{200b}'..='\u{200f}'
                            | '\u{2028}'..='\u{202e}'
                            | '\u{2066}'..='\u{206f}'
                            | '\u{feff}'
                    )
            }),
            "audit detail not sanitized: {detail:?}"
        );
    }

    #[test]
    fn proof_clenshaw_interval_extremes() {
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::read_only());
        let v = api.clenshaw_curtis("x", -1.0, 1.0, 16, 1).unwrap();
        assert!(v.abs() < 1e-12, "{v}");
        let v = api.clenshaw_curtis("x^2", 0.0, 1.0, 16, 2).unwrap();
        assert!((v - 1.0 / 3.0).abs() < 1e-10, "{v}");
        // Huge interval: nodes stay in [a, b] (convex
        // combination); a clamping expression cannot launder
        // inf/NaN nodes into a fabricated finite integral —
        // the true integral overflows and must error.
        assert!(api
            .clenshaw_curtis("min(max(x,-5),5)", -1e308, 1e308, 16, 3)
            .is_err());
        assert!(api.clenshaw_curtis("1", -1e308, 1e308, 16, 4).is_err());
        assert_eq!(api.clenshaw_curtis("0", -1e308, 1e308, 16, 5).unwrap(), 0.0);
        // Non-finite / reversed intervals refuse up front.
        for (a, b) in [
            (f64::NAN, 1.0),
            (0.0, f64::INFINITY),
            (f64::NEG_INFINITY, 0.0),
            (1.0, -1.0),
            (1.0, 1.0),
        ] {
            assert!(api.clenshaw_curtis("x", a, b, 16, 6).is_err(), "[{a}, {b}]");
        }
        // Singular expression still refuses.
        assert!(api.clenshaw_curtis("1/x", -1.0, 1.0, 16, 7).is_err());
    }

    #[test]
    fn proof_hostile_verbs_finite_or_error() {
        // Every Leap-17..23 verb at hostile magnitudes: Ok
        // implies every returned float is finite; Err is
        // always acceptable, panic/hang/inf-as-success is not.
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::read_only());
        let huge = 1e308;
        let tiny = 5e-324;
        if let Ok((_, _, inertia, _)) = api.kmeans("0,0;1e308,1e308;-1e308,-1e308", 2, 42, 1) {
            assert!(inertia.is_finite());
        }
        if let Ok((_, _, h1)) = api.persistence_betti("0,0;1e308,1e308", 1.0, 2) {
            assert!(h1.is_finite());
        }
        if let Ok(v) = api.bivariate_normal(huge, -huge, 0.999999999, 3) {
            assert!((0.0..=1.0).contains(&v));
        }
        assert!(api.bivariate_normal(f64::NAN, 0.0, 0.0, 4).is_err());
        assert!(api.bivariate_normal(0.0, 0.0, 1.0, 5).is_err());
        for kind in [
            "airy_ai",
            "airy_bi",
            "fresnel_c",
            "expint_e1",
            "sine_integral",
            "dirichlet_eta",
            "elliptic_k",
            "elliptic_e",
            "dawson",
        ] {
            for x in [huge, -huge, tiny, 0.0, 1.0, f64::NAN, f64::INFINITY] {
                if let Ok(v) = api.special_function(kind, x, 6) {
                    assert!(v.is_finite(), "{kind}({x}) -> {v}");
                }
            }
        }
        assert!(api.special_function("nope", 1.0, 7).is_err());
        assert!(api.special_function(&"x".repeat(10_000), 1.0, 8).is_err());
        if let Ok((x, residual)) = api.nnls("1e308;1e308", "1e308,1e308", 9) {
            assert!(x.iter().all(|v| v.is_finite()) && residual.is_finite());
        }
        if let Ok((x, residual)) = api.nnls("5e-324", "1", 10) {
            assert!(x.iter().all(|v| v.is_finite()) && residual.is_finite());
        }
        if let Ok(v) = api.kepler(huge, 0.999999, 11) {
            assert!(v.is_finite());
        }
        assert!(api.kepler(f64::NAN, 0.5, 12).is_err());
        assert!(api.kepler(1.0, 1.0, 13).is_err());
        if let Ok(t) = api.eoq(huge, huge, tiny, 1.0, 14) {
            assert!([t.0, t.1, t.2, t.3, t.4].iter().all(|v| v.is_finite()));
        }
        if let Ok(t) = api.newsvendor(huge, huge, huge, 1.0, 0.0, 15) {
            assert!([t.0, t.1, t.2, t.3, t.4, t.5].iter().all(|v| v.is_finite()));
        }
        if let Ok(v) = api.sir_final_size(huge, 1.0, 0.0, 16) {
            assert!((0.0..=1.0).contains(&v));
        }
        if let Ok((f, p)) = api.welch_peak("0,1e308,0,-1e308,0,1e308,0,-1e308", 8.0, 8, 17) {
            assert!(f.is_finite() && p.is_finite());
        }
        if let Ok((v, slope)) = api.pchip_eval("0,5e-324,1", "0,1,2", 0.0, 18) {
            assert!(v.is_finite() && slope.is_finite());
        }
        if let Ok((v, slope)) = api.pchip_eval("0,1,2", "0,1e308,1e308", 0.5, 19) {
            assert!(v.is_finite() && slope.is_finite());
        }
        if let Ok(t) = api.mohr_circle(huge, -huge, huge, 20) {
            assert!([t.0, t.1, t.2, t.3, t.4, t.5, t.6]
                .iter()
                .all(|v| v.is_finite()));
        }
        if let Ok(v) = api.dew_point(1e308, 0.5, 21) {
            assert!(v.is_finite());
        }
        assert!(api.dew_point(20.0, 0.0, 22).is_err());
        assert!(api.dew_point(20.0, 1.5, 23).is_err());
        if let Ok(v) = api.pipe_friction(huge, tiny, huge, 24) {
            assert!(v.is_finite());
        }
        if let Ok((nodes, weights)) = api.gauss_legendre_rule(1000, 25) {
            assert!(nodes.iter().chain(weights.iter()).all(|v| v.is_finite()));
        }
        assert!(api.gauss_legendre_rule(usize::MAX, 26).is_err());
        assert!(api.apportion("1,1", usize::MAX, "jefferson", 27).is_err());
        assert!(api.sat_solve("p cnf 1 1\n1 0\n", u64::MAX, 28).is_err());
        assert!(api.sat_count("p cnf 1 1\n1 0\n", 0, 100, 29).is_err());
        // Audit grew for every attempt above, bounded.
        assert!(api.audit().len() <= MAX_AUDIT_ENTRIES);
    }

    #[test]
    fn proof_hostile_lists_and_gating() {
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::read_only());
        // Typed-list parsing: empty entries, trailing
        // separators and non-finite spellings refuse rather
        // than silently changing the problem.
        for bad in [
            "1,,2", "1,2,", ",1,2", "inf,2", "NaN,2", "1e400,2", "", "  ", "1;2",
        ] {
            assert!(
                api.bin_packing(bad, 10.0, 1).is_err(),
                "bin_packing {bad:?}"
            );
            assert!(
                api.apportion(bad, 5, "jefferson", 2).is_err(),
                "apportion {bad:?}"
            );
        }
        assert!(api.bin_packing("6,6,6", 10.0, 3).is_ok());
        assert!(api.bin_packing("11", 10.0, 4).is_err());
        assert!(api.bin_packing("1,2", f64::INFINITY, 5).is_err());
        assert!(api.bin_packing("1,2", f64::NAN, 6).is_err());
        assert!(api.permutation_info("0,0,1", 7).is_err());
        assert!(api.permutation_info("0,1,5", 8).is_err());
        assert!(api.binary_knapsack("1,2", "3", 10, 9).is_err());
        assert!(api.kmeans("0,0;1", 2, 42, 10).is_err());
        assert!(api.nnls("1,2;3", "1,2", 11).is_err());
        assert!(api.pchip_eval("0,0,1", "0,1,2", 0.5, 12).is_err());
        assert!(api.pchip_eval("0,1", "0,1", 2.0, 13).is_err());
        assert!(api.regex_match("(", "x", false, 14).is_err());
        assert!(api.regex_match(&"a".repeat(5000), "x", false, 15).is_err());
        assert!(api.sat_solve("not dimacs", 100, 16).is_err());
        assert!(api.sha256_hex(&"x".repeat(1_000_001), 17).is_err());
        assert!(api.suffix_array(&"x".repeat(100_001), 18).is_err());
        assert!(api.polygon_triangulate("0,0;1,1;1,0;0,1", 19).is_err());
        // Oversized typed lists refuse before allocation-heavy
        // library work.
        let big_list = "1,".repeat(40_000);
        assert!(api.bin_packing(&big_list, 10.0, 20).is_err());
        assert!(api.kmeans(&big_list, 2, 42, 21).is_err());
        // Read gate covers the new verbs too.
        let mut denied = AgentApi::new(Calculator::new(), AgentPermissions::denied());
        assert!(denied.sat_solve("p cnf 1 1\n1 0\n", 100, 1).is_err());
        assert!(denied.kmeans("0,0;1,1", 2, 42, 2).is_err());
        assert!(denied.clenshaw_curtis("x", -1.0, 1.0, 16, 3).is_err());
        assert!(denied.special_function("airy_ai", 0.0, 4).is_err());
        assert!(denied.bin_packing("1,2", 10.0, 5).is_err());
        assert!(denied.sha256_hex("abc", 6).is_err());
        assert!(denied.pchip_eval("0,1", "0,1", 0.5, 7).is_err());
        assert!(denied.mohr_circle(1.0, 2.0, 3.0, 8).is_err());
        assert_eq!(denied.audit().len(), 8);
        assert!(denied.audit().iter().all(|e| !e.ok));
    }

    #[test]
    fn proof_seeded_agent_invariants() {
        let mut api = AgentApi::new(Calculator::new(), AgentPermissions::read_only());
        let mut rng = AgentLcg(0x1234567);
        // Apportionment always sums to the seat count.
        for case in 0..40 {
            let parties = 2 + rng.below(6) as usize;
            let votes: Vec<String> = (0..parties)
                .map(|_| (1 + rng.below(10_000)).to_string())
                .collect();
            let seats = rng.below(200) as usize;
            for method in [
                "jefferson",
                "webster",
                "huntington_hill",
                "adams",
                "hamilton",
            ] {
                let alloc = api
                    .apportion(&votes.join(","), seats, method, case)
                    .unwrap();
                assert_eq!(alloc.iter().sum::<usize>(), seats, "{method}");
                assert_eq!(alloc.len(), parties);
            }
        }
        // Bin packing places every item exactly once, within
        // capacity.
        for case in 0..40 {
            let n = 1 + rng.below(30) as usize;
            let sizes: Vec<f64> = (0..n)
                .map(|_| 0.05 + (rng.below(95) as f64) / 100.0)
                .collect();
            let text = sizes
                .iter()
                .map(|s| format!("{s}"))
                .collect::<Vec<_>>()
                .join(",");
            let (bins, exact) = api.bin_packing(&text, 1.0, case).unwrap();
            let mut seen: Vec<usize> = bins.iter().flatten().copied().collect();
            seen.sort_unstable();
            assert_eq!(seen, (0..n).collect::<Vec<_>>());
            for bin in &bins {
                let load: f64 = bin.iter().map(|i| sizes[*i]).sum();
                assert!(load <= 1.0 + 1e-12, "bin load {load}");
            }
            if let Some(opt) = exact {
                assert!(opt <= bins.len());
            }
        }
        // Permutation sign/order sanity on random shuffles.
        for case in 0..40 {
            let n = 2 + rng.below(8) as usize;
            let mut perm: Vec<usize> = (0..n).collect();
            for i in (1..n).rev() {
                let j = rng.below((i + 1) as u64) as usize;
                perm.swap(i, j);
            }
            let text = perm
                .iter()
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join(",");
            let (sign, order) = api.permutation_info(&text, case).unwrap();
            assert!(sign == 1 || sign == -1);
            assert!(order >= 1);
        }
        // Token-soup evaluate: Ok implies finite, audit stays
        // bounded no matter how many calls.
        const TOKENS: &[&str] = &[
            "1", "pi", "+", "-", "*", "^", "(", ")", "sin", "min", ",", "−", "√", "1e308", " ",
            "!", "%",
        ];
        for case in 0..600 {
            let len = 1 + rng.below(20) as usize;
            let mut expr = String::new();
            for _ in 0..len {
                expr.push_str(TOKENS[rng.below(TOKENS.len() as u64) as usize]);
            }
            if let Ok(v) = api.evaluate(&expr, AngleMode::Deg, case) {
                assert!(v.is_finite(), "{expr} -> {v}");
            }
        }
        assert!(api.audit().len() <= MAX_AUDIT_ENTRIES);
    }
}
