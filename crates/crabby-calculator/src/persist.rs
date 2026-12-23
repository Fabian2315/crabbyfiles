//! History-tape / memory / angle-mode / graph persistence: strict
//! line-oriented store with atomic save (write temp, then
//! rename), following the suite pattern. Pure std, no new
//! dependencies.
//!
//! Format (v1):
//! ```text
//! crabby-calculator 1
//! angle deg|rad
//! memory <f64>            (omitted when unset)
//! history <result f64> <expression...>
//! graph <visible 0|1> <expression...>   (up to 4, optional)
//! graph-selected <index>                (optional)
//! graph-range <f64>                     (optional)
//! ui-tab <0-5>                          (optional, additive)
//! ui-theme light|dark|glass             (optional, additive)
//! ui-lang en|es|fr|de                   (optional, additive)
//! ui-unit <cat> <from> <to> <value>     (optional, additive)
//! ui-prog <hex|dec|oct|bin> <8|16|32|64> <u64>  (optional)
//! ui-stats <percent-encoded dataset>    (optional, additive;
//!                                        bare `ui-stats` is a
//!                                        cleared, empty dataset)
//! ui-date <y-m-d> <y-m-d> <add-days>    (optional, additive)
//! ui-loan <principal> <rate%> <years>   (optional, additive)
//! ```
//! The `ui-*` records are additive within v1 like the graph
//! lines: stores without them load with GUI defaults. An
//! older build refuses a store carrying records it does not
//! know (wholesale, saving off) rather than clobbering them,
//! which is the safe direction and stated in the README.
//! Graph lines are additive within v1: older stores without
//! them load with the default single function, and the plain
//! history-only entry points accept and ignore them.
//! Expressions are the calculator's ASCII form (no newlines:
//! `sanitize` strips them), so they ride verbatim after the
//! result. Results are re-validated finite on load; a corrupt
//! line fails the whole load rather than silently dropping
//! entries, so the GUI can say the store is unreadable.
//!
//! Hardening invariants:
//! - Loads are size-capped ([`MAX_STORE_BYTES`]) before and
//!   during the file read, so a huge or growing file cannot
//!   exhaust memory; only the newest [`HISTORY_CAP`] history
//!   entries are retained while parsing.
//! - Singleton records (`angle`, `memory`, `graph-selected`,
//!   `graph-range`) may appear at most once and carry no
//!   trailing tokens: duplicates or junk are corruption, not
//!   last-one-wins.
//! - Serializing never writes a store the loader would refuse:
//!   history expressions are sanitized (a newline can never
//!   inject a record), non-finite results/memory and empty or
//!   overlong history expressions are skipped, history is
//!   capped to the newest entries, graph expressions are
//!   truncated to the loader cap, the graph selection is
//!   clamped to an existing slot, the graph range is clamped
//!   to the loader's range, an empty graph writes no
//!   graph records at all, and `ui-*` fields outside the
//!   loader's accepted ranges (tab/theme/lang/unit indices/
//!   prog/overlong stats/invalid calendar dates or
//!   add-days/loan bounds) are skipped rather than written.
//! - Compatibility is kept where it is unambiguous: a UTF-8
//!   BOM, CRLF line endings, blank lines, records in any
//!   order, and pre-graph stores all load. A future header
//!   version is refused with an explicit unsupported-version
//!   error instead of a generic bad-header one.

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::calc::{Calculator, HistoryEntry, HISTORY_CAP};
use crate::engine::AngleMode;
use crate::graph::{GraphFunction, GraphState, MAX_GRAPH_FUNCTIONS};

pub const HEADER: &str = "crabby-calculator 1";

/// Largest store accepted on load. A maximal legitimate store
/// (200 history entries with 500-byte expressions, memory,
/// angle, four graph functions) is about 108 KiB; the cap
/// leaves headroom for older stores carrying more than
/// [`HISTORY_CAP`] history lines (only the newest are kept)
/// while still bounding memory use on a corrupt file.
pub const MAX_STORE_BYTES: usize = 256 * 1024;

/// Longest history expression the store carries. Longer
/// expressions can be typed/pasted and evaluated, but are
/// skipped on save rather than written into a store the
/// loader would then refuse wholesale.
pub const MAX_HISTORY_EXPRESSION: usize = 500;

/// Longest graph expression the store carries (the Graphing
/// tab caps typing at the same length).
pub const MAX_GRAPH_EXPRESSION: usize = 120;

/// Graph range bounds the loader accepts; serializing clamps
/// into them (the Graphing tab's zoom does the same).
pub const MIN_GRAPH_RANGE: f64 = 1.0;
pub const MAX_GRAPH_RANGE: f64 = 1000.0;

/// Length `sanitize` would produce without its internal
/// truncation cap: every character maps to one ASCII byte
/// except the named constants/root, which expand. Used to
/// detect expansion past a record cap that truncation at
/// exactly the cap would otherwise hide.
fn sanitized_expanded_len(text: &str) -> usize {
    text.chars()
        .map(|c| match c {
            'π' => 2,
            'τ' | 'φ' => 3,
            '√' => 4,
            // Superscript run expands to `^` plus digits.
            '⁰' | '¹' | '²' | '³' | '⁴'..='⁹' | '⁻' => 2,
            _ => 1,
        })
        .sum()
}

/// A ui-unit record is only meaningful if the category
/// exists and both unit indices are inside it; `63 63 63`
/// is a forged record, not a selection.
fn valid_ui_unit(cat: usize, from: usize, to: usize) -> bool {
    crate::convert::CATEGORIES
        .get(cat)
        .is_some_and(|c| from < c.units.len() && to < c.units.len())
}

/// A ui-prog value must fit its word size.
fn valid_ui_prog(bits: u32, value: u64) -> bool {
    matches!(bits, 8 | 16 | 32 | 64) && (bits == 64 || value < (1u64 << bits))
}

/// Canonical integer spelling, exactly what the serializer's
/// `{}` formatting writes: no plus sign, no leading zeros
/// (`0` itself is fine). Rust's `parse` also accepts `+5`
/// and `05`; a store carrying those was not written by the
/// serializer and is refused like any other corruption,
/// matching the canonical percent-encoding rule. Float
/// records are not held to this: `memory 42` and
/// `ui-loan 100 5 10` are legitimate spellings.
fn canonical_unsigned_spelling(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text.len() == 1 || !text.starts_with('0'))
}

fn parse_canonical_unsigned<T: std::str::FromStr>(text: &str) -> Option<T> {
    canonical_unsigned_spelling(text)
        .then(|| text.parse().ok())
        .flatten()
}

/// Signed variant for add-days: `-3` and `0` are canonical,
/// `+3`, `05` and `-0` are not spellings the serializer
/// ever writes.
fn parse_canonical_signed<T: std::str::FromStr>(text: &str) -> Option<T> {
    let digits = text.strip_prefix('-').unwrap_or(text);
    if !canonical_unsigned_spelling(digits) || digits == "0" && text.starts_with('-') {
        return None;
    }
    text.parse().ok()
}

fn angle_key(mode: AngleMode) -> &'static str {
    match mode {
        AngleMode::Deg => "deg",
        AngleMode::Rad => "rad",
    }
}

/// GUI session state persisted alongside history/memory/graph:
/// active tab, theme, language, and each tab's inputs, so a
/// restart returns to the surface the user left. All fields
/// optional on load (absent = GUI default).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct UiState {
    pub tab: Option<usize>,
    pub theme: Option<String>,
    pub lang: Option<String>,
    pub unit: Option<(usize, usize, usize, String)>,
    pub prog: Option<(String, u32, u64)>,
    pub stats: Option<String>,
    pub date: Option<((i32, u32, u32), (i32, u32, u32), i64)>,
    pub loan: Option<(f64, f64, u32)>,
}

/// Percent-encode free text for a single-token record: bytes
/// outside `[A-Za-z0-9._+-]` become `%XX`. Decoding is strict:
/// a bare or malformed `%` is corruption.
fn encode_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn decode_text(text: &str) -> Option<String> {
    // Canonical form only, exactly what `encode_text` writes:
    // raw bytes from `[A-Za-z0-9._+-]`, everything else as
    // uppercase `%XX`. Spellings the serializer never produces
    // (`%41` for `A`, lowercase `%2f`, raw non-ASCII) are a
    // forged/corrupt record, not something to repair.
    let raw_ok = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-');
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = text.get(i + 1..i + 3)?;
            // Strictly two uppercase hex digits:
            // `from_str_radix` alone would also accept a
            // leading `+` (e.g. `%+1`) and lowercase.
            if !hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
            {
                return None;
            }
            let byte = u8::from_str_radix(hex, 16).ok()?;
            if raw_ok(byte) {
                return None;
            }
            out.push(byte);
            i += 3;
        } else if raw_ok(bytes[i]) {
            out.push(bytes[i]);
            i += 1;
        } else {
            return None;
        }
    }
    String::from_utf8(out).ok()
}

/// A GUI date the loader accepts: Gregorian CE, real calendar
/// day (leap years included). Shared by serializer (skip
/// anything else, never write an unloadable store) and loader
/// (refuse corrupt dates wholesale, e.g. Feb 31).
fn valid_ui_date((y, m, d): (i32, u32, u32)) -> bool {
    if !(1..=9999).contains(&y) || !(1..=12).contains(&m) || d == 0 {
        return false;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = match m {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    d <= days
}

/// Per-OS default store location, suite pattern: absolute
/// `XDG_CONFIG_HOME`, else Windows `APPDATA`, else macOS
/// `~/Library/Application Support`, else `~/.config`.
/// Relative or empty roots are refused (never write relative
/// to an unknown cwd). Pure over the lookup for tests.
pub fn default_store_path(get: impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let absolute = |v: Option<String>| {
        v.filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    if let Some(xdg) = absolute(get("XDG_CONFIG_HOME")) {
        return Some(xdg.join("crabby-calculator").join("store.txt"));
    }
    if cfg!(windows) {
        if let Some(appdata) = absolute(get("APPDATA")) {
            return Some(appdata.join("CrabbyCalculator").join("store.txt"));
        }
    }
    let home = absolute(get("HOME"))?;
    if cfg!(target_os = "macos") {
        Some(
            home.join("Library")
                .join("Application Support")
                .join("CrabbyCalculator")
                .join("store.txt"),
        )
    } else {
        Some(
            home.join(".config")
                .join("crabby-calculator")
                .join("store.txt"),
        )
    }
}

/// Store selection: explicit flag wins, then
/// `CRABBY_CALCULATOR_STORE` (`off` disables), then the
/// per-OS default. Demo/render never reach here (caller
/// passes no store), so QA never touches the real file.
pub fn resolve_store(
    flag: Option<PathBuf>,
    env_value: Option<String>,
    get: impl Fn(&str) -> Option<String>,
) -> Option<PathBuf> {
    if let Some(path) = flag {
        return Some(path);
    }
    match env_value {
        Some(v) if v.trim().eq_ignore_ascii_case("off") => None,
        Some(v) if !v.trim().is_empty() => Some(PathBuf::from(v)),
        _ => default_store_path(get),
    }
}

pub fn serialize(calc: &Calculator) -> String {
    serialize_with_graph(calc, None)
}

pub fn serialize_with_graph(calc: &Calculator, graph: Option<&GraphState>) -> String {
    serialize_full(calc, graph, None)
}

pub fn serialize_full(
    calc: &Calculator,
    graph: Option<&GraphState>,
    ui: Option<&UiState>,
) -> String {
    let mut out = String::from(HEADER);
    out.push('\n');
    out.push_str(&format!("angle {}\n", angle_key(calc.angle)));
    if let Some(memory) = calc.memory() {
        if memory.is_finite() {
            out.push_str(&format!("memory {memory:?}\n"));
        }
    }
    // Only entries the loader accepts, newest HISTORY_CAP of
    // them. Sanitizing here (not just on load) means a
    // programmatically-built history entry containing a
    // newline cannot inject extra records into the store.
    // Skip overlong expressions before sanitizing:
    // sanitize truncates at the cap, so filtering after it
    // never skipped anything — a 600-char expression was
    // written truncated (ending mid-operator) paired with
    // its result, contradicting the documented skip.
    // Walk newest-first and stop at HISTORY_CAP valid
    // entries so a forged huge history does not allocate
    // a sanitized string per entry to write 200 lines.
    let mut entries: Vec<(f64, String)> = Vec::new();
    for entry in calc.history.iter().rev() {
        if entries.len() >= HISTORY_CAP {
            break;
        }
        if !entry.result.is_finite()
            || sanitized_expanded_len(&entry.expression) > MAX_HISTORY_EXPRESSION
        {
            continue;
        }
        let expr = crate::calc::sanitize(&entry.expression);
        // '#' is sanitize's refusal marker for an unknown
        // glyph: not an expression the loader accepts.
        if expr.is_empty() || expr.len() > MAX_HISTORY_EXPRESSION || expr.contains('#') {
            continue;
        }
        entries.push((entry.result, expr));
    }
    entries.reverse();
    for (result, expression) in entries {
        out.push_str(&format!("history {result:?} {expression}\n"));
    }
    if let Some(graph) = graph {
        // Skip overlong functions whole, like history: a
        // truncated graph function is a different function.
        let functions: Vec<(usize, &GraphFunction, String)> = graph
            .functions
            .iter()
            // Bounded scan: later valid functions fill the
            // cap when earlier ones are skipped whole.
            .take(MAX_GRAPH_FUNCTIONS * 16)
            .enumerate()
            .filter_map(|(i, f)| {
                if sanitized_expanded_len(&f.expr) > MAX_GRAPH_EXPRESSION {
                    return None;
                }
                let expr = crate::calc::sanitize(&f.expr);
                (expr.len() <= MAX_GRAPH_EXPRESSION && !expr.contains('#')).then_some((i, f, expr))
            })
            .take(MAX_GRAPH_FUNCTIONS)
            .collect();
        // An empty graph writes no graph records: a bare
        // graph-selected/graph-range is (rightly) refused by
        // the loader as orphaned.
        if !functions.is_empty() {
            for (_, f, expr) in &functions {
                out.push_str(&format!(
                    "graph {} {}\n",
                    if f.visible { 1 } else { 0 },
                    expr
                ));
            }
            // Remap the selection onto the kept functions:
            // its own position if kept, else the next kept
            // function (or the last).
            let selected = functions
                .iter()
                .position(|(i, _, _)| *i == graph.selected)
                .unwrap_or_else(|| {
                    functions
                        .iter()
                        .filter(|(i, _, _)| *i < graph.selected)
                        .count()
                        .min(functions.len() - 1)
                });
            out.push_str(&format!("graph-selected {selected}\n"));
            if graph.range.is_finite() {
                let range = graph.range.clamp(MIN_GRAPH_RANGE, MAX_GRAPH_RANGE);
                out.push_str(&format!("graph-range {range:?}\n"));
            }
        }
    }
    if let Some(ui) = ui {
        if let Some(tab) = ui.tab.filter(|t| *t < 6) {
            out.push_str(&format!("ui-tab {tab}\n"));
        }
        if let Some(theme) = ui
            .theme
            .as_deref()
            .filter(|t| matches!(*t, "light" | "dark" | "glass"))
        {
            out.push_str(&format!("ui-theme {theme}\n"));
        }
        if let Some(lang) = ui
            .lang
            .as_deref()
            .filter(|l| matches!(*l, "en" | "es" | "fr" | "de"))
        {
            out.push_str(&format!("ui-lang {lang}\n"));
        }
        if let Some((cat, from, to, value)) = &ui.unit {
            if valid_ui_unit(*cat, *from, *to) && value.len() <= 32 && !value.is_empty() {
                out.push_str(&format!(
                    "ui-unit {cat} {from} {to} {}\n",
                    encode_text(value)
                ));
            }
        }
        if let Some((base, bits, value)) = &ui.prog {
            if matches!(base.as_str(), "hex" | "dec" | "oct" | "bin")
                && valid_ui_prog(*bits, *value)
            {
                out.push_str(&format!("ui-prog {base} {bits} {value}\n"));
            }
        }
        if let Some(stats) = &ui.stats {
            if stats.len() <= 400 {
                // A cleared dataset is real state, distinct
                // from an absent record (GUI default): it
                // writes as a bare `ui-stats` line, which the
                // loader reads back as `Some("")`. Skipping
                // it resurrected the default dataset on
                // restart.
                if stats.is_empty() {
                    out.push_str("ui-stats\n");
                } else {
                    out.push_str(&format!("ui-stats {}\n", encode_text(stats)));
                }
            }
        }
        if let Some(((ay, am, ad), (by, bm, bd), add)) = &ui.date {
            if valid_ui_date((*ay, *am, *ad))
                && valid_ui_date((*by, *bm, *bd))
                // unsigned_abs: i64::MIN.abs() panics/wraps.
                && add.unsigned_abs() <= 3_650_000
            {
                out.push_str(&format!(
                    "ui-date {ay}-{am:02}-{ad:02} {by}-{bm:02}-{bd:02} {add}\n"
                ));
            }
        }
        if let Some((principal, rate, years)) = &ui.loan {
            if principal.is_finite()
                && *principal >= 0.0
                && rate.is_finite()
                && (0.0..=1000.0).contains(rate)
                && *years <= 200
            {
                out.push_str(&format!("ui-loan {principal:?} {rate:?} {years}\n"));
            }
        }
    }
    out
}

/// Apply a store file to `calc` (history, memory, angle).
/// Graph lines, if present, are validated and ignored; use
/// [`deserialize_with_graph_into`] to restore them. The
/// current expression is session state and untouched.
pub fn deserialize_into(calc: &mut Calculator, text: &str) -> Result<(), String> {
    let mut graph = GraphState::new();
    deserialize_with_graph_into(calc, &mut graph, text)
}

/// Like [`deserialize_into`], also restoring the graphing
/// functions / selection / range when the store carries them
/// (stores without graph lines leave `graph` untouched).
/// A store without an `angle` record keeps the calculator's
/// current angle; a store without `memory` clears it (unset
/// is how an absent memory register is represented).
/// On any error, `calc` and `graph` are left untouched.
pub fn deserialize_with_graph_into(
    calc: &mut Calculator,
    graph: &mut GraphState,
    text: &str,
) -> Result<(), String> {
    let mut ui = UiState::default();
    deserialize_full_into(calc, graph, &mut ui, text)
}

/// Like [`deserialize_with_graph_into`], also restoring GUI
/// session state into `ui` (reset to defaults first, so absent
/// records mean GUI defaults). On error nothing is mutated.
pub fn deserialize_full_into(
    calc: &mut Calculator,
    graph: &mut GraphState,
    ui: &mut UiState,
    text: &str,
) -> Result<(), String> {
    if text.len() > MAX_STORE_BYTES {
        return Err(format!(
            "crabby-calculator store too large ({} bytes, limit {MAX_STORE_BYTES})",
            text.len()
        ));
    }
    // A store re-saved by a text editor may carry a BOM.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = text.lines();
    match lines.next() {
        Some(h) if h.trim() == HEADER => {}
        Some(h) if h.trim().starts_with("crabby-calculator ") => {
            // Echo only a bounded prefix: the first line can
            // be up to the whole 256 KiB store cap.
            let shown: String = h.trim().chars().take(64).collect();
            return Err(format!(
                "unsupported crabby-calculator store version {shown:?} (expected {HEADER:?})"
            ));
        }
        _ => return Err("not a crabby-calculator store file (bad header)".into()),
    }
    let mut history: Vec<HistoryEntry> = Vec::new();
    let mut memory: Option<f64> = None;
    let mut angle: Option<AngleMode> = None;
    let mut functions: Vec<GraphFunction> = Vec::new();
    let mut graph_selected: Option<usize> = None;
    let mut graph_range: Option<f64> = None;
    let mut parsed_ui = UiState::default();
    for (n, line) in lines.enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let bad = |what: &str| format!("line {}: bad {what}", n + 2);
        let mut parts = line.splitn(3, ' ');
        match parts.next() {
            Some("angle") => {
                if angle.is_some() {
                    return Err(bad("duplicate angle record"));
                }
                angle = Some(match parts.next() {
                    Some("deg") => AngleMode::Deg,
                    Some("rad") => AngleMode::Rad,
                    _ => return Err(bad("angle mode")),
                });
                if parts.next().is_some() {
                    return Err(bad("angle record (trailing data)"));
                }
            }
            Some("memory") => {
                if memory.is_some() {
                    return Err(bad("duplicate memory record"));
                }
                let value: f64 = parts
                    .next()
                    .and_then(|v| v.parse().ok())
                    .filter(|v: &f64| v.is_finite())
                    .ok_or_else(|| bad("memory value"))?;
                if parts.next().is_some() {
                    return Err(bad("memory record (trailing data)"));
                }
                memory = Some(value);
            }
            Some("history") => {
                let result: f64 = parts
                    .next()
                    .and_then(|v| v.parse().ok())
                    .filter(|v: &f64| v.is_finite())
                    .ok_or_else(|| bad("history result"))?;
                let expression = parts.next().ok_or_else(|| bad("history expression"))?;
                if expression.is_empty() || expression.len() > MAX_HISTORY_EXPRESSION {
                    return Err(bad("history expression"));
                }
                let expanded_len = sanitized_expanded_len(expression);
                let expression = crate::calc::sanitize(expression);
                if expression.is_empty()
                    || expression.len() > MAX_HISTORY_EXPRESSION
                    || expanded_len > MAX_HISTORY_EXPRESSION
                    || expression.contains('#')
                {
                    // Nothing the engine understands survived
                    // sanitizing, or sanitize expansion
                    // (tau -> "tau") pushed it past the cap
                    // the raw byte length was checked against
                    // (sanitize truncates at the same cap, so
                    // the expanded length must be checked
                    // separately); keeping it would write back
                    // as an unloadable or silently truncated
                    // record.
                    return Err(bad("history expression"));
                }
                history.push(HistoryEntry { expression, result });
                // Bound retained entries while parsing: an old
                // store may carry more than the cap, but only
                // the newest HISTORY_CAP survive the load.
                if history.len() > 2 * HISTORY_CAP {
                    history.drain(..HISTORY_CAP);
                }
            }
            Some("graph") => {
                let visible = match parts.next() {
                    Some("1") => true,
                    Some("0") => false,
                    _ => return Err(bad("graph visibility")),
                };
                let expression = parts.next().unwrap_or("");
                if expression.len() > MAX_GRAPH_EXPRESSION || functions.len() >= MAX_GRAPH_FUNCTIONS
                {
                    return Err(bad("graph function"));
                }
                // Sanitize can expand (tau -> "tau") past the
                // cap the raw length was checked against;
                // re-serializing would silently truncate the
                // function, so refuse instead.
                let expression = crate::calc::sanitize(expression);
                if expression.len() > MAX_GRAPH_EXPRESSION || expression.contains('#') {
                    return Err(bad("graph function"));
                }
                functions.push(GraphFunction {
                    expr: expression,
                    visible,
                });
            }
            Some("graph-selected") => {
                if graph_selected.is_some() {
                    return Err(bad("duplicate graph-selected record"));
                }
                graph_selected = Some(
                    parts
                        .next()
                        .and_then(parse_canonical_unsigned)
                        .ok_or_else(|| bad("graph selection"))?,
                );
                if parts.next().is_some() {
                    return Err(bad("graph-selected record (trailing data)"));
                }
            }
            Some("graph-range") => {
                if graph_range.is_some() {
                    return Err(bad("duplicate graph-range record"));
                }
                graph_range = Some(
                    parts
                        .next()
                        .and_then(|v| v.parse::<f64>().ok())
                        .filter(|v| v.is_finite() && *v >= MIN_GRAPH_RANGE && *v <= MAX_GRAPH_RANGE)
                        .ok_or_else(|| bad("graph range"))?,
                );
                if parts.next().is_some() {
                    return Err(bad("graph-range record (trailing data)"));
                }
            }
            Some("ui-tab") => {
                if parsed_ui.tab.is_some() {
                    return Err(bad("duplicate ui-tab record"));
                }
                let tab: usize = parts
                    .next()
                    .and_then(parse_canonical_unsigned)
                    .filter(|t| *t < 6)
                    .ok_or_else(|| bad("ui-tab"))?;
                if parts.next().is_some() {
                    return Err(bad("ui-tab record (trailing data)"));
                }
                parsed_ui.tab = Some(tab);
            }
            Some("ui-theme") => {
                if parsed_ui.theme.is_some() {
                    return Err(bad("duplicate ui-theme record"));
                }
                let theme = parts.next().ok_or_else(|| bad("ui-theme"))?;
                if !matches!(theme, "light" | "dark" | "glass") || parts.next().is_some() {
                    return Err(bad("ui-theme"));
                }
                parsed_ui.theme = Some(theme.to_string());
            }
            Some("ui-lang") => {
                if parsed_ui.lang.is_some() {
                    return Err(bad("duplicate ui-lang record"));
                }
                let lang = parts.next().ok_or_else(|| bad("ui-lang"))?;
                if !matches!(lang, "en" | "es" | "fr" | "de") || parts.next().is_some() {
                    return Err(bad("ui-lang"));
                }
                parsed_ui.lang = Some(lang.to_string());
            }
            Some("ui-unit") => {
                if parsed_ui.unit.is_some() {
                    return Err(bad("duplicate ui-unit record"));
                }
                let rest = parts.next().ok_or_else(|| bad("ui-unit"))?;
                let tail = parts.next().ok_or_else(|| bad("ui-unit"))?;
                let fields: Vec<&str> = std::iter::once(rest).chain(tail.split(' ')).collect();
                if fields.len() != 4 {
                    return Err(bad("ui-unit"));
                }
                let num = |i: usize| parse_canonical_unsigned::<usize>(fields[i]);
                let (cat, from, to) = match (num(0), num(1), num(2)) {
                    (Some(a), Some(b), Some(c)) if valid_ui_unit(a, b, c) => (a, b, c),
                    _ => return Err(bad("ui-unit")),
                };
                let value = decode_text(fields[3])
                    .filter(|v| !v.is_empty() && v.len() <= 32)
                    .ok_or_else(|| bad("ui-unit value"))?;
                parsed_ui.unit = Some((cat, from, to, value));
            }
            Some("ui-prog") => {
                if parsed_ui.prog.is_some() {
                    return Err(bad("duplicate ui-prog record"));
                }
                let base = parts.next().ok_or_else(|| bad("ui-prog"))?;
                let tail = parts.next().ok_or_else(|| bad("ui-prog"))?;
                let mut it = tail.split(' ');
                let bits: u32 = it
                    .next()
                    .and_then(parse_canonical_unsigned)
                    .filter(|b| matches!(b, 8 | 16 | 32 | 64))
                    .ok_or_else(|| bad("ui-prog word size"))?;
                let value: u64 = it
                    .next()
                    .and_then(parse_canonical_unsigned)
                    .filter(|v| valid_ui_prog(bits, *v))
                    .ok_or_else(|| bad("ui-prog value"))?;
                if !matches!(base, "hex" | "dec" | "oct" | "bin") || it.next().is_some() {
                    return Err(bad("ui-prog"));
                }
                parsed_ui.prog = Some((base.to_string(), bits, value));
            }
            Some("ui-stats") => {
                if parsed_ui.stats.is_some() {
                    return Err(bad("duplicate ui-stats record"));
                }
                // Bare `ui-stats` is the cleared dataset the
                // serializer writes for `Some("")`; an absent
                // record stays `None` (GUI default).
                let Some(encoded) = parts.next() else {
                    parsed_ui.stats = Some(String::new());
                    continue;
                };
                if parts.next().is_some() {
                    return Err(bad("ui-stats record (trailing data)"));
                }
                parsed_ui.stats = Some(
                    decode_text(encoded)
                        .filter(|v| v.len() <= 400)
                        .ok_or_else(|| bad("ui-stats value"))?,
                );
            }
            Some("ui-date") => {
                if parsed_ui.date.is_some() {
                    return Err(bad("duplicate ui-date record"));
                }
                let a = parts.next().ok_or_else(|| bad("ui-date"))?;
                let tail = parts.next().ok_or_else(|| bad("ui-date"))?;
                let mut it = tail.split(' ');
                let b = it.next().ok_or_else(|| bad("ui-date"))?;
                let add: i64 = it
                    .next()
                    .and_then(parse_canonical_signed)
                    // unsigned_abs: i64::MIN.abs() panics/wraps.
                    .filter(|d: &i64| d.unsigned_abs() <= 3_650_000)
                    .ok_or_else(|| bad("ui-date add-days"))?;
                if it.next().is_some() {
                    return Err(bad("ui-date record (trailing data)"));
                }
                let parse_date = |t: &str| -> Option<(i32, u32, u32)> {
                    let mut p = t.split('-');
                    // Negative years would split into an empty
                    // first field and fail here, as intended:
                    // the GUI only holds Gregorian CE dates.
                    // Spellings are the serializer's exactly:
                    // a canonical year (`2026`, `999`) and
                    // zero-padded two-digit month/day, so
                    // `2026-1-5` and `+2026-01-05` refuse.
                    let y: i32 = parse_canonical_unsigned(p.next()?)?;
                    let month = p.next()?;
                    let day = p.next()?;
                    let two_digits = |v: &str| {
                        (v.len() == 2 && v.bytes().all(|b| b.is_ascii_digit()))
                            .then(|| v.parse::<u32>().ok())
                            .flatten()
                    };
                    let m: u32 = two_digits(month)?;
                    let d: u32 = two_digits(day)?;
                    if p.next().is_some() || !valid_ui_date((y, m, d)) {
                        return None;
                    }
                    Some((y, m, d))
                };
                parsed_ui.date = Some((
                    parse_date(a).ok_or_else(|| bad("ui-date"))?,
                    parse_date(b).ok_or_else(|| bad("ui-date"))?,
                    add,
                ));
            }
            Some("ui-loan") => {
                if parsed_ui.loan.is_some() {
                    return Err(bad("duplicate ui-loan record"));
                }
                let principal: f64 = parts
                    .next()
                    .and_then(|v| v.parse().ok())
                    .filter(|v: &f64| v.is_finite() && *v >= 0.0)
                    .ok_or_else(|| bad("ui-loan principal"))?;
                let tail = parts.next().ok_or_else(|| bad("ui-loan"))?;
                let mut it = tail.split(' ');
                let rate: f64 = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .filter(|v: &f64| v.is_finite() && (0.0..=1000.0).contains(v))
                    .ok_or_else(|| bad("ui-loan rate"))?;
                let years: u32 = it
                    .next()
                    .and_then(parse_canonical_unsigned)
                    .filter(|y| *y <= 200)
                    .ok_or_else(|| bad("ui-loan years"))?;
                if it.next().is_some() {
                    return Err(bad("ui-loan record (trailing data)"));
                }
                parsed_ui.loan = Some((principal, rate, years));
            }
            _ => return Err(bad("record")),
        }
    }
    if history.len() > HISTORY_CAP {
        history.drain(..history.len() - HISTORY_CAP);
    }
    if !functions.is_empty() {
        let selected = graph_selected.unwrap_or(0);
        if selected >= functions.len() {
            return Err("graph selection out of range".into());
        }
        graph.functions = functions;
        graph.selected = selected;
        if let Some(range) = graph_range {
            graph.range = range;
        }
    } else if graph_selected.is_some() || graph_range.is_some() {
        return Err("graph selection/range without graph functions".into());
    }
    *ui = parsed_ui;
    calc.history = history;
    calc.set_memory(memory);
    if let Some(angle) = angle {
        calc.angle = angle;
    }
    Ok(())
}

pub fn save(calc: &Calculator, path: &Path) -> Result<(), String> {
    save_with_graph(calc, None, path)
}

pub fn save_with_graph(
    calc: &Calculator,
    graph: Option<&GraphState>,
    path: &Path,
) -> Result<(), String> {
    save_full(calc, graph, None, path)
}

pub fn save_full(
    calc: &Calculator,
    graph: Option<&GraphState>,
    ui: Option<&UiState>,
    path: &Path,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
    }
    // Unique create_new temp beside the target: a predictable
    // temp name would let a pre-planted symlink redirect the
    // write (history/memory) onto another file. create_new
    // refuses any existing path, symlink included; 0600 from
    // creation on Unix. Bounded retries on collision.
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    let stem = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "calc.store".into());
    let mut last_err = String::new();
    for attempt in 0..16u32 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_name = format!(".{stem}.tmp-{}-{nanos}-{attempt}", std::process::id());
        let tmp = match parent {
            Some(dir) => dir.join(tmp_name),
            None => PathBuf::from(tmp_name),
        };
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = match options.open(&tmp) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = format!("cannot create {}: {e}", tmp.display());
                continue;
            }
            Err(e) => return Err(format!("cannot write {}: {e}", tmp.display())),
        };
        use std::io::Write;
        let written = file
            .write_all(serialize_full(calc, graph, ui).as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);
        if let Err(e) = written {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("cannot write {}: {e}", tmp.display()));
        }
        return std::fs::rename(&tmp, path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("cannot rename to {}: {e}", path.display())
        });
    }
    Err(format!(
        "cannot create a unique temp file beside {}: {last_err}",
        path.display()
    ))
}

pub fn load_into(calc: &mut Calculator, path: &Path) -> Result<(), String> {
    let mut graph = GraphState::new();
    load_with_graph_into(calc, &mut graph, path)
}

pub fn load_with_graph_into(
    calc: &mut Calculator,
    graph: &mut GraphState,
    path: &Path,
) -> Result<(), String> {
    let mut ui = UiState::default();
    load_full_into(calc, graph, &mut ui, path)
}

pub fn load_full_into(
    calc: &mut Calculator,
    graph: &mut GraphState,
    ui: &mut UiState,
    path: &Path,
) -> Result<(), String> {
    // Refuse non-regular files (FIFO/device/dir) BEFORE
    // opening: opening a FIFO for read blocks until a writer
    // appears, which would hang the GUI. fs::metadata follows
    // symlinks, so a symlinked regular store still loads.
    match std::fs::metadata(path) {
        Ok(m) if m.is_file() => {}
        Ok(_) => {
            return Err(format!(
                "crabby-calculator store {} is not a regular file",
                path.display()
            ))
        }
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    }
    let file =
        std::fs::File::open(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    // Read at most one byte past the cap: an oversized (or
    // still-growing) file is refused without ever being held
    // in memory whole.
    let mut bytes = Vec::new();
    file.take(MAX_STORE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if bytes.len() > MAX_STORE_BYTES {
        return Err(format!(
            "crabby-calculator store {} too large (limit {MAX_STORE_BYTES} bytes)",
            path.display()
        ));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        format!(
            "crabby-calculator store {} is not valid UTF-8",
            path.display()
        )
    })?;
    deserialize_full_into(calc, graph, ui, &text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calc::Key;

    #[test]
    fn roundtrip_history_memory_angle() {
        let mut calc = Calculator::new();
        calc.set_expression("48*15+120");
        calc.press(Key::Equals);
        calc.set_expression("sqrt(2)*1000");
        calc.press(Key::Equals);
        calc.set_memory(Some(42.5));
        calc.angle = AngleMode::Rad;
        let text = serialize(&calc);
        let mut back = Calculator::new();
        deserialize_into(&mut back, &text).unwrap();
        assert_eq!(back.history.len(), 2);
        assert_eq!(back.history[0].expression, "48*15+120");
        assert_eq!(back.history[0].result, 840.0);
        assert_eq!(back.memory(), Some(42.5));
        assert_eq!(back.angle, AngleMode::Rad);
    }

    #[test]
    fn corrupt_store_is_refused_wholesale() {
        let mut calc = Calculator::demo();
        let before = calc.history.len();
        assert!(deserialize_into(&mut calc, "nope").is_err());
        assert!(
            deserialize_into(&mut calc, "crabby-calculator 1\nhistory notanumber 1+1\n").is_err()
        );
        assert!(deserialize_into(&mut calc, "crabby-calculator 1\nmemory inf\n").is_err());
        // Failed loads leave the calculator untouched.
        assert_eq!(calc.history.len(), before);
    }

    #[test]
    fn history_is_capped_on_load() {
        let mut text = String::from("crabby-calculator 1\n");
        for i in 0..(HISTORY_CAP + 25) {
            text.push_str(&format!("history {i}.0 {i}+0\n"));
        }
        let mut calc = Calculator::new();
        deserialize_into(&mut calc, &text).unwrap();
        assert_eq!(calc.history.len(), HISTORY_CAP);
        assert_eq!(calc.history[0].result, 25.0);
        // Far past the cap (bounded retention while parsing):
        // still exactly the newest entries, in order.
        let mut text = String::from("crabby-calculator 1\n");
        for i in 0..1000 {
            text.push_str(&format!("history {i}.0 {i}+0\n"));
        }
        deserialize_into(&mut calc, &text).unwrap();
        assert_eq!(calc.history.len(), HISTORY_CAP);
        assert_eq!(calc.history[0].result, 800.0);
        assert_eq!(calc.history[HISTORY_CAP - 1].result, 999.0);
    }

    #[test]
    fn graph_functions_roundtrip_and_old_stores_still_load() {
        let calc = Calculator::new();
        let mut graph = GraphState::demo();
        graph.selected = 2;
        graph.range = 6.5;
        let text = serialize_with_graph(&calc, Some(&graph));
        let mut back_calc = Calculator::new();
        let mut back = GraphState::new();
        deserialize_with_graph_into(&mut back_calc, &mut back, &text).unwrap();
        assert_eq!(back, graph);
        // History-only entry point accepts graph lines.
        deserialize_into(&mut back_calc, &text).unwrap();
        // Old store without graph lines leaves graph untouched.
        let old = serialize(&calc);
        let mut untouched = GraphState::demo();
        deserialize_with_graph_into(&mut back_calc, &mut untouched, &old).unwrap();
        assert_eq!(untouched, GraphState::demo());
        // Corrupt graph records fail wholesale, state untouched.
        let before = back.clone();
        for bad in [
            "crabby-calculator 1\ngraph 2 x\n",
            "crabby-calculator 1\ngraph 1 x\ngraph-selected 4\n",
            "crabby-calculator 1\ngraph-range 10\n",
            "crabby-calculator 1\ngraph 1 x\ngraph-range inf\n",
        ] {
            assert!(
                deserialize_with_graph_into(&mut back_calc, &mut back, bad).is_err(),
                "{bad}"
            );
            assert_eq!(back, before);
        }
        // Five functions exceed the cap and are refused.
        let five = format!("crabby-calculator 1\n{}", "graph 1 x\n".repeat(5));
        assert!(deserialize_with_graph_into(&mut back_calc, &mut back, &five).is_err());
    }

    #[test]
    fn serialize_never_writes_an_unloadable_store() {
        let mut calc = Calculator::new();
        calc.set_memory(Some(f64::INFINITY));
        // Entries the loader would refuse, plus an injection
        // attempt, plus more than the cap of valid entries.
        calc.history.push(HistoryEntry {
            expression: "1+1".into(),
            result: f64::NAN,
        });
        calc.history.push(HistoryEntry {
            expression: String::new(),
            result: 1.0,
        });
        calc.history.push(HistoryEntry {
            expression: "1+1\nmemory 999".into(),
            result: 2.0,
        });
        calc.history.push(HistoryEntry {
            expression: "1+".repeat(300),
            result: 3.0,
        });
        for i in 0..(HISTORY_CAP + 10) {
            calc.history.push(HistoryEntry {
                expression: format!("{i}+0"),
                result: i as f64,
            });
        }
        let mut graph = GraphState {
            functions: (0..6)
                .map(|i| GraphFunction::new(format!("x+{i}")))
                .collect(),
            selected: 99,
            range: 0.25,
        };
        graph.functions[0].expr = "x+".repeat(100);
        let text = serialize_with_graph(&calc, Some(&graph));
        assert!(
            !text.lines().any(|l| l == "memory 999"),
            "newline injection must not become a record:\n{text}"
        );
        let mut back_calc = Calculator::new();
        back_calc.set_memory(Some(1.0));
        let mut back = GraphState::new();
        deserialize_with_graph_into(&mut back_calc, &mut back, &text).unwrap();
        // Non-finite memory was omitted, so the register clears.
        assert_eq!(back_calc.memory(), None);
        assert_eq!(back_calc.history.len(), HISTORY_CAP);
        assert_eq!(back_calc.history[HISTORY_CAP - 1].result, 209.0);
        assert_eq!(back.functions.len(), MAX_GRAPH_FUNCTIONS);
        assert_eq!(back.selected, MAX_GRAPH_FUNCTIONS - 1);
        // Overlong first function skipped whole, not
        // truncated; later valid functions fill the cap.
        assert_eq!(back.functions[0].expr, "x+1");
        assert_eq!(back.range, MIN_GRAPH_RANGE);
        // Range above the cap clamps down; non-finite omits.
        for (range, expected) in [(5000.0, Some(MAX_GRAPH_RANGE)), (f64::NAN, None)] {
            graph.range = range;
            let text = serialize_with_graph(&calc, Some(&graph));
            let mut back = GraphState::new();
            back.range = 7.0;
            deserialize_with_graph_into(&mut back_calc, &mut back, &text).unwrap();
            assert_eq!(back.range, expected.unwrap_or(7.0), "range {range}");
        }
        // An empty graph writes no orphaned graph records and
        // leaves the loaded graph untouched.
        let empty = GraphState {
            functions: Vec::new(),
            selected: 0,
            range: 10.0,
        };
        let text = serialize_with_graph(&calc, Some(&empty));
        assert!(!text.contains("graph"), "{text}");
        let mut untouched = GraphState::demo();
        deserialize_with_graph_into(&mut back_calc, &mut untouched, &text).unwrap();
        assert_eq!(untouched, GraphState::demo());
    }

    #[test]
    fn duplicate_and_trailing_records_are_refused_wholesale() {
        let mut calc = Calculator::demo();
        calc.set_memory(Some(42.0));
        let mut graph = GraphState::demo();
        let before_history = calc.history.len();
        let before_graph = graph.clone();
        for bad in [
            "crabby-calculator 1\nangle deg\nangle rad\n",
            "crabby-calculator 1\nmemory 1\nmemory 2\n",
            "crabby-calculator 1\ngraph 1 x\ngraph-selected 0\ngraph-selected 0\n",
            "crabby-calculator 1\ngraph 1 x\ngraph-range 10\ngraph-range 20\n",
            "crabby-calculator 1\nangle deg extra\n",
            "crabby-calculator 1\nmemory 1 2\n",
            "crabby-calculator 1\ngraph 1 x\ngraph-selected 0 junk\n",
            "crabby-calculator 1\ngraph 1 x\ngraph-range 10 junk\n",
        ] {
            assert!(
                deserialize_with_graph_into(&mut calc, &mut graph, bad).is_err(),
                "{bad}"
            );
            assert_eq!(calc.history.len(), before_history, "{bad}");
            assert_eq!(calc.memory(), Some(42.0), "{bad}");
            assert_eq!(graph, before_graph, "{bad}");
        }
    }

    #[test]
    fn numeric_and_length_strictness() {
        let mut calc = Calculator::new();
        let mut graph = GraphState::new();
        let long_history = format!("crabby-calculator 1\nhistory 1 {}\n", "1+".repeat(251));
        let long_graph = format!("crabby-calculator 1\ngraph 1 {}\n", "x+".repeat(61));
        for bad in [
            "crabby-calculator 1\nmemory NaN\n",
            "crabby-calculator 1\nhistory 1e999 1+1\n",
            "crabby-calculator 1\nhistory NaN 1+1\n",
            // Expression with nothing the engine understands.
            "crabby-calculator 1\nhistory 1 \u{2603}\u{2603}\n",
            "crabby-calculator 1\ngraph 1 x\ngraph-range 0\n",
            "crabby-calculator 1\ngraph 1 x\ngraph-range 0.5\n",
            "crabby-calculator 1\ngraph 1 x\ngraph-range 1000.1\n",
            "crabby-calculator 1\ngraph 1 x\ngraph-range -5\n",
            "crabby-calculator 1\ngraph 1 x\ngraph-range NaN\n",
            "crabby-calculator 1\ngraph 1 x\ngraph-selected -1\n",
            "crabby-calculator 1\ngraph 1 x\ngraph-selected 1.5\n",
            "crabby-calculator 1\ngraph 1 x\ngraph-selected 99999999999999999999\n",
            long_history.as_str(),
            long_graph.as_str(),
        ] {
            assert!(
                deserialize_with_graph_into(&mut calc, &mut graph, bad).is_err(),
                "{bad}"
            );
        }
        // Boundary values load.
        let ok = "crabby-calculator 1\ngraph 1 x\ngraph-range 1000\n";
        deserialize_with_graph_into(&mut calc, &mut graph, ok).unwrap();
        assert_eq!(graph.range, MAX_GRAPH_RANGE);
        // A future version is named, not lumped in as corrupt.
        let err = deserialize_into(&mut calc, "crabby-calculator 2\nangle deg\n").unwrap_err();
        assert!(err.contains("unsupported"), "{err}");
    }

    #[test]
    fn store_size_cap_boundary_and_oversized_file() {
        let mut calc = Calculator::new();
        // Blank lines pad a valid store to exactly the cap.
        let mut text = String::from("crabby-calculator 1\nangle rad\n");
        text.push_str(&"\n".repeat(MAX_STORE_BYTES - text.len()));
        assert_eq!(text.len(), MAX_STORE_BYTES);
        deserialize_into(&mut calc, &text).unwrap();
        assert_eq!(calc.angle, AngleMode::Rad);
        text.push('\n');
        let err = deserialize_into(&mut calc, &text).unwrap_err();
        assert!(err.contains("too large"), "{err}");
        // The file path refuses oversized input the same way,
        // without reading it whole.
        let dir = std::env::temp_dir().join(format!("crabby-calc-persist-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("big.store");
        std::fs::write(&path, &text).unwrap();
        let err = load_into(&mut calc, &path).unwrap_err();
        assert!(err.contains("too large"), "{err}");
        // Invalid UTF-8 is its own error, state untouched.
        std::fs::write(&path, [0xff, 0xfe, 0x00]).unwrap();
        let err = load_into(&mut calc, &path).unwrap_err();
        assert!(err.contains("UTF-8"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compat_bom_crlf_blank_lines_and_record_order() {
        let text = "\u{feff}crabby-calculator 1\r\n\r\ngraph-selected 1\r\n\
                    graph-range 6.5\r\ngraph 1 sin(x)\r\ngraph 0 \r\n\
                    history 2 1+1\r\nmemory 42.5\r\n";
        let mut calc = Calculator::new();
        calc.angle = AngleMode::Rad;
        let mut graph = GraphState::new();
        deserialize_with_graph_into(&mut calc, &mut graph, text).unwrap();
        assert_eq!(calc.history.len(), 1);
        assert_eq!(calc.memory(), Some(42.5));
        // No angle record: current angle is kept.
        assert_eq!(calc.angle, AngleMode::Rad);
        assert_eq!(graph.functions.len(), 2);
        assert_eq!(graph.selected, 1);
        assert_eq!(graph.range, 6.5);
        // A cleared (empty) graph slot is legitimate state.
        assert_eq!(graph.functions[1].expr, "");
        assert!(!graph.functions[1].visible);
    }

    #[test]
    fn save_load_file_roundtrip_leaves_no_temp() {
        let dir =
            std::env::temp_dir().join(format!("crabby-calc-persist-save-{}", std::process::id()));
        let path = dir.join("nested").join("calc.store");
        let mut calc = Calculator::demo();
        calc.angle = AngleMode::Rad;
        let graph = GraphState::demo();
        save_with_graph(&calc, Some(&graph), &path).unwrap();
        assert!(!path.with_extension("tmp").exists(), "temp renamed away");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let mut back_calc = Calculator::new();
        let mut back = GraphState::new();
        load_with_graph_into(&mut back_calc, &mut back, &path).unwrap();
        assert_eq!(back_calc.history.len(), calc.history.len());
        assert_eq!(back_calc.memory(), calc.memory());
        assert_eq!(back_calc.angle, AngleMode::Rad);
        assert_eq!(back, graph);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[cfg(unix)]
    #[test]
    fn save_never_follows_planted_temp_symlink_and_load_refuses_fifo() {
        let dir =
            std::env::temp_dir().join(format!("crabby-calc-persist-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "keep me").unwrap();
        // The old predictable temp name, pre-planted as a symlink.
        let path = dir.join("calc.store");
        std::os::unix::fs::symlink(&victim, path.with_extension("tmp")).unwrap();
        save(&Calculator::demo(), &path).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep me");
        let mut back = Calculator::new();
        load_into(&mut back, &path).unwrap();
        assert!(!back.history.is_empty());
        // FIFO store: refused, not blocked on.
        let fifo = dir.join("fifo.store");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        let err = load_into(&mut Calculator::new(), &fifo).unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ui_state_roundtrip_and_strictness() {
        let calc = Calculator::new();
        let ui = UiState {
            tab: Some(2),
            theme: Some("dark".into()),
            lang: Some("es".into()),
            unit: Some((0, 7, 3, "26.2".into())),
            prog: Some(("hex".into(), 32, 0xC0FF_EE42)),
            stats: Some("1, 2, 100%".into()),
            date: Some(((2026, 12, 15), (2027, 12, 25), -30)),
            loan: Some((200_000.0, 6.0, 30)),
        };
        let text = serialize_full(&calc, None, Some(&ui));
        let mut back_calc = Calculator::new();
        let mut graph = GraphState::new();
        let mut back = UiState::default();
        deserialize_full_into(&mut back_calc, &mut graph, &mut back, &text).unwrap();
        assert_eq!(back, ui);
        // Old store: UI defaults, untouched semantics.
        let mut back2 = UiState {
            tab: Some(3),
            ..Default::default()
        };
        deserialize_full_into(&mut back_calc, &mut graph, &mut back2, &serialize(&calc)).unwrap();
        assert_eq!(back2, UiState::default());
        for bad in [
            "crabby-calculator 1\nui-tab 6\n",
            "crabby-calculator 1\nui-tab 1\nui-tab 2\n",
            "crabby-calculator 1\nui-theme neon\n",
            "crabby-calculator 1\nui-lang ja\n",
            "crabby-calculator 1\nui-prog hex 24 1\n",
            "crabby-calculator 1\nui-stats 1%2\n",
            "crabby-calculator 1\nui-date 2026-13-01 2027-01-01 5\n",
            "crabby-calculator 1\nui-loan -5 6 30\n",
            "crabby-calculator 1\nui-unit 0 1 2\n",
        ] {
            let mut ui2 = UiState::default();
            assert!(
                deserialize_full_into(&mut back_calc, &mut graph, &mut ui2, bad).is_err(),
                "{bad}"
            );
        }
        // Serializer skips values the loader would refuse.
        let bad_ui = UiState {
            tab: Some(9),
            theme: Some("neon".into()),
            loan: Some((f64::NAN, 6.0, 30)),
            ..Default::default()
        };
        let text = serialize_full(&calc, None, Some(&bad_ui));
        assert!(!text.contains("ui-"), "{text}");
    }

    #[test]
    fn store_selection_default_off_and_flag() {
        // Roots must be absolute on the host platform: a Unix
        // "/home/u" is not absolute on Windows (no drive/prefix),
        // so default_store_path rightly refuses it there.
        #[cfg(windows)]
        let (config_root, home_root) = (r"C:\Users\u\.config", r"C:\Users\u");
        #[cfg(not(windows))]
        let (config_root, home_root) = ("/home/u/.config", "/home/u");
        let env = |name: &str| match name {
            "XDG_CONFIG_HOME" => Some(config_root.to_string()),
            "HOME" => Some(home_root.to_string()),
            _ => None,
        };
        assert_eq!(
            resolve_store(None, None, env),
            Some(
                PathBuf::from(config_root)
                    .join("crabby-calculator")
                    .join("store.txt")
            )
        );
        assert_eq!(resolve_store(None, Some("off".into()), env), None);
        assert_eq!(
            resolve_store(None, Some("/tmp/x.store".into()), env),
            Some(PathBuf::from("/tmp/x.store"))
        );
        assert_eq!(
            resolve_store(
                Some(PathBuf::from("/tmp/flag.store")),
                Some("off".into()),
                env
            ),
            Some(PathBuf::from("/tmp/flag.store"))
        );
        // Relative roots are refused, never cwd-relative.
        let rel = |name: &str| (name == "HOME").then(|| "relative".to_string());
        assert_eq!(default_store_path(rel), None);
    }
}
