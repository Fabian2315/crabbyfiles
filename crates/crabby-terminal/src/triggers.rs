//! Output triggers: user rules that react to terminal output
//! lines (Leap-7).
//!
//! iTerm2-style triggers — "when a line matches `BUILD
//! FAILED`, ring the bell / post a notification / bookmark
//! the line / highlight it" — are how people watch long
//! builds without staring at them. This crate had the pieces
//! (regex find, bookmarks, the announcer, the notification
//! gate) but no rule model joining them, and the obvious
//! implementation is a footgun collection:
//!
//! - a trigger that can *run a command* turns program output
//!   into code execution (`echo "BUILD FAILED"` in a repo
//!   README would fire it) — so actions here are deliberately
//!   limited to highlight / bell / notify / bookmark /
//!   announce, and a rule asking for execution is refused at
//!   parse time, by name;
//! - a rule matching every line (`.*`, or `e`) must not be
//!   able to spam notifications or pin unbounded bookmarks —
//!   per-rule cooldown, a global per-batch firing cap, and
//!   match-count statistics that make a bad rule visible;
//! - matching runs over *rendered lines* the caller supplies,
//!   bounded per line and per batch, using the crate's
//!   linear-time regex (no backtracking blowup on hostile
//!   output);
//! - rules are data: a small text format that round-trips,
//!   validates every line, and reports every bad line instead
//!   of silently dropping the rule the user thought they had.
//!
//! The engine is pure: feed it lines with timestamps, it
//! returns firings; the window routes them to the bell,
//! announcer, notification gate and bookmark set.

use crate::regex::Regex;

/// Most rules one set may hold.
pub const MAX_RULES: usize = 128;
/// Longest pattern, chars.
pub const MAX_PATTERN_CHARS: usize = 512;
/// Longest line examined, chars (longer lines are truncated
/// for matching and the firing says so).
pub const MAX_LINE_CHARS: usize = 4096;
/// Most lines examined in one batch.
pub const MAX_BATCH_LINES: usize = 4096;
/// Most firings returned from one batch.
pub const MAX_FIRINGS_PER_BATCH: usize = 256;
/// Default per-rule cooldown.
pub const DEFAULT_COOLDOWN_MS: u64 = 5_000;
/// Longest cooldown a rule may carry.
pub const MAX_COOLDOWN_MS: u64 = 3_600_000;
/// Aggregate examine budget: rule-line pairs per batch
/// (proof 17: lines x rules x chars caps multiplied to
/// billions of cell examinations with no budget).
pub const MAX_EXAMINED_RULE_LINES: usize = 16_384;
/// Aggregate examine budget: rule-cells per batch.
pub const MAX_EXAMINED_CELLS: usize = 4_194_304;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TriggerAction {
    /// Highlight the matched span (colour name carried by rule).
    Highlight,
    Bell,
    /// Desktop notification (through the host_osc gate).
    Notify,
    /// Pin a scrollback bookmark at the line.
    Bookmark,
    /// Screen-reader announcement (through announce.rs).
    Announce,
}

impl TriggerAction {
    pub fn name(self) -> &'static str {
        match self {
            Self::Highlight => "highlight",
            Self::Bell => "bell",
            Self::Notify => "notify",
            Self::Bookmark => "bookmark",
            Self::Announce => "announce",
        }
    }
    fn from_name(name: &str) -> Result<Self, String> {
        match name {
            "highlight" => Ok(Self::Highlight),
            "bell" => Ok(Self::Bell),
            "notify" => Ok(Self::Notify),
            "bookmark" => Ok(Self::Bookmark),
            "announce" => Ok(Self::Announce),
            // Named refusals: a user porting an iTerm2 rule set
            // must learn *why* this one did not import.
            "run" | "exec" | "command" | "shell" | "send" | "type" | "input" => Err(format!(
                "action '{name}' refused: triggers never execute or type; \
                 output must not become code execution"
            )),
            _other => Err("unknown trigger action".to_string()),
        }
    }
}

pub struct TriggerRule {
    pub name: String,
    pub pattern: String,
    pub insensitive: bool,
    pub actions: Vec<TriggerAction>,
    /// Highlight colour name (validated against a small set).
    pub color: Option<String>,
    pub cooldown_ms: u64,
    /// Fire at most once until re-armed.
    pub once: bool,
    pub enabled: bool,
    compiled: Option<Regex>,
    /// (pattern, insensitive) the compiled regex was built
    /// from: fields are pub, so a mutated rule must not
    /// fire on the stale pattern (proof 16).
    compiled_for: Option<(String, bool)>,
    last_fired_ms: Option<u64>,
    fired_count: u64,
    suppressed_count: u64,
    armed: bool,
}

impl std::fmt::Debug for TriggerRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Name/pattern are user text and pub fields can be
        // forged huge: lengths only, bounded counting
        // (proof 17; pattern length-only was proof 16).
        f.debug_struct("TriggerRule")
            .field("name_len", &self.name.len())
            .field(
                "pattern_chars",
                &self.pattern.chars().take(MAX_PATTERN_CHARS + 1).count(),
            )
            .field("actions", &self.actions.len().min(8))
            .field("enabled", &self.enabled)
            .finish_non_exhaustive()
    }
}

// Regex has no Debug/PartialEq; compare rules by their data.
impl PartialEq for TriggerRule {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.pattern == other.pattern
            && self.insensitive == other.insensitive
            && self.actions == other.actions
            && self.color == other.color
            && self.cooldown_ms == other.cooldown_ms
            && self.once == other.once
            && self.enabled == other.enabled
    }
}
impl Eq for TriggerRule {}

pub const HIGHLIGHT_COLORS: &[&str] = &[
    "red", "orange", "yellow", "green", "cyan", "blue", "magenta", "white",
];

impl TriggerRule {
    pub fn new(
        name: &str,
        pattern: &str,
        insensitive: bool,
        actions: Vec<TriggerAction>,
    ) -> Result<Self, String> {
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 64 {
            return Err("trigger name must be 1..=64 chars".to_string());
        }
        if name
            .chars()
            .any(|c| c.is_control() || crate::proof3::is_spoof_format(c))
        {
            return Err("trigger name contains control characters".to_string());
        }
        // The text format is `name | pattern | actions` per
        // line: a separator or newline in either field
        // round-trips into extra fields / whole injected
        // rules (proof round 6).
        if name.contains('|') {
            return Err("trigger name must not contain '|'".to_string());
        }
        // A `#`-leading name serialises into a comment line
        // and the rule silently vanishes on reload; edge
        // whitespace in the pattern is trimmed by the text
        // format, changing what the rule matches (proof 18).
        if name.starts_with('#') {
            return Err("trigger name must not start with '#'".to_string());
        }
        if pattern.trim() != pattern {
            return Err("trigger pattern must not have leading/trailing whitespace".to_string());
        }
        if pattern.contains(['\n', '\r']) {
            return Err("trigger pattern must not contain a newline".to_string());
        }
        if pattern.is_empty() || pattern.chars().count() > MAX_PATTERN_CHARS {
            return Err(format!("pattern must be 1..={MAX_PATTERN_CHARS} chars"));
        }
        if actions.is_empty() {
            return Err("trigger needs at least one action".to_string());
        }
        // `add` refused duplicates; `new` must too, or a
        // rule exists that its text format cannot
        // round-trip (proof 16).
        let mut seen_actions: Vec<TriggerAction> = Vec::new();
        for action in &actions {
            if seen_actions.contains(action) {
                return Err("duplicate trigger action".to_string());
            }
            seen_actions.push(*action);
        }
        let compiled = Regex::new(pattern, insensitive)
            .map_err(|e| format!("invalid pattern: {}", e.message))?;
        // A pattern that matches the empty string fires on
        // every line; that is never what the user meant.
        // Probe contexts, not just empty input: `\b|error`
        // matches empty at a word boundary but not on empty
        // input, and then hid the real match forever
        // (proof 18).
        let probes: [&[char]; 5] = [&[], &['a'], &[' '], &['a', ' '], &[' ', 'a']];
        if probes.iter().any(|probe| {
            compiled
                .search_from(probe, 0)
                .is_some_and(|(start, end)| start == end)
        }) {
            return Err("pattern matches the empty string (would fire on every line)".to_string());
        }
        Ok(Self {
            name: name.to_string(),
            pattern: pattern.to_string(),
            insensitive,
            actions,
            color: None,
            cooldown_ms: DEFAULT_COOLDOWN_MS,
            once: false,
            enabled: true,
            compiled: Some(compiled),
            compiled_for: Some((pattern.to_string(), insensitive)),
            last_fired_ms: None,
            fired_count: 0,
            suppressed_count: 0,
            armed: true,
        })
    }

    pub fn with_color(mut self, color: &str) -> Result<Self, String> {
        if !HIGHLIGHT_COLORS.contains(&color) {
            // Never echo the colour: it is hostile text
            // headed for logs/status (proof16 supplement).
            return Err(format!(
                "unknown highlight colour (one of {})",
                HIGHLIGHT_COLORS.join(", ")
            ));
        }
        self.color = Some(color.to_string());
        Ok(self)
    }
    /// Set the cooldown, refusing over-cap values instead
    /// of silently clamping them (proof 17: `add` and
    /// `from_text` already refused; a caller asking for
    /// "effectively never again" got hourly refires and
    /// `to_text` persisted the clamped value as chosen).
    pub fn with_cooldown(mut self, cooldown_ms: u64) -> Result<Self, String> {
        if cooldown_ms > MAX_COOLDOWN_MS {
            return Err("trigger cooldown exceeds the cap".to_string());
        }
        self.cooldown_ms = cooldown_ms;
        Ok(self)
    }
    pub fn once(mut self) -> Self {
        self.once = true;
        self
    }
    pub fn fired_count(&self) -> u64 {
        self.fired_count
    }
    pub fn suppressed_count(&self) -> u64 {
        self.suppressed_count
    }
    pub fn rearm(&mut self) {
        self.armed = true;
        self.last_fired_ms = None;
    }

    /// Match one line; returns the (start, end) cell span.
    /// Only the first [`MAX_LINE_CHARS`] cells are examined
    /// (the `examine` cap), and a rule whose pub fields no
    /// longer match its compiled pattern does not fire.
    pub fn match_line(&self, line: &[char]) -> Option<(usize, usize)> {
        self.match_line_budgeted(line).0
    }

    /// match_line plus whether the restart budget ran out
    /// (examine surfaces that as work_truncated).
    fn match_line_budgeted(&self, line: &[char]) -> (Option<(usize, usize)>, bool) {
        // Compare by reference: cloning the pattern on every
        // rule-line pair was half a million allocations per
        // hostile batch (proof 17). Length check first so a
        // forged huge pattern compares in O(1).
        match &self.compiled_for {
            Some((pattern, insensitive))
                if *insensitive == self.insensitive
                    && pattern.len() == self.pattern.len()
                    && pattern == &self.pattern => {}
            _ => return (None, false),
        }
        let Some(compiled) = self.compiled.as_ref() else {
            return (None, false);
        };
        let truncated = line.len() > MAX_LINE_CHARS;
        let line = &line[..line.len().min(MAX_LINE_CHARS)];
        // Search past empty matches (an empty-matching
        // alternative hid the real match behind it) and
        // refuse a match ending at the truncation boundary,
        // where `$`/word-boundary anchors see a fake line
        // end (proof 18; search.rs fixed this in proof 16).
        let mut from = 0usize;
        // Restart budget (proof 19): searching past an
        // empty/boundary match rescans the line per
        // restart, which was O(line^2) per rule and
        // invisible to examine's cell budget. Charge each
        // restart its remaining scan length; past a small
        // multiple of the line, stop and say so.
        let mut restart_charge = 0usize;
        let restart_budget = line.len().saturating_mul(4).max(64);
        loop {
            let Some((start, end)) = compiled.search_from(line, from) else {
                return (None, false);
            };
            let restart_from = if start == end {
                if end >= line.len() {
                    return (None, false);
                }
                Some(end + 1)
            } else if truncated && end >= line.len() {
                if start + 1 > line.len() {
                    return (None, false);
                }
                Some(start + 1)
            } else {
                None
            };
            if let Some(next_from) = restart_from {
                // Charge the scan that produced this match:
                // a boundary match rescans to the line end
                // per restart, an empty match only to its
                // position.
                restart_charge = restart_charge.saturating_add(end.saturating_sub(from) + 1);
                if restart_charge > restart_budget {
                    return (None, true);
                }
                from = next_from;
                continue;
            }
            return (Some((start, end)), false);
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Firing {
    pub rule_name: String,
    pub actions: Vec<TriggerAction>,
    pub color: Option<String>,
    /// Absolute line number as supplied by the caller.
    pub line_no: usize,
    /// Matched span, cell columns within the line.
    pub span: (usize, usize),
    /// The matched text, sanitised and capped — for the
    /// notification/announcement body.
    pub matched_text: String,
    pub line_truncated: bool,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct BatchReport {
    pub firings: Vec<Firing>,
    pub lines_examined: usize,
    /// Lines past [`MAX_BATCH_LINES`] that were not
    /// examined at all (proof 16: previously silent).
    pub lines_dropped: usize,
    /// Firings suppressed by cooldown / once / batch cap.
    pub suppressed: usize,
    /// Examined lines longer than [`MAX_LINE_CHARS`]: a
    /// match past the cap is invisible, and a batch with no
    /// firing must still say so (proof 17).
    pub lines_truncated: usize,
    /// The aggregate examine budget ran out; remaining
    /// lines were not examined and count in
    /// `lines_dropped` (proof 17).
    pub work_truncated: bool,
}

// Debug carries counts/lengths only: matched text and rule
// names are output/user content (proof 17).
impl std::fmt::Debug for Firing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Firing")
            .field("rule_name_len", &self.rule_name.len())
            .field("actions", &self.actions.len())
            .field("line_no", &self.line_no)
            .field("span", &self.span)
            .field("matched_len", &self.matched_text.len())
            .field("line_truncated", &self.line_truncated)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for BatchReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BatchReport")
            .field("firings", &self.firings.len())
            .field("lines_examined", &self.lines_examined)
            .field("lines_dropped", &self.lines_dropped)
            .field("lines_truncated", &self.lines_truncated)
            .field("work_truncated", &self.work_truncated)
            .field("suppressed", &self.suppressed)
            .finish()
    }
}

#[derive(Default)]
pub struct TriggerSet {
    rules: Vec<TriggerRule>,
}

impl TriggerSet {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> usize {
        self.rules.len()
    }
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
    pub fn rules(&self) -> &[TriggerRule] {
        &self.rules
    }

    pub fn add(&mut self, rule: TriggerRule) -> Result<(), String> {
        if self.rules.len() >= MAX_RULES {
            return Err(format!("too many trigger rules (cap {MAX_RULES})"));
        }
        // Revalidate and recompile: the rule's fields are pub,
        // so a forged/mutated rule can carry a stored pattern
        // that no longer matches its compiled regex (firing on
        // the old pattern while `to_text` persists the new
        // one), empty/duplicate actions, a spoof-format name,
        // or an unvalidated colour (proof round 9). Firing
        // state is preserved.
        if rule.actions.is_empty() {
            return Err("trigger needs at least one action".to_string());
        }
        if rule.cooldown_ms > MAX_COOLDOWN_MS {
            // Refuse, do not clamp silently (proof 13).
            return Err("trigger cooldown exceeds the cap".to_string());
        }
        let mut actions: Vec<TriggerAction> = Vec::new();
        for action in &rule.actions {
            if actions.contains(action) {
                return Err("duplicate trigger action".to_string());
            }
            actions.push(*action);
        }
        let mut clean = TriggerRule::new(&rule.name, &rule.pattern, rule.insensitive, actions)?;
        if let Some(color) = &rule.color {
            clean = clean.with_color(color)?;
        }
        clean = clean.with_cooldown(rule.cooldown_ms)?;
        clean.once = rule.once;
        clean.enabled = rule.enabled;
        clean.last_fired_ms = rule.last_fired_ms;
        clean.fired_count = rule.fired_count;
        clean.suppressed_count = rule.suppressed_count;
        clean.armed = rule.armed;
        if self.rules.iter().any(|r| r.name == clean.name) {
            return Err(format!("duplicate trigger name '{}'", clean.name));
        }
        self.rules.push(clean);
        Ok(())
    }

    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.rules.len();
        self.rules.retain(|r| r.name != name);
        self.rules.len() != before
    }

    pub fn set_enabled(&mut self, name: &str, enabled: bool) -> bool {
        match self.rules.iter_mut().find(|r| r.name == name) {
            Some(rule) => {
                // Only a disabled -> enabled transition
                // re-arms: re-applying enabled=true must not
                // bypass once/cooldown (proof 19).
                let was_enabled = rule.enabled;
                rule.enabled = enabled;
                if enabled && !was_enabled {
                    rule.rearm();
                }
                true
            }
            None => false,
        }
    }

    pub fn rearm_all(&mut self) {
        for rule in &mut self.rules {
            rule.rearm();
        }
    }

    /// Examine rendered lines `(absolute_line_no, text)` at
    /// time `now_ms`. Rules are tried in order; a line may
    /// fire several rules. Cooldown/`once` suppression and the
    /// batch cap are counted, never silent.
    pub fn examine(&mut self, lines: &[(usize, &str)], now_ms: u64) -> BatchReport {
        let mut report = BatchReport {
            lines_dropped: lines.len().saturating_sub(MAX_BATCH_LINES),
            ..BatchReport::default()
        };
        let enabled_rules = self.rules.iter().filter(|r| r.enabled).count();
        let mut examined_pairs = 0usize;
        let mut examined_cells = 0usize;
        let batch = lines.len().min(MAX_BATCH_LINES);
        for (index, (line_no, text)) in lines.iter().take(MAX_BATCH_LINES).enumerate() {
            // Aggregate budget (proof 17): the per-line,
            // per-batch and per-rule caps multiplied. Lines
            // past the budget are dropped and counted, never
            // silently skipped.
            let line_cells = text.chars().take(MAX_LINE_CHARS).count();
            let pair_cost = enabled_rules;
            let cell_cost = enabled_rules.saturating_mul(line_cells);
            if examined_pairs.saturating_add(pair_cost) > MAX_EXAMINED_RULE_LINES
                || examined_cells.saturating_add(cell_cost) > MAX_EXAMINED_CELLS
            {
                report.work_truncated = true;
                report.lines_dropped += batch - index;
                break;
            }
            examined_pairs += pair_cost;
            examined_cells += cell_cost;
            report.lines_examined += 1;
            // Bounded truncation check: counting every char
            // of a hostile line first defeated the cap
            // (proof 16).
            let mut chars: Vec<char> = text.chars().take(MAX_LINE_CHARS + 1).collect();
            let truncated = chars.len() > MAX_LINE_CHARS;
            if truncated {
                report.lines_truncated += 1;
            }
            // Keep the +1 sentinel char: match_line detects
            // truncation from the length and refuses matches
            // anchored at the fake boundary (proof 18).
            for rule in &mut self.rules {
                if !rule.enabled {
                    continue;
                }
                let (span, restart_exhausted) = rule.match_line_budgeted(&chars);
                if restart_exhausted {
                    report.work_truncated = true;
                }
                let Some(span) = span else {
                    continue;
                };
                let cooling = rule
                    .last_fired_ms
                    .is_some_and(|last| now_ms.saturating_sub(last) < rule.cooldown_ms);
                if cooling || (rule.once && !rule.armed) {
                    rule.suppressed_count += 1;
                    report.suppressed += 1;
                    continue;
                }
                if report.firings.len() >= MAX_FIRINGS_PER_BATCH {
                    rule.suppressed_count += 1;
                    report.suppressed += 1;
                    continue;
                }
                rule.last_fired_ms = Some(now_ms);
                rule.fired_count += 1;
                if rule.once {
                    rule.armed = false;
                }
                let matched: String = chars[span.0..span.1]
                    .iter()
                    .filter(|c| !c.is_control() && !crate::proof3::is_spoof_format(**c))
                    .take(120)
                    .collect();
                report.firings.push(Firing {
                    rule_name: rule.name.clone(),
                    actions: rule.actions.clone(),
                    color: rule.color.clone(),
                    line_no: *line_no,
                    span,
                    matched_text: matched,
                    line_truncated: truncated,
                });
            }
        }
        report
    }

    /// Text format, one rule per line:
    /// `name | pattern | actions | key=value …`
    /// Keys: `color=`, `cooldown_ms=`, `once=1`, `enabled=0`,
    /// `insensitive=1`. `#` comments and blank lines allowed.
    /// A `|` inside a pattern is written `\|`.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        for rule in &self.rules {
            let actions: Vec<&str> = rule.actions.iter().map(|a| a.name()).collect();
            out.push_str(&format!(
                "{} | {} | {}",
                rule.name,
                rule.pattern.replace('|', "\\|"),
                actions.join(",")
            ));
            if let Some(color) = &rule.color {
                out.push_str(&format!(" | color={color}"));
            }
            if rule.cooldown_ms != DEFAULT_COOLDOWN_MS {
                out.push_str(&format!(" | cooldown_ms={}", rule.cooldown_ms));
            }
            if rule.once {
                out.push_str(" | once=1");
            }
            if !rule.enabled {
                out.push_str(" | enabled=0");
            }
            if rule.insensitive {
                out.push_str(" | insensitive=1");
            }
            out.push('\n');
        }
        out
    }

    pub fn from_text(text: &str) -> (Self, Vec<(usize, String)>) {
        let mut set = Self::new();
        let mut errors = Vec::new();
        if text.len() > 256 * 1024 {
            errors.push((0, "trigger file too large".to_string()));
            return (set, errors);
        }
        // Errors bounded during the scan (proof16 supp.):
        // a hostile file minted one error string per line.
        const MAX_ERRORS: usize = 256;
        let mut dropped_errors = 0usize;
        let mut push_error = |errors: &mut Vec<(usize, String)>, line_no: usize, e: String| {
            if errors.len() < MAX_ERRORS {
                errors.push((line_no, e));
            } else {
                dropped_errors += 1;
            }
        };
        for (idx, raw) in text.lines().enumerate() {
            let line_no = idx + 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // A rule line is name+pattern+actions+options,
            // all capped; a longer line is refused before
            // splitting allocates per field.
            if line.len() > 4096 {
                push_error(&mut errors, line_no, "trigger line too long".to_string());
                continue;
            }
            match parse_rule_line(line) {
                Ok(rule) => {
                    if let Err(e) = set.add(rule) {
                        push_error(&mut errors, line_no, e);
                    }
                }
                Err(e) => push_error(&mut errors, line_no, e),
            }
        }
        if dropped_errors > 0 {
            errors.push((0, "further trigger errors omitted".to_string()));
        }
        (set, errors)
    }

    pub fn summary(&self) -> String {
        let enabled = self.rules.iter().filter(|r| r.enabled).count();
        let fired: u64 = self
            .rules
            .iter()
            .fold(0u64, |acc, r| acc.saturating_add(r.fired_count));
        let suppressed: u64 = self
            .rules
            .iter()
            .fold(0u64, |acc, r| acc.saturating_add(r.suppressed_count));
        format!(
            "{} trigger(s), {enabled} enabled, {fired} firing(s), {suppressed} suppressed",
            self.rules.len()
        )
    }
}

fn split_unescaped(line: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && chars.peek() == Some(&'|') {
            cur.push('|');
            chars.next();
        } else if c == '|' {
            parts.push(cur.trim().to_string());
            cur = String::new();
        } else {
            cur.push(c);
        }
    }
    parts.push(cur.trim().to_string());
    parts
}

fn parse_rule_line(line: &str) -> Result<TriggerRule, String> {
    let parts = split_unescaped(line);
    if parts.len() < 3 {
        return Err("expected 'name | pattern | actions'".to_string());
    }
    // Field cap before the duplicate-option scan, which
    // was quadratic in options per line (proof16 supp.).
    if parts.len() > 16 {
        return Err("too many trigger fields".to_string());
    }
    let mut insensitive = false;
    // Options may appear in any trailing field; scan first so
    // the pattern compiles with the right case sensitivity.
    let mut options: Vec<(String, String)> = Vec::new();
    for part in &parts[3..] {
        // Never echo the option: it is the hostile text.
        let (k, v) = part
            .split_once('=')
            .ok_or_else(|| "bad trigger option (want key=value)".to_string())?;
        // Duplicate options are refused, not last-wins:
        // `enabled=0 | enabled=1` must not silently re-enable
        // a rule a reviewer read as disabled (proof round 9).
        if options.iter().any(|(seen, _)| seen == k.trim()) {
            // Never echo the key: hostile text.
            return Err("duplicate trigger option".to_string());
        }
        if k.trim() == "insensitive" {
            insensitive = match v.trim() {
                "1" => true,
                "0" => false,
                _ => return Err("bad insensitive value".to_string()),
            };
        }
        options.push((k.trim().to_string(), v.trim().to_string()));
    }
    let mut actions = Vec::new();
    for name in parts[2].split(',') {
        let action = TriggerAction::from_name(name.trim())?;
        if actions.contains(&action) {
            return Err("duplicate trigger action".to_string());
        }
        actions.push(action);
    }
    let mut rule = TriggerRule::new(&parts[0], &parts[1], insensitive, actions)?;
    for (k, v) in options {
        match k.as_str() {
            "color" => rule = rule.with_color(&v)?,
            "cooldown_ms" => {
                // Canonical decimal only (`+5`/`005` are not
                // spellings `to_text` emits); do not echo `v`.
                let canonical = !v.is_empty()
                    && v.bytes().all(|b| b.is_ascii_digit())
                    && !(v.len() > 1 && v.starts_with('0'));
                let ms: u64 = canonical
                    .then(|| v.parse().ok())
                    .flatten()
                    .filter(|ms| *ms <= MAX_COOLDOWN_MS)
                    .ok_or_else(|| "bad cooldown_ms".to_string())?;
                rule = rule.with_cooldown(ms)?;
            }
            "once" => match v.as_str() {
                "1" => rule = rule.once(),
                "0" => {}
                _ => return Err("bad once value".to_string()),
            },
            "enabled" => match v.as_str() {
                "1" => rule.enabled = true,
                "0" => rule.enabled = false,
                _ => return Err("bad enabled value".to_string()),
            },
            "insensitive" => {}
            _other => return Err("unknown trigger option".to_string()),
        }
    }
    Ok(rule)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_rule() -> TriggerRule {
        TriggerRule::new(
            "build-failed",
            "BUILD FAILED|error\\[E[0-9]+\\]",
            false,
            vec![TriggerAction::Bell, TriggerAction::Notify],
        )
        .unwrap()
    }

    #[test]
    fn fires_with_span_and_text() {
        let mut set = TriggerSet::new();
        set.add(build_rule()).unwrap();
        let report = set.examine(&[(42, "xx BUILD FAILED yy"), (43, "all good")], 1_000);
        assert_eq!(report.firings.len(), 1);
        let f = &report.firings[0];
        assert_eq!(f.line_no, 42);
        assert_eq!(f.span, (3, 15));
        assert_eq!(f.matched_text, "BUILD FAILED");
        assert_eq!(report.lines_examined, 2);
    }

    #[test]
    fn cooldown_suppresses_and_counts() {
        let mut set = TriggerSet::new();
        set.add(build_rule().with_cooldown(5_000).unwrap()).unwrap();
        let lines = [(0, "BUILD FAILED"), (1, "BUILD FAILED")];
        let first = set.examine(&lines, 1_000);
        assert_eq!(first.firings.len(), 1);
        assert_eq!(first.suppressed, 1);
        // Still cooling at +4s, free at +5s.
        assert_eq!(set.examine(&lines[..1], 5_000).firings.len(), 0);
        assert_eq!(set.examine(&lines[..1], 6_000).firings.len(), 1);
        assert_eq!(set.rules()[0].fired_count(), 2);
        assert!(set.rules()[0].suppressed_count() >= 2);
    }

    #[test]
    fn once_rule_rearms() {
        let mut set = TriggerSet::new();
        set.add(build_rule().once().with_cooldown(0).unwrap())
            .unwrap();
        assert_eq!(set.examine(&[(0, "BUILD FAILED")], 0).firings.len(), 1);
        assert_eq!(set.examine(&[(1, "BUILD FAILED")], 10_000).firings.len(), 0);
        set.rearm_all();
        assert_eq!(set.examine(&[(2, "BUILD FAILED")], 20_000).firings.len(), 1);
    }

    #[test]
    fn execution_actions_refused_by_name() {
        let (set, errors) = TriggerSet::from_text("evil | BUILD FAILED | run\n");
        assert!(set.is_empty());
        assert!(errors[0].1.contains("never execute"), "{errors:?}");
        let (set, errors) = TriggerSet::from_text("x | y | send\n");
        assert!(set.is_empty());
        assert_eq!(errors.len(), 1);
    }

    #[test]
    fn empty_matching_pattern_refused() {
        assert!(TriggerRule::new("bad", ".*", false, vec![TriggerAction::Bell]).is_err());
        assert!(TriggerRule::new("bad", "a*", false, vec![TriggerAction::Bell]).is_err());
        assert!(TriggerRule::new("bad", "[", false, vec![TriggerAction::Bell]).is_err());
        assert!(TriggerRule::new("", "x", false, vec![TriggerAction::Bell]).is_err());
        assert!(TriggerRule::new("ok", "x", false, vec![]).is_err());
    }

    #[test]
    fn text_round_trip() {
        let mut set = TriggerSet::new();
        set.add(
            TriggerRule::new(
                "errors",
                "error|warning",
                true,
                vec![TriggerAction::Highlight, TriggerAction::Bookmark],
            )
            .unwrap()
            .with_color("red")
            .unwrap()
            .with_cooldown(1_000)
            .unwrap()
            .once(),
        )
        .unwrap();
        let text = set.to_text();
        let (back, errors) = TriggerSet::from_text(&text);
        assert!(errors.is_empty(), "{text} -> {errors:?}");
        assert_eq!(back.rules(), set.rules());
    }

    #[test]
    fn text_errors_reported_per_line() {
        let (set, errors) = TriggerSet::from_text(
            "# comment\nok | hello | bell\nbroken line\nok | dup | bell\nbad | x | frobnicate\nbad2 | x | bell | color=plaid\n",
        );
        assert_eq!(set.len(), 1);
        assert_eq!(errors.len(), 4);
        assert_eq!(errors[0].0, 3);
    }

    #[test]
    fn batch_caps_and_truncation() {
        let mut set = TriggerSet::new();
        set.add(
            TriggerRule::new("e", "error", false, vec![TriggerAction::Highlight])
                .unwrap()
                .with_cooldown(0)
                .unwrap(),
        )
        .unwrap();
        let long = format!("{}error", "x".repeat(MAX_LINE_CHARS + 100));
        let report = set.examine(&[(0, long.as_str())], 0);
        // The match is past the truncation point: no firing,
        // and no panic on the long line.
        assert_eq!(report.firings.len(), 0);
        let many: Vec<(usize, &str)> = (0..1000).map(|i| (i, "error here")).collect();
        let report = set.examine(&many, 1);
        assert_eq!(report.firings.len(), MAX_FIRINGS_PER_BATCH);
        assert!(report.suppressed > 0);
    }

    #[test]
    fn disabled_rule_silent_and_summary() {
        let mut set = TriggerSet::new();
        set.add(build_rule()).unwrap();
        assert!(set.set_enabled("build-failed", false));
        assert_eq!(set.examine(&[(0, "BUILD FAILED")], 0).firings.len(), 0);
        assert!(set.set_enabled("build-failed", true));
        assert_eq!(set.examine(&[(0, "BUILD FAILED")], 0).firings.len(), 1);
        assert!(set.summary().contains("1 trigger"));
        assert!(set.remove("build-failed"));
        assert!(!set.remove("build-failed"));
    }

    #[test]
    fn hostile_output_is_just_text() {
        let mut set = TriggerSet::new();
        set.add(build_rule()).unwrap();
        // Escape-laden "output" cannot widen the match or the
        // reported text.
        let report = set.examine(&[(0, "\x1b[31mBUILD FAILED\x1b[0m")], 0);
        assert_eq!(report.firings.len(), 1);
        assert!(!report.firings[0].matched_text.contains('\x1b'));
    }
}
