//! Window rules: declarative "when a window like this appears,
//! put it there, like that" matching, in the tradition of
//! KWin window rules, sway `assign`/`for_window`, Hyprland
//! `windowrulev2` and i3 `assign`.
//!
//! A rule matches on the app identifier and/or the title with
//! exact / contains / prefix / suffix / glob patterns, and
//! contributes actions: target workspace (by name or 1-based
//! index), monitor preference, floating vs tiled, sticky,
//! always-on-top, a snap zone, an initial state, minimum
//! size, opacity, stacking layer, and whether the window
//! takes focus (and whether the user follows it to its
//! workspace) when it opens.
//!
//! Resolution is a pure planner: [`resolve_rules`] folds every
//! matching rule in priority order into one
//! [`ResolvedPlacement`] plus an explanation trace naming
//! which rule supplied each field, so a settings UI can show
//! *why* a window landed where it did. Later (higher
//! priority) rules win per-field; fields no rule sets stay
//! `None` and the caller keeps its defaults.
//!
//! Honest limits: this module only *decides*. Applying the
//! decision to a model window is [`apply_to_window`]; applying
//! it to a real compositor window still needs the EWMH /
//! Wayland / Win32 / macOS control paths documented in
//! `probe`. There is no regex engine here on purpose: glob
//! (`*`, `?`) covers the rule use-cases without a dependency,
//! and matching is linear-time, so a hostile pattern cannot
//! cause backtracking blowups. Patterns and subjects are
//! length-capped for the same reason.

use crate::model::{Geo, Placement, SnapZone, Window, WindowState, Wm};
use crate::placement::StackLayer;

/// Invisible-format characters (bidi controls, zero-width,
/// tag/blank spoofs): never legitimate in a rule name, pattern
/// or workspace name, and a classic display-forgery vector in
/// traces/logs. Same extended set the rest of the suite uses.
pub(crate) fn is_format_char(c: char) -> bool {
    // Canonical extended set (proof93/94/95 parity, proof105
    // crate-wide): the narrower
    // list let Mongolian separators, Hangul fillers, deprecated
    // formats, tag chars and variation-selector supplement spoof
    // an identity past this check.
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
}

fn has_hostile_text(s: &str) -> bool {
    s.chars().any(|c| c.is_control() || is_format_char(c))
}

/// Rule name as it may appear in matched lists / traces:
/// control/format stripped, length capped, even when the rule
/// was hand-built bypassing [`WindowRule::new`].
fn display_rule_name(name: &str) -> String {
    name.chars()
        .filter(|c| !c.is_control() && !is_format_char(*c))
        .take(128)
        .collect()
}

/// Longest pattern a rule may carry; longer patterns are
/// refused whole (never matched) rather than truncated into
/// a different pattern.
pub const MAX_PATTERN_CHARS: usize = 256;
/// Longest app/title subject considered when matching.
pub const MAX_SUBJECT_CHARS: usize = 1024;
/// Most rules one resolution pass will consider.
pub const MAX_RULES: usize = 512;

/// How a pattern is compared against a subject string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchKind {
    /// Whole subject equals the pattern.
    Exact,
    /// Subject contains the pattern as a substring.
    Contains,
    /// Subject starts with the pattern.
    Prefix,
    /// Subject ends with the pattern.
    Suffix,
    /// Glob: `*` matches any run (including empty), `?`
    /// matches exactly one character. No character classes,
    /// no escaping: a literal `*`/`?` cannot be matched, which
    /// is acceptable for app ids and titles.
    Glob,
}

impl MatchKind {
    pub fn label(self) -> &'static str {
        match self {
            MatchKind::Exact => "exact",
            MatchKind::Contains => "contains",
            MatchKind::Prefix => "prefix",
            MatchKind::Suffix => "suffix",
            MatchKind::Glob => "glob",
        }
    }
    pub const ALL: [MatchKind; 5] = [
        MatchKind::Exact,
        MatchKind::Contains,
        MatchKind::Prefix,
        MatchKind::Suffix,
        MatchKind::Glob,
    ];
    pub fn from_label(s: &str) -> Option<MatchKind> {
        MatchKind::ALL.iter().find(|k| k.label() == s).copied()
    }
}

/// One pattern tested against one field of a window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pattern {
    pub kind: MatchKind,
    pub text: String,
    pub case_sensitive: bool,
    /// The constructor input exceeded the pattern cap and
    /// `text` is a prefix of it. A truncated Exact/Suffix
    /// pattern must never match: it would fire for a
    /// different app/title sharing the prefix.
    pub truncated: bool,
}

impl Pattern {
    pub fn new(kind: MatchKind, text: &str) -> Pattern {
        // Over-cap patterns are refused whole (empty = never
        // matches, flagged by validation), never truncated into
        // a different pattern that matches its own prefix.
        // Union: main refuses over-cap patterns whole
        // (empty text), proof8 flags the truncation so
        // Exact/Suffix can never prefix-match.
        let truncated = text.chars().take(MAX_PATTERN_CHARS + 1).count() > MAX_PATTERN_CHARS;
        let text = if truncated {
            String::new()
        } else {
            text.to_string()
        };
        Pattern {
            kind,
            text,
            case_sensitive: false,
            truncated,
        }
    }
    pub fn exact(text: &str) -> Pattern {
        Pattern::new(MatchKind::Exact, text)
    }
    pub fn contains(text: &str) -> Pattern {
        Pattern::new(MatchKind::Contains, text)
    }
    pub fn glob(text: &str) -> Pattern {
        Pattern::new(MatchKind::Glob, text)
    }
    pub fn case_sensitive(mut self, yes: bool) -> Pattern {
        self.case_sensitive = yes;
        self
    }

    /// Test this pattern against `subject`. An empty pattern
    /// never matches (a rule with an empty pattern is a
    /// configuration error, reported by [`validate_rule`],
    /// not a match-everything wildcard; use glob `*` for
    /// that, explicitly).
    pub fn matches(&self, subject: &str) -> bool {
        // Hand-built patterns bypass `new`: over-cap or
        // control/format-bearing text never matches.
        if self.text.is_empty()
            || self.text.chars().take(MAX_PATTERN_CHARS + 1).count() > MAX_PATTERN_CHARS
            || has_hostile_text(&self.text)
        {
            return false;
        }
        // A truncated (or forged over-cap) pattern must never
        // match for ANY kind: Prefix/Contains/Glob comparing
        // only the retained prefix fire for windows the full
        // pattern would not match. Bounded count so a forged
        // megabyte pattern is refused without scanning/cloning
        // it whole. Exact/Suffix/Glob also refuse an over-cap
        // subject (a truncated subject can false-match);
        // Prefix/Contains matches inside the retained subject
        // prefix are genuinely true regardless of the tail.
        if self.truncated
            || self.text.chars().take(MAX_PATTERN_CHARS + 1).count() > MAX_PATTERN_CHARS
        {
            return false;
        }
        if matches!(
            self.kind,
            MatchKind::Exact | MatchKind::Suffix | MatchKind::Glob
        ) && subject.chars().take(MAX_SUBJECT_CHARS + 1).count() > MAX_SUBJECT_CHARS
        {
            return false;
        }
        let subject: String = subject.chars().take(MAX_SUBJECT_CHARS).collect();
        let (pat, sub) = if self.case_sensitive {
            (self.text.clone(), subject)
        } else {
            (self.text.to_lowercase(), subject.to_lowercase())
        };
        match self.kind {
            MatchKind::Exact => pat == sub,
            MatchKind::Contains => sub.contains(&pat),
            MatchKind::Prefix => sub.starts_with(&pat),
            MatchKind::Suffix => sub.ends_with(&pat),
            MatchKind::Glob => glob_match(&pat, &sub),
        }
    }
}

/// Iterative glob matcher with single-star backtracking.
/// Worst case O(pattern * subject) with both capped, and no
/// recursion, so hostile input cannot blow the stack.
pub fn glob_match(pattern: &str, subject: &str) -> bool {
    // Over-cap pattern/subject or hostile pattern: refuse
    // rather than match on a silently truncated prefix
    // (proof9 subject cap + main hostile-text check).
    if pattern.chars().take(MAX_PATTERN_CHARS + 1).count() > MAX_PATTERN_CHARS
        || subject.chars().take(MAX_SUBJECT_CHARS + 1).count() > MAX_SUBJECT_CHARS
        || has_hostile_text(pattern)
    {
        return false;
    }
    let p: Vec<char> = pattern.chars().collect();
    let s: Vec<char> = subject.chars().collect();
    let (mut pi, mut si) = (0usize, 0usize);
    // Position of the last '*' seen and the subject index it
    // had consumed up to; on mismatch we let it eat one more.
    let mut star: Option<(usize, usize)> = None;
    while si < s.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, si));
            pi += 1;
        } else if let Some((sp, ss)) = star {
            // Let the star consume one more character.
            pi = sp + 1;
            si = ss + 1;
            star = Some((sp, ss + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Which workspace a rule sends a window to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkspaceTarget {
    /// Workspace display name (exact, case-insensitive).
    Name(String),
    /// 1-based index into the workspace list, as users count.
    Index(usize),
    /// The workspace currently shown on the target monitor.
    Current,
}

/// Which monitor a rule prefers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MonitorTarget {
    Primary,
    /// 0-based index into the monitor list.
    Index(usize),
    /// The monitor the pointer is on (caller supplies it;
    /// resolution falls back to primary when unknown).
    Pointer,
    /// The monitor showing the target workspace, if any.
    WorkspaceMonitor,
}

/// What a matching rule asks for. Every field is optional;
/// `None` means "this rule has no opinion", which is what
/// makes per-field merging across rules work.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RuleActions {
    pub workspace: Option<WorkspaceTarget>,
    pub monitor: Option<MonitorTarget>,
    /// `true` float, `false` force tiled.
    pub floating: Option<bool>,
    pub sticky: Option<bool>,
    pub always_on_top: Option<bool>,
    pub snap: Option<SnapZone>,
    pub initial_state: Option<WindowState>,
    /// Minimum size floor (logical px), merged by taking the
    /// largest floor any matching rule demands.
    pub min_w: Option<i32>,
    pub min_h: Option<i32>,
    /// Opacity per-mille, 100..=1000 after sanitising.
    pub opacity_milli: Option<u32>,
    pub layer: Option<StackLayer>,
    /// Take keyboard focus when the window opens.
    pub focus_on_open: Option<bool>,
    /// Switch the user to the window's workspace on open.
    /// Only meaningful with a workspace target; implies
    /// focus in most window managers, modelled explicitly
    /// here so the trace can say which rule asked.
    pub follow_on_open: Option<bool>,
    /// Explicit starting rect (floating windows). Sanitised
    /// and clamped into the work area at apply time.
    pub rect: Option<Geo>,
}

/// One window rule.
#[derive(Clone, Debug, PartialEq)]
pub struct WindowRule {
    pub name: String,
    /// Higher wins per-field. Ties keep list order (later in
    /// the list wins, matching "last rule in the file wins"
    /// conventions).
    pub priority: i32,
    pub enabled: bool,
    /// Match on app identifier; `None` = any app.
    pub app: Option<Pattern>,
    /// Match on window title; `None` = any title.
    pub title: Option<Pattern>,
    /// When true the rule fires only for the first matching
    /// window after it is (re)armed; the caller tracks which
    /// once-rules have fired via [`RuleSet::mark_fired`].
    pub once: bool,
    pub actions: RuleActions,
}

impl WindowRule {
    pub fn new(name: &str) -> WindowRule {
        WindowRule {
            name: name.chars().take(128).collect(),
            priority: 0,
            enabled: true,
            app: None,
            title: None,
            once: false,
            actions: RuleActions::default(),
        }
    }
    pub fn app(mut self, p: Pattern) -> WindowRule {
        self.app = Some(p);
        self
    }
    pub fn title(mut self, p: Pattern) -> WindowRule {
        self.title = Some(p);
        self
    }
    pub fn priority(mut self, p: i32) -> WindowRule {
        self.priority = p;
        self
    }
    pub fn once(mut self, yes: bool) -> WindowRule {
        self.once = yes;
        self
    }
    pub fn actions(mut self, a: RuleActions) -> WindowRule {
        self.actions = a;
        self
    }

    /// Both present patterns must match (AND semantics, like
    /// KWin/sway). A rule with no patterns matches everything;
    /// that is allowed but flagged by validation.
    pub fn matches(&self, app: &str, title: &str) -> bool {
        if !self.enabled {
            return false;
        }
        if let Some(p) = &self.app {
            if !p.matches(app) {
                return false;
            }
        }
        if let Some(p) = &self.title {
            if !p.matches(title) {
                return false;
            }
        }
        true
    }
}

/// A problem found in a rule, for a settings UI to surface.
/// Identifier-free: messages name fields, never user data
/// beyond the rule's own name (which the user wrote).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleDiagnostic {
    pub rule_index: usize,
    pub message: String,
}

/// Validate one rule; returns every problem found (empty =
/// clean). Validation never mutates the rule.
pub fn validate_rule(index: usize, rule: &WindowRule) -> Vec<RuleDiagnostic> {
    let mut out = Vec::new();
    let mut push = |m: &str| {
        out.push(RuleDiagnostic {
            rule_index: index,
            message: m.to_string(),
        })
    };
    if rule.name.trim().is_empty() {
        push("rule has no name");
    }
    if has_hostile_text(&rule.name) {
        push("rule name contains control or invisible-format characters");
    }
    if rule.app.is_none() && rule.title.is_none() {
        push("rule matches every window (no app or title pattern)");
    }
    for (field, pat) in [("app", &rule.app), ("title", &rule.title)] {
        if let Some(p) = pat {
            if p.text.is_empty() {
                push(match field {
                    "app" => "app pattern is empty and will never match",
                    _ => "title pattern is empty and will never match",
                });
            }
            if p.kind != MatchKind::Glob && (p.text.contains('*') || p.text.contains('?')) {
                push("pattern contains glob characters but kind is not glob");
            }
            if has_hostile_text(&p.text) {
                push(
                    "pattern contains control or invisible-format characters and will never match",
                );
            }
            if p.text.chars().take(MAX_PATTERN_CHARS + 1).count() > MAX_PATTERN_CHARS {
                push("pattern exceeds the length cap and will never match");
            }
        }
    }
    let a = &rule.actions;
    if let Some(WorkspaceTarget::Index(0)) = a.workspace {
        push("workspace index is 1-based; 0 is invalid");
    }
    if let Some(WorkspaceTarget::Name(n)) = &a.workspace {
        if n.trim().is_empty() {
            push("workspace name is empty");
        } else if n.trim() != n {
            push("workspace name has surrounding whitespace");
        }
        if has_hostile_text(n) {
            push("workspace name contains control or invisible-format characters");
        }
    }
    if let Some(o) = a.opacity_milli {
        if !(100..=1000).contains(&o) {
            push("opacity per-mille outside 100..=1000 will be clamped");
        }
    }
    if a.min_w.is_some_and(|v| v < 1) || a.min_h.is_some_and(|v| v < 1) {
        push("minimum size below 1px will be clamped");
    }
    if a.snap.is_some() && a.floating == Some(true) {
        push("snap zone and floating conflict; snap wins at apply time");
    }
    if a.follow_on_open == Some(true) && a.workspace.is_none() {
        push("follow_on_open without a workspace target has no effect");
    }
    if a.initial_state == Some(WindowState::Minimized) && a.focus_on_open == Some(true) {
        push("window cannot both start minimized and take focus");
    }
    out
}

/// The merged decision for one new window, plus the trace.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ResolvedPlacement {
    pub workspace: Option<WorkspaceTarget>,
    pub monitor: Option<MonitorTarget>,
    pub floating: Option<bool>,
    pub sticky: Option<bool>,
    pub always_on_top: Option<bool>,
    pub snap: Option<SnapZone>,
    pub initial_state: Option<WindowState>,
    pub min_w: Option<i32>,
    pub min_h: Option<i32>,
    pub opacity_milli: Option<u32>,
    pub layer: Option<StackLayer>,
    pub focus_on_open: Option<bool>,
    pub follow_on_open: Option<bool>,
    pub rect: Option<Geo>,
    /// Names of rules that matched, in application order.
    pub matched_rules: Vec<String>,
    /// Indices (into `RuleSet::rules`) of matched rules, same
    /// order: the unambiguous identity `mark_fired` uses, since
    /// distinct rules may share a name.
    pub matched_indices: Vec<usize>,
    /// Human-readable per-field provenance, e.g.
    /// "workspace <- rule 'Chat to 3'".
    pub trace: Vec<String>,
    /// Seal set only by [`RuleSet::resolve`] over the matched
    /// indices/names (proof13): a hand-forged placement must
    /// not consume once-rules via [`RuleSet::mark_fired`].
    /// Private, so exhaustive literals outside this module no
    /// longer compile; `..Default::default()` in-module and
    /// field mutation still work, but tampering with the
    /// matched set breaks the seal.
    seal: u64,
}

/// FNV-1a over the set identity, matched indices/names, and
/// every resolved action field + trace (proof14: tampering
/// with actions after resolve, or presenting the resolution
/// to a different RuleSet with same name/index, still
/// consumed once-rules). 0 is the unsealed value.
fn resolution_seal(set_id: u64, rules: &[WindowRule], resolved: &ResolvedPlacement) -> u64 {
    if resolved.matched_indices.is_empty() && resolved.matched_rules.is_empty() {
        return 0;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |bytes: &[u8]| {
        for b in bytes {
            hash ^= u64::from(*b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    mix(&set_id.to_le_bytes());
    // Bind both lengths: zip alone would ignore an appended
    // index (or name) past the shorter vec, leaving the seal
    // intact over a matched set resolve never produced.
    mix(&resolved.matched_indices.len().to_le_bytes());
    mix(&resolved.matched_rules.len().to_le_bytes());
    for (index, name) in resolved.matched_indices.iter().zip(&resolved.matched_rules) {
        mix(&index.to_le_bytes());
        mix(name.as_bytes());
        mix(&[0xff]);
        // Bind the matched rule's contents (proof21): swapping
        // or reordering `rules` (pub) between resolve and
        // mark_fired must not transfer once-consumption to a
        // rule that never matched. Debug covers every field.
        match rules.get(*index) {
            Some(rule) => mix(format!("{rule:?}").as_bytes()),
            None => mix(&[0xfd]),
        }
        mix(&[0xfc]);
    }
    // Debug form covers every action field deterministically.
    let actions = format!(
        "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}",
        resolved.workspace,
        resolved.monitor,
        resolved.floating,
        resolved.sticky,
        resolved.always_on_top,
        resolved.snap,
        resolved.initial_state,
        resolved.min_w,
        resolved.min_h,
        resolved.opacity_milli,
        resolved.layer,
        resolved.focus_on_open,
        resolved.follow_on_open,
        resolved.rect,
    );
    mix(actions.as_bytes());
    for line in &resolved.trace {
        mix(line.as_bytes());
        mix(&[0xfe]);
    }
    hash.max(1)
}

fn next_set_id() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

impl ResolvedPlacement {
    /// True when no rule matched (caller uses plain defaults).
    pub fn is_empty(&self) -> bool {
        self.matched_rules.is_empty()
    }
}

/// A set of rules plus once-rule firing state.
#[derive(Clone, Debug)]
pub struct RuleSet {
    pub rules: Vec<WindowRule>,
    fired_once: Vec<String>,
    fired_once_idx: Vec<usize>,
    /// Identity bound into resolution seals (proof14).
    /// Clones share identity; independently built sets differ.
    set_id: u64,
}

impl Default for RuleSet {
    fn default() -> Self {
        RuleSet {
            rules: Vec::new(),
            fired_once: Vec::new(),
            fired_once_idx: Vec::new(),
            set_id: next_set_id(),
        }
    }
}

impl RuleSet {
    pub fn new(rules: Vec<WindowRule>) -> RuleSet {
        // Cap enabled and disabled separately (proof19):
        // truncating the raw list let disabled junk crowd
        // out an enabled rule past the cap.
        let (mut enabled, mut disabled) = (0usize, 0usize);
        let rules: Vec<WindowRule> = rules
            .into_iter()
            .filter(|r| {
                let count = if r.enabled {
                    &mut enabled
                } else {
                    &mut disabled
                };
                *count += 1;
                *count <= MAX_RULES
            })
            .collect();
        RuleSet {
            rules,
            fired_once: Vec::new(),
            fired_once_idx: Vec::new(),
            set_id: next_set_id(),
        }
    }

    pub fn validate_all(&self) -> Vec<RuleDiagnostic> {
        // `rules` is pub: a forged oversized vec must not
        // make validation unbounded (proof19). Cap enabled and
        // disabled separately (proof21, mirroring `new`/
        // `resolve`): a raw take let disabled junk crowd an
        // enabled invalid rule out of validation while
        // `resolve` still used it.
        let (mut enabled, mut disabled) = (0usize, 0usize);
        let mut out: Vec<RuleDiagnostic> = self
            .rules
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                let count = if r.enabled {
                    &mut enabled
                } else {
                    &mut disabled
                };
                *count += 1;
                *count <= MAX_RULES
            })
            .flat_map(|(i, r)| validate_rule(i, r))
            .collect();
        // Duplicate once-rule names are ambiguous in the UI and
        // in name-based reporting; flag every later duplicate.
        let (mut enabled, mut disabled) = (0usize, 0usize);
        let selected: Vec<usize> = self
            .rules
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                let count = if r.enabled {
                    &mut enabled
                } else {
                    &mut disabled
                };
                *count += 1;
                *count <= MAX_RULES
            })
            .map(|(i, _)| i)
            .collect();
        for &i in &selected {
            let r = &self.rules[i];
            if r.once
                && selected
                    .iter()
                    .filter(|&&j| j < i)
                    .any(|&j| self.rules[j].once && self.rules[j].name == r.name)
            {
                out.push(RuleDiagnostic {
                    rule_index: i,
                    message: "duplicate once-rule name; rename so firing state is unambiguous"
                        .to_string(),
                });
            }
        }
        out
    }

    /// Resolve rules for a window that is about to open.
    /// Once-rules that already fired are skipped. This does
    /// not mark anything fired; call [`RuleSet::mark_fired`]
    /// with the result after actually placing the window, so
    /// a preview resolution cannot consume a once-rule.
    pub fn resolve(&self, app: &str, title: &str) -> ResolvedPlacement {
        // Consider at most MAX_RULES enabled rules even
        // when the pub vec was forged past the cap
        // (proof19); disabled rules never match.
        let mut considered = 0usize;
        let mut matching: Vec<(usize, &WindowRule)> = Vec::new();
        for (i, r) in self.rules.iter().enumerate() {
            if !r.enabled {
                continue;
            }
            considered += 1;
            if considered > MAX_RULES {
                break;
            }
            if r.matches(app, title) && !(r.once && self.fired_once_idx.contains(&i)) {
                matching.push((i, r));
            }
        }
        // Stable sort by priority: equal priorities keep list
        // order, and later application wins per-field.
        matching.sort_by_key(|(_, r)| r.priority);
        let mut out = ResolvedPlacement::default();
        for (i, rule) in matching {
            out.matched_rules.push(display_rule_name(&rule.name));
            out.matched_indices.push(i);
            merge_rule(&mut out, rule);
        }
        out.seal = resolution_seal(self.set_id, &self.rules, &out);
        out
    }

    /// Record that the once-rules in a resolution have fired.
    pub fn mark_fired(&mut self, resolved: &ResolvedPlacement) {
        // Only a placement `resolve` actually produced (seal
        // intact over its matched set) may consume once-rules;
        // a forged or tampered one is ignored (proof13).
        if resolved.seal != resolution_seal(self.set_id, &self.rules, resolved) {
            return;
        }
        if !resolved.matched_indices.is_empty() {
            // Identity by index: distinct once-rules sharing a
            // name fire independently.
            for &i in &resolved.matched_indices {
                if let Some(rule) = self.rules.get(i) {
                    if rule.once && !self.fired_once_idx.contains(&i) {
                        self.fired_once_idx.push(i);
                        let name = display_rule_name(&rule.name);
                        if !self.fired_once.contains(&name) {
                            self.fired_once.push(name);
                        }
                    }
                }
            }
            return;
        }
        // Hand-built resolution without indices: name fallback.
        for name in &resolved.matched_rules {
            if self.rules.iter().any(|r| &r.name == name && r.once)
                && !self.fired_once.contains(name)
            {
                self.fired_once.push(name.clone());
            }
        }
    }

    /// Re-arm every once-rule (e.g. at session start).
    pub fn rearm_once(&mut self) {
        self.fired_once.clear();
        self.fired_once_idx.clear();
    }

    pub fn fired_once(&self) -> &[String] {
        &self.fired_once
    }
}

fn merge_rule(out: &mut ResolvedPlacement, rule: &WindowRule) {
    let a = &rule.actions;
    macro_rules! take {
        ($field:ident) => {
            if let Some(v) = &a.$field {
                out.$field = Some(v.clone());
                out.trace.push(format!(
                    "{} <- rule '{}'",
                    stringify!($field),
                    display_rule_name(&rule.name)
                ));
            }
        };
    }
    take!(workspace);
    take!(monitor);
    take!(floating);
    take!(sticky);
    take!(always_on_top);
    take!(snap);
    take!(initial_state);
    take!(layer);
    take!(focus_on_open);
    take!(follow_on_open);
    take!(rect);
    // Minimum sizes merge by maximum floor, not last-wins:
    // a rule demanding at least 800px wide is a constraint,
    // and a later rule asking 400 must not silently shrink it.
    if let Some(v) = a.min_w {
        let v = v.clamp(1, 16384);
        if out.min_w.is_none_or(|cur| v > cur) {
            out.min_w = Some(v);
            out.trace
                .push(format!("min_w <- rule '{}'", display_rule_name(&rule.name)));
        }
    }
    if let Some(v) = a.min_h {
        let v = v.clamp(1, 16384);
        if out.min_h.is_none_or(|cur| v > cur) {
            out.min_h = Some(v);
            out.trace
                .push(format!("min_h <- rule '{}'", display_rule_name(&rule.name)));
        }
    }
    if let Some(v) = a.opacity_milli {
        out.opacity_milli = Some(v.clamp(100, 1000));
        out.trace.push(format!(
            "opacity_milli <- rule '{}'",
            display_rule_name(&rule.name)
        ));
    }
}

/// Resolve a workspace target against the live model.
/// Returns `None` when the named/indexed workspace does not
/// exist (caller keeps the current workspace and should
/// surface the miss, not invent a workspace silently).
pub fn resolve_workspace(wm: &Wm, target: &WorkspaceTarget, monitor: u64) -> Option<u64> {
    match target {
        WorkspaceTarget::Name(name) => {
            // Exact name only; duplicate names are ambiguous
            // and resolve to nothing (proof170).
            let mut hits = wm.workspaces.iter().filter(|w| &w.name == name);
            match (hits.next(), hits.next()) {
                (Some(w), None) => Some(w.id),
                _ => None,
            }
        }
        WorkspaceTarget::Index(n) => {
            if *n == 0 {
                None
            } else {
                wm.workspaces.get(n - 1).map(|w| w.id)
            }
        }
        WorkspaceTarget::Current => wm.monitor(monitor).map(|m| m.workspace),
    }
}

/// Resolve a monitor target. `pointer_monitor` is the monitor
/// under the pointer if the caller knows it.
pub fn resolve_monitor(
    wm: &Wm,
    target: MonitorTarget,
    pointer_monitor: Option<u64>,
    workspace: Option<u64>,
) -> Option<u64> {
    match target {
        MonitorTarget::Primary => wm.primary_monitor().map(|m| m.id),
        MonitorTarget::Index(n) => wm.monitors.get(n).map(|m| m.id),
        MonitorTarget::Pointer => pointer_monitor
            .filter(|id| wm.monitor(*id).is_some())
            .or_else(|| wm.primary_monitor().map(|m| m.id)),
        MonitorTarget::WorkspaceMonitor => workspace
            .and_then(|ws| wm.monitors.iter().find(|m| m.workspace == ws))
            .map(|m| m.id)
            .or_else(|| wm.primary_monitor().map(|m| m.id)),
    }
}

/// What applying a resolution actually changed, for logging
/// and for the caller to act on focus/follow requests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApplyReport {
    pub workspace: Option<u64>,
    pub monitor: Option<u64>,
    pub workspace_missing: bool,
    pub monitor_missing: bool,
    pub want_focus: bool,
    pub want_follow: bool,
    pub opacity_milli: Option<u32>,
    pub layer: Option<StackLayer>,
}

/// Apply a resolved placement to a model window. Workspace /
/// monitor moves go through the model's own methods so
/// retile and MRU invariants hold. Snap beats floating (see
/// validation). Focus/follow are *reported*, not performed:
/// only the caller knows whether stealing focus is right
/// right now (see `placement::focus_decision`).
pub fn apply_to_window(
    wm: &mut Wm,
    window_id: u64,
    resolved: &ResolvedPlacement,
    pointer_monitor: Option<u64>,
) -> ApplyReport {
    let mut report = ApplyReport {
        want_focus: resolved.focus_on_open.unwrap_or(false),
        want_follow: resolved.follow_on_open.unwrap_or(false),
        // Forged pub fields clamp like merge_rule (proof22):
        // an unsealed resolution must not report opacity
        // beyond the representable milli range.
        opacity_milli: resolved.opacity_milli.map(|v| v.clamp(100, 1000)),
        layer: resolved.layer,
        ..Default::default()
    };
    if wm.window(window_id).is_none() {
        // Nothing applied: no focus/follow wants either.
        return ApplyReport::default();
    }
    // Monitor first, so a workspace-current target reads the
    // right monitor and rect clamping uses the right area.
    let mut monitor_id = wm.window(window_id).map(|w| w.monitor);
    if let Some(mt) = resolved.monitor {
        let ws_hint = resolved
            .workspace
            .as_ref()
            .and_then(|t| resolve_workspace(wm, t, monitor_id.unwrap_or(0)));
        match resolve_monitor(wm, mt, pointer_monitor, ws_hint) {
            Some(mid) => {
                if wm.move_window_to_monitor(window_id, mid).is_ok() {
                    report.monitor = Some(mid);
                    monitor_id = Some(mid);
                }
            }
            None => report.monitor_missing = true,
        }
    }
    if let Some(wt) = &resolved.workspace {
        match resolve_workspace(wm, wt, monitor_id.unwrap_or(0)) {
            Some(wsid) => {
                if wm.move_window_to_workspace(window_id, wsid).is_ok() {
                    report.workspace = Some(wsid);
                }
            }
            None => report.workspace_missing = true,
        }
    }
    if let Some(w) = wm.window_mut(window_id) {
        if let Some(v) = resolved.sticky {
            w.sticky = v;
        }
        if let Some(v) = resolved.always_on_top {
            w.always_on_top = v;
        }
        if let Some(v) = resolved.min_w {
            w.min_w = w.min_w.max(v.clamp(1, 16384));
        }
        if let Some(v) = resolved.min_h {
            w.min_h = w.min_h.max(v.clamp(1, 16384));
        }
        if let Some(rect) = resolved.rect {
            w.rect = rect.sanitized();
            w.placement = Placement::Floating;
        }
    }
    // Initial state first (proof24): restoring a minimized
    // window to Normal is what makes the snap below
    // possible; snapping first silently dropped it.
    if let Some(state) = resolved.initial_state {
        // Minimized + focus/follow is contradictory;
        // validation flags it, apply drops both requests.
        if state == WindowState::Minimized {
            report.want_focus = false;
            report.want_follow = false;
        }
        if wm.set_state(window_id, state).is_err() {
            report.want_focus = false;
            report.want_follow = false;
        }
    }
    if let Some(zone) = resolved.snap {
        if wm.snap(window_id, zone).is_err() {
            // Placement did not happen (e.g. minimized): do
            // not claim focus/follow for it (proof22).
            report.want_focus = false;
            report.want_follow = false;
        }
    } else if let Some(floating) = resolved.floating {
        if wm.set_floating(window_id, floating).is_err() {
            report.want_focus = false;
            report.want_follow = false;
        }
    }
    // Follow needs a workspace that exists and was targeted
    // (proof23): a missing/unresolved target cannot be
    // followed to.
    if report.workspace_missing || resolved.workspace.is_none() {
        report.want_follow = false;
    }
    // Clamp an explicit rect into the final monitor work
    // area, unless a fullscreen/maximized state owns the
    // geometry (clamping would shrink it back).
    if resolved.rect.is_some()
        && !matches!(
            resolved.initial_state,
            Some(WindowState::Fullscreen) | Some(WindowState::Maximized)
        )
    {
        if let Some(mid) = monitor_id {
            if let Some(area) = wm.monitor(mid).map(|m| m.work_area) {
                if let Some(w) = wm.window_mut(window_id) {
                    w.rect = w.rect.clamped_inside(area);
                }
            }
        }
    }
    report
}

/// Convenience: does this window (already open) match a rule?
/// Used by "apply rules to existing windows" sweeps.
pub fn window_matches(rule: &WindowRule, window: &Window) -> bool {
    rule.matches(&window.app, &window.title)
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_exact_pattern_truncation_never_false_matches() {
        assert!(!Pattern::exact(&"a".repeat(MAX_PATTERN_CHARS + 1))
            .matches(&"a".repeat(MAX_PATTERN_CHARS)));
        assert!(!Pattern::exact(&"a".repeat(MAX_SUBJECT_CHARS))
            .matches(&"a".repeat(MAX_SUBJECT_CHARS + 1)));
        assert!(!Pattern::new(MatchKind::Suffix, "end")
            .matches(&format!("{}endx", "a".repeat(MAX_SUBJECT_CHARS))));
        assert!(Pattern::exact("firefox").matches("Firefox"));
    }

    #[test]
    fn proof8_apply_fullscreen_rect_not_clamped_and_missing_window_no_wants() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        let mon_rect = wm.monitor(wm.window(id).unwrap().monitor).unwrap().rect;
        let resolved = ResolvedPlacement {
            rect: Some(Geo::new(10, 10, 400, 300)),
            initial_state: Some(WindowState::Fullscreen),
            ..Default::default()
        };
        apply_to_window(&mut wm, id, &resolved, None);
        assert_eq!(wm.window(id).unwrap().state, WindowState::Fullscreen);
        assert_eq!(wm.window(id).unwrap().rect, mon_rect);
        let resolved = ResolvedPlacement {
            focus_on_open: Some(true),
            follow_on_open: Some(true),
            ..Default::default()
        };
        let report = apply_to_window(&mut wm, 999_999, &resolved, None);
        assert!(!report.want_focus && !report.want_follow);
    }
    use super::*;
    use crate::model::demo_wm;

    #[test]
    fn glob_basics() {
        assert!(glob_match("*", "anything"));
        assert!(glob_match("*", ""));
        assert!(glob_match("a*c", "abc"));
        assert!(glob_match("a*c", "ac"));
        assert!(!glob_match("a*c", "ab"));
        assert!(glob_match("?.rs", "a.rs"));
        assert!(!glob_match("?.rs", "ab.rs"));
        assert!(glob_match("*Terminal*", "Crabby Terminal"));
        assert!(!glob_match("*terminal*", "Crabby Terminal")); // case-sensitive here
        assert!(glob_match("a**b", "ab"));
        assert!(glob_match("", ""));
        assert!(!glob_match("", "x"));
        assert!(glob_match("*a*a*a*b", "aaaaaaaaaaaaaaaaaaaab"));
        assert!(!glob_match("*a*a*a*b", "aaaaaaaaaaaaaaaaaaaa"));
    }

    #[test]
    fn pattern_kinds_and_case() {
        assert!(Pattern::exact("firefox").matches("Firefox"));
        assert!(!Pattern::exact("firefox")
            .case_sensitive(true)
            .matches("Firefox"));
        assert!(Pattern::contains("term").matches("Crabby Terminal"));
        assert!(Pattern::new(MatchKind::Prefix, "crabby").matches("Crabby Mail"));
        assert!(Pattern::new(MatchKind::Suffix, ".rs").matches("main.rs"));
        assert!(!Pattern::contains("").matches("anything"));
        assert!(Pattern::glob("*.rs").matches("MAIN.RS"));
    }

    #[test]
    fn hostile_pattern_is_bounded() {
        let p = Pattern::glob(&"*a".repeat(5000));
        assert!(p.text.chars().count() <= MAX_PATTERN_CHARS);
        let subject = "a".repeat(100_000);
        // Must terminate quickly; result may be either way.
        let _ = p.matches(&subject);
    }

    fn chat_rule() -> WindowRule {
        WindowRule::new("Chat to 3")
            .app(Pattern::contains("chat"))
            .actions(RuleActions {
                workspace: Some(WorkspaceTarget::Index(3)),
                floating: Some(false),
                ..Default::default()
            })
    }

    #[test]
    fn resolve_merges_per_field_by_priority() {
        let low = WindowRule::new("low")
            .app(Pattern::glob("*"))
            .priority(1)
            .actions(RuleActions {
                floating: Some(true),
                opacity_milli: Some(900),
                min_w: Some(800),
                ..Default::default()
            });
        let high = chat_rule().priority(10);
        let set = RuleSet::new(vec![high, low]);
        let r = set.resolve("Crabby Chat", "general");
        assert_eq!(r.matched_rules, vec!["low", "Chat to 3"]);
        assert_eq!(r.workspace, Some(WorkspaceTarget::Index(3)));
        assert_eq!(r.floating, Some(false)); // high priority wins
        assert_eq!(r.opacity_milli, Some(900)); // untouched field survives
        assert_eq!(r.min_w, Some(800));
        assert!(r.trace.iter().any(|t| t.contains("workspace")));
    }

    #[test]
    fn min_size_merges_by_maximum() {
        let a = WindowRule::new("a").actions(RuleActions {
            min_w: Some(800),
            ..Default::default()
        });
        let b = WindowRule::new("b").priority(5).actions(RuleActions {
            min_w: Some(400),
            ..Default::default()
        });
        let r = RuleSet::new(vec![a, b]).resolve("x", "y");
        assert_eq!(r.min_w, Some(800));
    }

    #[test]
    fn no_match_is_empty() {
        let set = RuleSet::new(vec![chat_rule()]);
        assert!(set.resolve("editor", "main.rs").is_empty());
    }

    #[test]
    fn disabled_rule_never_matches() {
        let mut r = chat_rule();
        r.enabled = false;
        assert!(RuleSet::new(vec![r]).resolve("chat", "x").is_empty());
    }

    #[test]
    fn once_rule_fires_once() {
        let rule = WindowRule::new("once").once(true).actions(RuleActions {
            floating: Some(true),
            ..Default::default()
        });
        let mut set = RuleSet::new(vec![rule]);
        let first = set.resolve("a", "b");
        assert_eq!(first.matched_rules.len(), 1);
        // Preview resolve does not consume it.
        assert_eq!(set.resolve("a", "b").matched_rules.len(), 1);
        set.mark_fired(&first);
        assert!(set.resolve("a", "b").is_empty());
        set.rearm_once();
        assert_eq!(set.resolve("a", "b").matched_rules.len(), 1);
    }

    #[test]
    fn validation_flags_problems() {
        let bad = WindowRule::new("").actions(RuleActions {
            workspace: Some(WorkspaceTarget::Index(0)),
            opacity_milli: Some(50),
            snap: Some(SnapZone::LeftHalf),
            floating: Some(true),
            follow_on_open: Some(true),
            ..Default::default()
        });
        let diags = validate_rule(0, &bad);
        assert!(diags.len() >= 5, "{diags:?}");
        assert!(validate_rule(0, &chat_rule()).is_empty());
    }

    #[test]
    fn apply_moves_window_and_reports_focus() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        let resolved = RuleSet::new(vec![WindowRule::new("r").app(Pattern::glob("*")).actions(
            RuleActions {
                workspace: Some(WorkspaceTarget::Index(2)),
                sticky: Some(true),
                always_on_top: Some(true),
                focus_on_open: Some(true),
                min_w: Some(640),
                ..Default::default()
            },
        )])
        .resolve("anything", "t");
        let report = apply_to_window(&mut wm, id, &resolved, None);
        assert!(report.want_focus);
        assert!(!report.workspace_missing);
        let w = wm.window(id).unwrap();
        assert_eq!(Some(w.workspace), report.workspace);
        assert!(w.sticky && w.always_on_top);
        assert!(w.min_w >= 640);
    }

    #[test]
    fn apply_missing_workspace_is_reported_not_invented() {
        let mut wm = demo_wm();
        let before = wm.workspaces.len();
        let id = wm.windows[0].id;
        let resolved = ResolvedPlacement {
            workspace: Some(WorkspaceTarget::Name("no such place".into())),
            ..Default::default()
        };
        let report = apply_to_window(&mut wm, id, &resolved, None);
        assert!(report.workspace_missing);
        assert_eq!(wm.workspaces.len(), before);
    }

    #[test]
    fn workspace_by_name_exact_only() {
        let wm = demo_wm();
        let name = wm.workspaces[1].name.clone();
        let got = resolve_workspace(
            &wm,
            &WorkspaceTarget::Name(name.to_uppercase()),
            wm.monitors[0].id,
        );
        assert_eq!(got, None); // proof170: exact name only
        assert_eq!(
            resolve_workspace(&wm, &WorkspaceTarget::Name(name), wm.monitors[0].id),
            Some(wm.workspaces[1].id)
        );
    }

    #[test]
    fn monitor_targets_resolve() {
        let wm = demo_wm();
        let primary = wm.primary_monitor().unwrap().id;
        assert_eq!(
            resolve_monitor(&wm, MonitorTarget::Primary, None, None),
            Some(primary)
        );
        assert_eq!(
            resolve_monitor(&wm, MonitorTarget::Index(99), None, None),
            None
        );
        // Pointer fallback to primary when unknown/stale.
        assert_eq!(
            resolve_monitor(&wm, MonitorTarget::Pointer, Some(999_999), None),
            Some(primary)
        );
    }

    #[test]
    fn snap_beats_floating_at_apply() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        let resolved = ResolvedPlacement {
            snap: Some(SnapZone::LeftHalf),
            floating: Some(true),
            ..Default::default()
        };
        apply_to_window(&mut wm, id, &resolved, None);
        assert_eq!(
            wm.window(id).unwrap().placement,
            Placement::Snapped(SnapZone::LeftHalf)
        );
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_non_once_rule_cannot_consume_same_named_once_rule() {
        let a = WindowRule::new("X").app(Pattern::contains("aaa"));
        let b = WindowRule::new("X")
            .app(Pattern::contains("bbb"))
            .once(true);
        let mut set = RuleSet::new(vec![a, b]);
        let r = set.resolve("aaa", "t");
        set.mark_fired(&r);
        let r2 = set.resolve("bbb", "t");
        assert_eq!(
            r2.matched_rules,
            vec!["X".to_string()],
            "once rule consumed by namesake"
        );
        set.mark_fired(&r2);
        assert!(set.resolve("bbb", "t").is_empty());
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    #[test]
    fn proof9_truncated_prefix_contains_glob_never_false_match() {
        let a256 = "a".repeat(256);
        // Full patterns would not match these subjects; only
        // their 256-char prefixes do.
        assert!(!Pattern::new(MatchKind::Prefix, &format!("{a256}b")).matches(&format!("{a256}c")));
        assert!(!Pattern::contains(&format!("{a256}b")).matches(&a256));
        assert!(!Pattern::glob(&format!("{a256}b*")).matches(&a256));
        // Forged over-cap pattern text (truncated flag lied).
        let forged = Pattern {
            kind: MatchKind::Contains,
            text: "x".repeat(5000),
            case_sensitive: false,
            truncated: false,
        };
        assert!(!forged.matches(&"x".repeat(300)));
        // A pattern exactly at the cap still matches honestly.
        assert!(Pattern::new(MatchKind::Prefix, &a256).matches(&format!("{a256}b")));
    }
    #[test]
    fn proof9_glob_match_refuses_over_cap_inputs() {
        let pat = format!("{}*", "a".repeat(MAX_PATTERN_CHARS));
        assert!(!glob_match(&pat, &"a".repeat(MAX_PATTERN_CHARS)));
        let subj = "a".repeat(MAX_SUBJECT_CHARS + 1);
        assert!(!glob_match("*", &subj));
        assert!(glob_match("a*", "abc"));
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_forged_resolution_cannot_consume_once_rule() {
        let rule = WindowRule::new("once")
            .app(Pattern::exact("Firefox"))
            .once(true);
        let mut set = RuleSet::new(vec![rule]);
        let forged = ResolvedPlacement {
            matched_indices: vec![0],
            ..Default::default()
        };
        set.mark_fired(&forged);
        assert_eq!(
            set.resolve("Firefox", "").matched_indices,
            vec![0],
            "forged resolution consumed the once-rule"
        );
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_seal_binds_actions_and_ruleset_identity() {
        let rule = || {
            WindowRule::new("once")
                .app(Pattern::exact("Firefox"))
                .once(true)
        };
        let mut set = RuleSet::new(vec![rule()]);
        let mut resolved = set.resolve("Firefox", "");
        resolved.opacity_milli = Some(500);
        set.mark_fired(&resolved);
        assert_eq!(
            set.resolve("Firefox", "").matched_indices,
            vec![0],
            "tampered actions consumed once-rule"
        );
        // Same name/index in a different set must not consume it.
        let mut other = RuleSet::new(vec![rule()]);
        let resolved = set.resolve("Firefox", "");
        other.mark_fired(&resolved);
        assert_eq!(
            other.resolve("Firefox", "").matched_indices,
            vec![0],
            "cross-set resolution consumed once-rule"
        );
    }
}

#[cfg(test)]
mod proof80_tests {
    use super::*;

    #[test]
    fn proof80_direct_pattern_over_cap_or_format_never_matches() {
        let long = "a".repeat(MAX_PATTERN_CHARS + 44);
        let p = Pattern {
            kind: MatchKind::Exact,
            text: long.clone(),
            case_sensitive: false,
            truncated: false,
        };
        assert!(!p.matches(&long), "over-cap direct pattern must not match");
        assert!(
            !Pattern::exact(&long).matches(&"a".repeat(MAX_PATTERN_CHARS)),
            "truncated pattern must not match its own prefix"
        );
        let spoof = Pattern {
            kind: MatchKind::Contains,
            text: "ch\u{202e}at".into(),
            case_sensitive: false,
            truncated: false,
        };
        assert!(!spoof.matches("ch\u{202e}at"));
        assert!(!Pattern::contains("chat").matches("ch\u{202e}at"));
    }

    #[test]
    fn proof80_resolve_caps_rules_and_sanitizes_trace() {
        let mut set = RuleSet::new(vec![]);
        for i in 0..(MAX_RULES + 88) {
            set.rules.push(WindowRule::new(&format!("r{i}")));
        }
        let r = set.resolve("a", "b");
        assert!(
            r.matched_rules.len() <= MAX_RULES,
            "{}",
            r.matched_rules.len()
        );
        let evil =
            WindowRule::new("evil\nworkspace <- rule 'forged'\u{202e}").actions(RuleActions {
                sticky: Some(true),
                ..Default::default()
            });
        let r = RuleSet::new(vec![evil]).resolve("a", "b");
        assert!(
            r.trace
                .iter()
                .all(|t| !t.contains('\n') && !t.contains('\u{202e}')),
            "{:?}",
            r.trace
        );
        assert!(r
            .matched_rules
            .iter()
            .all(|t| !t.contains('\n') && !t.contains('\u{202e}')));
    }

    #[test]
    fn proof80_duplicate_once_names_fire_independently() {
        let a = WindowRule::new("once")
            .once(true)
            .app(Pattern::exact("aaa"))
            .actions(RuleActions {
                sticky: Some(true),
                ..Default::default()
            });
        let b = WindowRule::new("once")
            .once(true)
            .app(Pattern::exact("bbb"))
            .actions(RuleActions {
                sticky: Some(false),
                ..Default::default()
            });
        let mut set = RuleSet::new(vec![a, b]);
        assert!(
            set.validate_all()
                .iter()
                .any(|d| d.message.contains("duplicate")),
            "{:?}",
            set.validate_all()
        );
        let first = set.resolve("aaa", "t");
        assert_eq!(first.matched_rules.len(), 1);
        set.mark_fired(&first);
        assert!(set.resolve("aaa", "t").is_empty());
        assert_eq!(
            set.resolve("bbb", "t").matched_rules.len(),
            1,
            "distinct once-rule sharing a name must not be consumed"
        );
    }

    #[test]
    fn proof80_validate_flags_format_and_padded_names() {
        let rule = WindowRule::new("ok\u{202e}")
            .app(Pattern::contains("ch\u{200b}at"))
            .actions(RuleActions {
                workspace: Some(WorkspaceTarget::Name(" Code ".into())),
                ..Default::default()
            });
        let diags = validate_rule(0, &rule);
        assert!(diags.len() >= 3, "{diags:?}");
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_seal_binds_appended_matched_index_and_name() {
        // Rule 0 matches Firefox (not once); rule 1 is a
        // once-rule for Chrome that this resolution never
        // matched. Appending its index after resolve must
        // break the seal, not consume it via mark_fired.
        let mut set = RuleSet::new(vec![
            WindowRule::new("ff").app(Pattern::exact("Firefox")),
            WindowRule::new("chrome-once")
                .app(Pattern::exact("Chrome"))
                .once(true),
        ]);
        let mut resolved = set.resolve("Firefox", "");
        assert_eq!(resolved.matched_indices, vec![0]);
        resolved.matched_indices.push(1);
        set.mark_fired(&resolved);
        assert_eq!(
            set.resolve("Chrome", "").matched_indices,
            vec![1],
            "appended unmatched index consumed the once-rule"
        );
        // Appending only a name (indices untouched) must
        // likewise break the seal: the matched set the seal
        // covers is indices *and* names, at full length.
        let mut resolved = set.resolve("Firefox", "");
        resolved.matched_rules.push("chrome-once".into());
        assert_ne!(
            resolved.seal,
            resolution_seal(set.set_id, &set.rules, &resolved),
            "appended matched name left the seal intact"
        );
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_disabled_rules_do_not_crowd_out_enabled_rule() {
        // Truncation ran before filtering: 512 disabled junk
        // rules silently dropped the enabled rule after them.
        let mut rules: Vec<WindowRule> = (0..MAX_RULES)
            .map(|i| {
                let mut rule = WindowRule::new(&format!("junk{i}")).app(Pattern::exact("junk"));
                rule.enabled = false;
                rule
            })
            .collect();
        rules.push(WindowRule::new("real").app(Pattern::exact("firefox")));
        let set = RuleSet::new(rules);
        let resolved = set.resolve("firefox", "title");
        assert_eq!(resolved.matched_rules, vec!["real".to_string()]);
    }

    #[test]
    fn proof19_forged_oversized_rules_vec_is_bounded_in_resolve() {
        // `rules` is pub: pushing past MAX_RULES after
        // construction made resolve scan/clone unboundedly.
        let mut set = RuleSet::new(vec![WindowRule::new("real").app(Pattern::exact("firefox"))]);
        for i in 0..(MAX_RULES + 100) {
            set.rules
                .push(WindowRule::new(&format!("junk{i}")).app(Pattern::exact("firefox")));
        }
        let resolved = set.resolve("firefox", "title");
        assert!(
            resolved.matched_rules.len() <= MAX_RULES,
            "resolve matched {} rules past the cap",
            resolved.matched_rules.len()
        );
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_resolution_seal_binds_matched_rule_contents() {
        let mut rs = RuleSet::new(vec![WindowRule::new("once")
            .app(Pattern::exact("firefox"))
            .once(true)]);
        let resolved = rs.resolve("firefox", "");
        assert_eq!(resolved.matched_rules.len(), 1);
        rs.rules[0] = WindowRule::new("once")
            .app(Pattern::exact("chrome"))
            .once(true);
        rs.mark_fired(&resolved);
        assert_eq!(
            rs.resolve("chrome", "").matched_rules.len(),
            1,
            "stale resolution consumed the replacement rule"
        );
    }
    #[test]
    fn proof21_validate_all_reaches_enabled_rule_past_disabled_junk() {
        let mut rs = RuleSet::new(vec![]);
        for i in 0..(MAX_RULES * 2) {
            let mut r = WindowRule::new(&format!("off{i}")).app(Pattern::exact("x"));
            r.enabled = false;
            rs.rules.push(r);
        }
        // No app/title pattern: validate_rule flags it.
        rs.rules.push(WindowRule::new("bad"));
        assert!(
            !rs.validate_all().is_empty(),
            "enabled invalid rule past disabled junk validated clean"
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_forged_resolution_fields_clamped_and_failed_snap_not_focus() {
        let mut wm = crate::model::demo_wm();
        let id = wm.windows[0].id;
        let _ = wm.set_state(id, WindowState::Minimized);
        let forged = ResolvedPlacement {
            snap: Some(SnapZone::LeftHalf),
            min_w: Some(i32::MAX),
            min_h: Some(i32::MAX),
            opacity_milli: Some(u32::MAX),
            focus_on_open: Some(true),
            ..Default::default()
        };
        let report = apply_to_window(&mut wm, id, &forged, None);
        assert!(
            wm.window(id).unwrap().min_w <= 16384,
            "min_w forged: {}",
            wm.window(id).unwrap().min_w
        );
        assert!(wm.window(id).unwrap().min_h <= 16384);
        assert_eq!(report.opacity_milli, Some(1000));
        assert!(
            !report.want_focus,
            "snap failed (minimized) but focus claimed"
        );
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    use crate::model::demo_wm;
    #[test]
    fn proof23_follow_dropped_when_workspace_missing() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        let resolved = ResolvedPlacement {
            workspace: Some(WorkspaceTarget::Name("no such place".into())),
            follow_on_open: Some(true),
            ..Default::default()
        };
        let report = apply_to_window(&mut wm, id, &resolved, None);
        assert!(report.workspace_missing);
        assert!(!report.want_follow, "follow claimed to a missing workspace");
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    use crate::demo_wm;
    #[test]
    fn proof24_rules_snap_applies_after_initial_state_restore() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        wm.set_state(id, WindowState::Minimized).unwrap();
        let resolved = ResolvedPlacement {
            snap: Some(SnapZone::LeftHalf),
            initial_state: Some(WindowState::Normal),
            ..Default::default()
        };
        apply_to_window(&mut wm, id, &resolved, None);
        assert_eq!(
            wm.window(id).unwrap().placement,
            Placement::Snapped(SnapZone::LeftHalf),
            "snap silently dropped before restore"
        );
    }
}

#[cfg(test)]
mod proof96_tests {
    use super::*;
    #[test]
    fn proof96_canonical_extended_format_set() {
        // Narrow set missed these canonical (proof93/94/95) spoof chars.
        for c in [
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{180b}',
            '\u{180c}',
            '\u{180d}',
            '\u{180f}',
            '\u{2028}',
            '\u{2029}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{fffc}',
            '\u{1bca0}',
            '\u{1bca3}',
            '\u{1d173}',
            '\u{1d17a}',
            '\u{e0000}',
            '\u{e0002}',
            '\u{e001f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(is_format_char(c), "{c:?} must be refused/stripped");
        }
        assert!(!is_format_char('a'));
    }
}

#[cfg(test)]
mod proof110_tests {
    use super::*;
    #[test]
    fn proof110_canonical_parity_extra_format_set() {
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(is_format_char(c), "{c:?}");
        }
    }
}

#[cfg(test)]
mod proof170_tests {
    use super::*;
    use crate::model::demo_wm;
    #[test]
    fn proof170_match_kind_and_workspace_name_exact() {
        for bad in ["Exact", "EXACT", " exact"] {
            assert_eq!(MatchKind::from_label(bad), None, "{bad:?}");
        }
        let mut wm = demo_wm();
        let name = wm.workspaces[1].name.clone();
        let mon = wm.monitors[0].id;
        assert_eq!(
            resolve_workspace(&wm, &WorkspaceTarget::Name(name.clone()), mon),
            Some(wm.workspaces[1].id)
        );
        assert_eq!(
            resolve_workspace(&wm, &WorkspaceTarget::Name(name.to_uppercase()), mon),
            None
        );
        assert_eq!(
            resolve_workspace(&wm, &WorkspaceTarget::Name(format!(" {name}")), mon),
            None
        );
        wm.workspaces[0].name = name.clone();
        assert_eq!(
            resolve_workspace(&wm, &WorkspaceTarget::Name(name), mon),
            None,
            "duplicate names are ambiguous"
        );
    }
}
