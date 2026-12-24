//! Mail Leap-10: the local filter/rules engine (whole surface).
//!
//! What already existed and is *not* duplicated here: the
//! legacy store [`Rule`] (simple contains-conditions, applied
//! by [`crate::apply_rules`]), the Sieve language/evaluator
//! ([`crate::sieve`], server-side scripts), the bounded regex
//! engine ([`crate::regex`], reused for `Regex` patterns), and
//! sender authentication ([`crate::authentication`], Leap-8;
//! this module only *reads* its recorded verdicts). This
//! module is the richer local engine the legacy rule cannot
//! express:
//!
//! - conditions on sender / sender domain / recipients /
//!   subject / body / stored headers / message size /
//!   attachments (count, name, type, size) / authentication
//!   verdict and per-method results / flags / labels / dates /
//!   automated mail, with `Not` nesting, `All`/`Any` modes,
//!   and contains / is / starts-with / ends-with / glob
//!   (`*`/`?`, bounded, regex-free) / regex text matching;
//! - actions: move to folder/archive/spam, tag / remove tag,
//!   flag / unflag, mark read / unread, forward *plan*
//!   (recipients + subject recorded, never sent; optionally
//!   materialised as a local draft by the host, never queued),
//!   delete-to-trash (never permanent deletion), and
//!   stop-processing;
//! - explicit `priority` (lower runs first, stable for ties)
//!   plus per-rule stop-processing (a stop-processing *action*
//!   also truncates the rest of its own rule's action list);
//! - dry-run evaluation with a per-condition match
//!   explanation for every rule, simulating each matched
//!   rule's actions on a clone so later rules see the state
//!   they would actually see; body content is never echoed
//!   into explanations;
//! - validation and conflict detection (structural errors,
//!   contradictions inside a rule, potentially conflicting
//!   rule pairs, unreachable rules after an always-matching
//!   stop rule, folder checks against a store);
//! - versioned JSON import/export of the whole rule set
//!   (bounded, unknown kinds rejected, errors refuse import);
//! - lossless-as-possible conversion to/from the legacy
//!   store [`Rule`], with an explicit unmapped list instead
//!   of silent semantic changes.
//!
//! Case-insensitive text matching uses Unicode case folding
//! ([`fold_case`]: `ß`/`ss`, final sigma, ligatures), not just
//! lowercasing; the regex mode folds per character, so it
//! matches `straße` against `STRAßE` but cannot expand `ß` to
//! `ss`. Glob patterns support `\*`, `\?`, `\\` escapes for
//! literal metacharacters. Recipient conditions see To/Cc/Bcc;
//! body conditions scan the plain-text part, or the safe text
//! extracted from an HTML-only body. Moves to Sent/Outbox are
//! refused in dry-run and apply alike (rules may not file mail
//! as sent/queued), and an over-limit rule set runs nothing.
//!
//! Honest limits: header conditions see only the headers the
//! local store retains (see [`message_headers`]) — arbitrary
//! raw headers are not stored, so a condition on an unstored
//! header honestly never matches rather than guessing. Message
//! size is the stored-size estimate ([`message_size_bytes`]),
//! not the wire size. Nothing here sends, queues, uploads, or
//! permanently deletes mail; applying is a local-store edit
//! the host (or the agent facade, control-gated) requests.

use crate::authentication::{AuthResult, AuthVerdict};
use crate::{
    is_valid_email, parse_json, sanitize_display_text, Address, ComposeDraft, Condition, Folder,
    FolderKind, Json, MailStore, MatchMode, Message, Rule, RuleAction,
};

pub const MAX_FILTER_RULES: usize = 256;
pub const MAX_FILTER_CONDITIONS: usize = 32;
pub const MAX_FILTER_ACTIONS: usize = 16;
pub const MAX_PATTERN_CHARS: usize = 512;
pub const MAX_FORWARD_RECIPIENTS: usize = 10;
pub const MAX_RULE_SET_JSON_BYTES: usize = 1024 * 1024;
pub const MAX_BATCH_MESSAGES: usize = 5000;
/// Body text scanned by a body condition (chars). Beyond this
/// the condition honestly reports the bound in its explanation.
pub const MAX_BODY_SCAN_CHARS: usize = 262_144;
const MAX_NOT_DEPTH: usize = 4;

// ---------------- text matching ----------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextMatch {
    Contains,
    Is,
    StartsWith,
    EndsWith,
    /// `*` = any run, `?` = one char; whole-value match.
    /// Bounded iterative matcher, no regex engine involved.
    Glob,
    /// Existing bounded engine ([`crate::regex`]); unanchored.
    Regex,
}

impl TextMatch {
    pub fn as_str(self) -> &'static str {
        match self {
            TextMatch::Contains => "contains",
            TextMatch::Is => "is",
            TextMatch::StartsWith => "starts_with",
            TextMatch::EndsWith => "ends_with",
            TextMatch::Glob => "glob",
            TextMatch::Regex => "regex",
        }
    }
    pub fn parse(token: &str) -> Option<TextMatch> {
        Some(match token {
            "contains" => TextMatch::Contains,
            "is" => TextMatch::Is,
            "starts_with" => TextMatch::StartsWith,
            "ends_with" => TextMatch::EndsWith,
            "glob" => TextMatch::Glob,
            "regex" => TextMatch::Regex,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pattern {
    pub mode: TextMatch,
    pub text: String,
    pub case_insensitive: bool,
}

/// Unicode case folding for case-insensitive matching.
/// `to_lowercase` alone misses the folds mail users actually
/// hit: `ß` vs `ss`, Greek final sigma `ς` vs `σ`, ligatures
/// (`ﬀ` vs `ff`), long s, micro sign vs mu, and Greek symbol
/// variants. This is full folding (expansions included), so
/// it is only used where whole strings are compared.
pub fn fold_case(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            'ß' | 'ẞ' => out.push_str("ss"),
            'ς' => out.push('σ'),
            'ſ' => out.push('s'),
            'µ' => out.push('μ'),
            'ﬀ' => out.push_str("ff"),
            'ﬁ' => out.push_str("fi"),
            'ﬂ' => out.push_str("fl"),
            'ﬃ' => out.push_str("ffi"),
            'ﬄ' => out.push_str("ffl"),
            'ﬅ' | 'ﬆ' => out.push_str("st"),
            'ϐ' => out.push('β'),
            'ϑ' | 'ϴ' => out.push('θ'),
            'ϕ' => out.push('φ'),
            'ϖ' => out.push('π'),
            'ϰ' => out.push('κ'),
            'ϱ' => out.push('ρ'),
            'ϵ' => out.push('ε'),
            _ => out.extend(c.to_lowercase()),
        }
    }
    out
}

impl Pattern {
    pub fn contains(text: impl Into<String>) -> Pattern {
        Pattern {
            mode: TextMatch::Contains,
            text: text.into(),
            case_insensitive: true,
        }
    }
    pub fn new(mode: TextMatch, text: impl Into<String>) -> Pattern {
        Pattern {
            mode,
            text: text.into(),
            case_insensitive: true,
        }
    }
    pub fn describe(&self) -> String {
        format!(
            "{} {:?}{}",
            self.mode.as_str().replace('_', "-"),
            self.text,
            if self.case_insensitive {
                ""
            } else {
                " (case-sensitive)"
            }
        )
    }
    /// `Err` only for an unusable regex / over-bound value; the
    /// caller surfaces it in the explanation instead of
    /// treating it as a silent no-match.
    pub fn matches(&self, value: &str) -> Result<bool, String> {
        if self.text.is_empty() || self.text.chars().count() > MAX_PATTERN_CHARS {
            return Ok(false);
        }
        if self.mode == TextMatch::Regex {
            // The regex engine caps values at 16k chars; scan a
            // bounded prefix rather than erroring on long bodies.
            let bounded: String = value
                .chars()
                .take(crate::regex::MAX_REGEX_VALUE_CHARS)
                .collect();
            return crate::regex::regex_matches_unicode_fold(
                &self.text,
                &bounded,
                self.case_insensitive,
            );
        }
        let (hay, needle) = if self.case_insensitive {
            (fold_case(value), fold_case(&self.text))
        } else {
            (value.to_string(), self.text.clone())
        };
        Ok(match self.mode {
            TextMatch::Contains => hay.contains(&needle),
            TextMatch::Is => hay.trim() == needle.trim(),
            TextMatch::StartsWith => hay.starts_with(&needle),
            TextMatch::EndsWith => hay.ends_with(&needle),
            TextMatch::Glob => glob_matches(&needle, &hay),
            TextMatch::Regex => unreachable!(),
        })
    }
}

/// Bounded glob: classic two-pointer match with star
/// backtracking; work is O(pattern x value) worst case with
/// both sides already capped by the caller. `\*`, `\?`, and
/// `\\` (in general `\x`) match the escaped character
/// literally, so filenames containing metacharacters are
/// matchable; a trailing backslash is a literal backslash.
pub fn glob_matches(pattern: &str, value: &str) -> bool {
    #[derive(Clone, Copy, PartialEq)]
    enum Tok {
        Lit(char),
        Any,
        Star,
    }
    let raw: Vec<char> = pattern.chars().take(MAX_PATTERN_CHARS).collect();
    let mut p: Vec<Tok> = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            '\\' if i + 1 < raw.len() => {
                p.push(Tok::Lit(raw[i + 1]));
                i += 2;
            }
            '*' => {
                p.push(Tok::Star);
                i += 1;
            }
            '?' => {
                p.push(Tok::Any);
                i += 1;
            }
            c => {
                p.push(Tok::Lit(c));
                i += 1;
            }
        }
    }
    let v: Vec<char> = value.chars().take(65_536).collect();
    let (mut pi, mut vi) = (0usize, 0usize);
    let (mut star, mut mark) = (usize::MAX, 0usize);
    while vi < v.len() {
        if pi < p.len() && (p[pi] == Tok::Any || p[pi] == Tok::Lit(v[vi])) {
            pi += 1;
            vi += 1;
        } else if pi < p.len() && p[pi] == Tok::Star {
            star = pi;
            mark = vi;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            vi = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == Tok::Star {
        pi += 1;
    }
    pi == p.len()
}

// ---------------- conditions & actions ----------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilterCondition {
    /// Sender display name or email.
    Sender(Pattern),
    SenderDomain {
        domain: String,
        include_subdomains: bool,
    },
    /// Any To/Cc recipient name or email.
    Recipient(Pattern),
    Subject(Pattern),
    Body(Pattern),
    /// A stored header (see [`message_headers`]), name
    /// case-insensitive.
    Header {
        name: String,
        pattern: Pattern,
    },
    HeaderExists {
        name: String,
    },
    SizeAtLeast(u64),
    SizeAtMost(u64),
    AttachmentCountAtLeast(u32),
    AttachmentCountAtMost(u32),
    HasAttachment(bool),
    AttachmentName(Pattern),
    /// Attachment MIME content type, e.g. `application/pdf`.
    AttachmentType(Pattern),
    /// Any single attachment at least this large.
    AttachmentSizeAtLeast(u64),
    /// Recorded Leap-8 verdict; no auth headers = no match
    /// (absence is not a failure verdict).
    AuthVerdictIs(AuthVerdict),
    /// One recorded method result, e.g. dmarc=fail. DKIM
    /// matches when any recorded DKIM outcome matches.
    AuthMethod {
        method: String,
        result: AuthResult,
    },
    /// No authentication was recorded for the message.
    AuthMissing,
    DisplayNameWarning(bool),
    IsUnread(bool),
    IsFlagged(bool),
    Label(Pattern),
    DateBefore(i64),
    DateAfter(i64),
    /// RFC 3834 automated mail.
    Automated(bool),
    Not(Box<FilterCondition>),
}

impl FilterCondition {
    pub fn describe(&self) -> String {
        use FilterCondition::*;
        match self {
            Sender(p) => format!("sender {}", p.describe()),
            SenderDomain {
                domain,
                include_subdomains,
            } => format!(
                "sender domain {domain:?}{}",
                if *include_subdomains {
                    " (incl. subdomains)"
                } else {
                    ""
                }
            ),
            Recipient(p) => format!("recipient {}", p.describe()),
            Subject(p) => format!("subject {}", p.describe()),
            Body(p) => format!("body {}", p.describe()),
            Header { name, pattern } => format!("header {name} {}", pattern.describe()),
            HeaderExists { name } => format!("header {name} exists"),
            SizeAtLeast(n) => format!("size at least {n} bytes"),
            SizeAtMost(n) => format!("size at most {n} bytes"),
            AttachmentCountAtLeast(n) => format!("at least {n} attachment(s)"),
            AttachmentCountAtMost(n) => format!("at most {n} attachment(s)"),
            HasAttachment(true) => "has attachment".into(),
            HasAttachment(false) => "has no attachment".into(),
            AttachmentName(p) => format!("attachment name {}", p.describe()),
            AttachmentType(p) => format!("attachment type {}", p.describe()),
            AttachmentSizeAtLeast(n) => format!("an attachment at least {n} bytes"),
            AuthVerdictIs(v) => format!("auth verdict is {}", v.as_str()),
            AuthMethod { method, result } => {
                format!("auth {method}={}", result.as_str())
            }
            AuthMissing => "no recorded authentication".into(),
            DisplayNameWarning(true) => "display-name warning".into(),
            DisplayNameWarning(false) => "no display-name warning".into(),
            IsUnread(true) => "is unread".into(),
            IsUnread(false) => "is read".into(),
            IsFlagged(true) => "is flagged".into(),
            IsFlagged(false) => "is not flagged".into(),
            Label(p) => format!("label {}", p.describe()),
            DateBefore(t) => format!("date before {t}"),
            DateAfter(t) => format!("date at/after {t}"),
            Automated(true) => "is automated mail".into(),
            Automated(false) => "is not automated mail".into(),
            Not(c) => format!("not ({})", c.describe()),
        }
    }

    fn pattern(&self) -> Option<&Pattern> {
        use FilterCondition::*;
        match self {
            Sender(p) | Recipient(p) | Subject(p) | Body(p) | AttachmentName(p)
            | AttachmentType(p) | Label(p) => Some(p),
            Header { pattern, .. } => Some(pattern),
            Not(c) => c.pattern(),
            _ => None,
        }
    }

    pub fn uses_body(&self) -> bool {
        match self {
            FilterCondition::Body(_) => true,
            FilterCondition::Not(c) => c.uses_body(),
            _ => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilterAction {
    MoveToFolder(String),
    MoveToArchive,
    MoveToSpam,
    Tag(String),
    RemoveTag(String),
    Flag,
    Unflag,
    MarkRead,
    MarkUnread,
    /// Record a forward plan (never sent or queued by this
    /// engine; the host may materialise a local draft).
    ForwardPlan {
        to: Vec<String>,
        note: Option<String>,
    },
    /// Move to the account Trash. Never permanent deletion.
    DeleteToTrash,
    StopProcessing,
}

impl FilterAction {
    pub fn describe(&self) -> String {
        use FilterAction::*;
        match self {
            MoveToFolder(f) => format!("move to folder {f}"),
            MoveToArchive => "move to archive".into(),
            MoveToSpam => "move to spam".into(),
            Tag(t) => format!("tag {t:?}"),
            RemoveTag(t) => format!("remove tag {t:?}"),
            Flag => "flag".into(),
            Unflag => "unflag".into(),
            MarkRead => "mark read".into(),
            MarkUnread => "mark unread".into(),
            ForwardPlan { to, .. } => {
                format!("plan forward to {} (not sent)", to.join(", "))
            }
            DeleteToTrash => "delete to trash".into(),
            StopProcessing => "stop processing".into(),
        }
    }
    fn is_move(&self) -> bool {
        matches!(
            self,
            FilterAction::MoveToFolder(_)
                | FilterAction::MoveToArchive
                | FilterAction::MoveToSpam
                | FilterAction::DeleteToTrash
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    /// Lower runs first; ties keep rule-set order (stable).
    pub priority: i32,
    pub mode: MatchMode,
    pub conditions: Vec<FilterCondition>,
    pub actions: Vec<FilterAction>,
    pub stop_processing: bool,
}

impl FilterRule {
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> FilterRule {
        FilterRule {
            id: id.into(),
            name: name.into(),
            enabled: true,
            priority: 100,
            mode: MatchMode::All,
            conditions: Vec::new(),
            actions: Vec::new(),
            stop_processing: false,
        }
    }
    pub fn uses_body(&self) -> bool {
        self.conditions.iter().any(|c| c.uses_body())
    }
    /// Matches everything by construction (for reachability
    /// analysis): All-mode with only always-true conditions,
    /// or Any-mode containing one.
    fn always_matches(&self) -> bool {
        fn always_true(c: &FilterCondition) -> bool {
            match c {
                FilterCondition::SizeAtLeast(0)
                | FilterCondition::SizeAtMost(u64::MAX)
                | FilterCondition::AttachmentCountAtLeast(0)
                | FilterCondition::AttachmentCountAtMost(u32::MAX)
                | FilterCondition::DateAfter(i64::MIN) => true,
                // message_headers always retains these four.
                FilterCondition::HeaderExists { name } => matches!(
                    name.to_ascii_lowercase().as_str(),
                    "from" | "to" | "subject" | "date"
                ),
                _ => false,
            }
        }
        match self.mode {
            MatchMode::All => {
                !self.conditions.is_empty() && self.conditions.iter().all(always_true)
            }
            MatchMode::Any => self.conditions.iter().any(always_true),
        }
    }
}

// ---------------- sender domains ----------------

/// Normalise a domain for comparison: one optional leading
/// `@`, one optional trailing root dot, case-folded, labels
/// non-empty / not hyphen-edged / alphanumeric-or-hyphen.
/// `None` for anything else (empty labels, underscores,
/// whitespace, a second `@`, ...), so hostile domains never
/// match by accident.
pub(crate) fn normalize_domain(raw: &str) -> Option<String> {
    let d = raw.trim();
    let d = d.strip_prefix('@').unwrap_or(d);
    let d = d.strip_suffix('.').unwrap_or(d);
    if d.is_empty() || d.len() > 253 {
        return None;
    }
    let folded = fold_case(d);
    for label in folded.split('.') {
        if label.is_empty()
            || label.chars().count() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_alphanumeric() || c == '-')
        {
            return None;
        }
    }
    Some(folded)
}

/// Does `email`'s domain equal `domain` (or, when
/// `include_subdomains`, sit strictly below it at a label
/// boundary)? An address with no `@`, an empty local part,
/// or a malformed domain part never matches.
pub(crate) fn sender_domain_matches(email: &str, domain: &str, include_subdomains: bool) -> bool {
    let Some((local, host)) = email.rsplit_once('@') else {
        return false;
    };
    if local.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let (Some(have), Some(want)) = (normalize_domain(host), normalize_domain(domain)) else {
        return false;
    };
    have == want
        || (include_subdomains
            && have
                .strip_suffix(&want)
                .is_some_and(|pre| pre.len() > 1 && pre.ends_with('.')))
}

// ---------------- message facts ----------------

/// Stored-size estimate: body + HTML + attachment sizes +
/// subject/addresses. Not the wire size; labelled as such.
pub fn message_size_bytes(msg: &Message) -> u64 {
    let mut total = msg.body_text.len() as u64
        + msg.body_html.as_ref().map_or(0, |h| h.len() as u64)
        + msg.subject.len() as u64
        + msg.from.full().len() as u64;
    for a in msg.to.iter().chain(&msg.cc).chain(&msg.bcc) {
        total = total.saturating_add(a.full().len() as u64);
    }
    for att in &msg.attachments {
        total = total.saturating_add(att.size_bytes.max(att.data.len() as u64));
    }
    total
}

/// The headers the local store retains, as (name, value).
/// Header conditions see exactly this set — nothing is
/// reconstructed or guessed beyond it.
pub fn message_headers(msg: &Message) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = vec![
        ("From".into(), msg.from.full()),
        (
            "To".into(),
            msg.to
                .iter()
                .map(Address::full)
                .collect::<Vec<_>>()
                .join(", "),
        ),
        ("Subject".into(), msg.subject.clone()),
        ("Date".into(), crate::interop::rfc2822_date(msg.date_unix)),
    ];
    if !msg.cc.is_empty() {
        out.push((
            "Cc".into(),
            msg.cc
                .iter()
                .map(Address::full)
                .collect::<Vec<_>>()
                .join(", "),
        ));
    }
    if let Some(id) = &msg.message_id_header {
        out.push(("Message-ID".into(), format!("<{id}>")));
    }
    if let Some(id) = &msg.in_reply_to {
        out.push(("In-Reply-To".into(), format!("<{id}>")));
    }
    if !msg.references.is_empty() {
        out.push((
            "References".into(),
            msg.references
                .iter()
                .map(|r| format!("<{r}>"))
                .collect::<Vec<_>>()
                .join(" "),
        ));
    }
    if let Some(v) = &msg.list_id {
        out.push(("List-Id".into(), v.clone()));
    }
    if let Some(v) = &msg.list_unsubscribe {
        out.push(("List-Unsubscribe".into(), v.clone()));
    }
    if let Some(v) = &msg.auto_submitted {
        out.push(("Auto-Submitted".into(), v.as_str().to_string()));
    }
    if let Some(auth) = &msg.authentication {
        out.push(("Authentication-Results".into(), auth.summary_line()));
    }
    out
}

// ---------------- evaluation (dry-run) ----------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConditionExplanation {
    pub condition: String,
    pub matched: bool,
    /// Why, without echoing body content.
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedAction {
    pub rule_id: String,
    pub rule_name: String,
    pub action: FilterAction,
    pub description: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardPlan {
    pub rule_id: String,
    pub message_id: String,
    pub to: Vec<String>,
    pub subject: String,
    pub note: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleEvaluation {
    pub rule_id: String,
    pub rule_name: String,
    pub priority: i32,
    pub matched: bool,
    /// Why the rule was not evaluated (`disabled`,
    /// `invalid: ...`, `stopped by rule X`).
    pub skipped_reason: Option<String>,
    pub conditions: Vec<ConditionExplanation>,
    pub planned_actions: Vec<PlannedAction>,
    pub stop_after: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterEvaluation {
    pub message_id: String,
    pub rules: Vec<RuleEvaluation>,
    pub matched_rule_ids: Vec<String>,
    pub planned_actions: Vec<PlannedAction>,
    pub forward_plans: Vec<ForwardPlan>,
    pub stopped_by: Option<String>,
    /// Simulated end state (folder/flags/labels) after all
    /// matched rules, so a dry-run shows where mail would land.
    pub resulting_folder_id: String,
    pub resulting_read: bool,
    pub resulting_flagged: bool,
    pub resulting_labels: Vec<String>,
}

impl FilterEvaluation {
    pub fn describe_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for r in &self.rules {
            if let Some(why) = &r.skipped_reason {
                lines.push(format!("rule {:?} skipped: {why}", r.rule_name));
            } else if r.matched {
                lines.push(format!(
                    "rule {:?} matched: {}",
                    r.rule_name,
                    r.planned_actions
                        .iter()
                        .map(|a| a.description.clone())
                        .collect::<Vec<_>>()
                        .join("; ")
                ));
            } else {
                let failed: Vec<&str> = r
                    .conditions
                    .iter()
                    .filter(|c| !c.matched)
                    .map(|c| c.condition.as_str())
                    .collect();
                lines.push(format!(
                    "rule {:?} did not match (failed: {})",
                    r.rule_name,
                    failed.join("; ")
                ));
            }
        }
        lines
    }
}

/// Explanation details quote message fields; keep them
/// single-line, bounded, and free of bidi/control spoofing.
fn detail_text(raw: &str) -> String {
    sanitize_display_text(raw, 120)
}

fn detail_list<'a>(items: impl Iterator<Item = &'a str>) -> String {
    let all: Vec<&str> = items.collect();
    let shown: Vec<String> = all
        .iter()
        .take(8)
        .map(|v| sanitize_display_text(v, 64))
        .collect();
    if all.len() > shown.len() {
        format!("{} (+{} more)", shown.join(", "), all.len() - shown.len())
    } else {
        shown.join(", ")
    }
}

fn addr_matches(p: &Pattern, a: &Address) -> Result<bool, String> {
    Ok(p.matches(&a.email)? || p.matches(&a.full())?)
}

fn eval_condition(cond: &FilterCondition, msg: &Message) -> ConditionExplanation {
    use FilterCondition::*;
    let (matched, detail) = match cond {
        Sender(p) => match addr_matches(p, &msg.from) {
            Ok(m) => (m, format!("sender is {}", detail_text(&msg.from.full()))),
            Err(e) => (false, e),
        },
        SenderDomain {
            domain,
            include_subdomains,
        } => {
            let m = sender_domain_matches(&msg.from.email, domain, *include_subdomains);
            let have = msg
                .from
                .email
                .rsplit_once('@')
                .map(|(_, h)| h)
                .unwrap_or("(no domain)");
            (m, format!("sender domain is {}", detail_text(have)))
        }
        Recipient(p) => {
            let mut m = false;
            let mut err = None;
            for a in msg.to.iter().chain(&msg.cc).chain(&msg.bcc) {
                match addr_matches(p, a) {
                    Ok(true) => {
                        m = true;
                        break;
                    }
                    Ok(false) => {}
                    Err(e) => err = Some(e),
                }
            }
            (
                m,
                err.unwrap_or_else(|| "checked To/Cc/Bcc recipients".into()),
            )
        }
        Subject(p) => match p.matches(&msg.subject) {
            Ok(m) => (
                m,
                format!("subject is {:?}", detail_text(msg.subject_display())),
            ),
            Err(e) => (false, e),
        },
        Body(p) => {
            // Plain-text part, or safe extracted text for an
            // HTML-only body (script/style content excluded).
            let body = msg.display_body();
            let scanned: String = body.chars().take(MAX_BODY_SCAN_CHARS).collect();
            let truncated = body.chars().count() > MAX_BODY_SCAN_CHARS;
            match p.matches(&scanned) {
                Ok(m) => (
                    m,
                    format!(
                        "body {} the pattern (content withheld{})",
                        if m { "matches" } else { "does not match" },
                        if truncated {
                            format!("; only first {MAX_BODY_SCAN_CHARS} chars scanned")
                        } else {
                            String::new()
                        }
                    ),
                ),
                Err(e) => (false, e),
            }
        }
        Header { name, pattern } => {
            let headers = message_headers(msg);
            let mut m = false;
            let mut seen = false;
            let mut err = None;
            for (n, v) in &headers {
                if n.eq_ignore_ascii_case(name) {
                    seen = true;
                    match pattern.matches(v) {
                        Ok(true) => m = true,
                        Ok(false) => {}
                        Err(e) => err = Some(e),
                    }
                }
            }
            (
                m,
                err.unwrap_or_else(|| {
                    if seen {
                        format!("stored header {name} checked")
                    } else {
                        format!("header {name} is not stored locally; never matches")
                    }
                }),
            )
        }
        HeaderExists { name } => {
            let m = message_headers(msg)
                .iter()
                .any(|(n, _)| n.eq_ignore_ascii_case(name));
            (
                m,
                if m {
                    format!("stored header {name} present")
                } else {
                    format!("header {name} is not stored locally")
                },
            )
        }
        SizeAtLeast(n) => {
            let size = message_size_bytes(msg);
            (size >= *n, format!("stored size estimate is {size} bytes"))
        }
        SizeAtMost(n) => {
            let size = message_size_bytes(msg);
            (size <= *n, format!("stored size estimate is {size} bytes"))
        }
        AttachmentCountAtLeast(n) => (
            msg.attachments.len() as u64 >= *n as u64,
            format!("{} attachment(s)", msg.attachments.len()),
        ),
        AttachmentCountAtMost(n) => (
            msg.attachments.len() as u64 <= *n as u64,
            format!("{} attachment(s)", msg.attachments.len()),
        ),
        HasAttachment(want) => (
            msg.has_attachment() == *want,
            format!("{} attachment(s)", msg.attachments.len()),
        ),
        AttachmentName(p) => {
            let m = msg
                .attachments
                .iter()
                .any(|a| p.matches(&a.filename).unwrap_or(false));
            (
                m,
                format!(
                    "attachment names: {}",
                    detail_list(msg.attachments.iter().map(|a| a.filename.as_str()))
                ),
            )
        }
        AttachmentType(p) => {
            let m = msg
                .attachments
                .iter()
                .any(|a| p.matches(&a.content_type).unwrap_or(false));
            (
                m,
                format!(
                    "attachment types: {}",
                    detail_list(msg.attachments.iter().map(|a| a.content_type.as_str()))
                ),
            )
        }
        AttachmentSizeAtLeast(n) => {
            // At least one attachment must reach the bound;
            // "at least 0 bytes" must not match attachment-free
            // mail through a defaulted maximum.
            let biggest = msg
                .attachments
                .iter()
                .map(|a| a.size_bytes.max(a.data.len() as u64))
                .max();
            (
                biggest.is_some_and(|b| b >= *n),
                match biggest {
                    Some(b) => format!("largest attachment is {b} bytes"),
                    None => "no attachments".into(),
                },
            )
        }
        AuthVerdictIs(v) => match &msg.authentication {
            Some(a) => (
                a.verdict == *v,
                format!("recorded verdict is {}", a.verdict.as_str()),
            ),
            None => (false, "no authentication recorded (not a failure)".into()),
        },
        AuthMethod { method, result } => match &msg.authentication {
            Some(a) => {
                let want = method.to_ascii_lowercase();
                let outcomes: Vec<&crate::authentication::MethodOutcome> = a
                    .spf
                    .iter()
                    .chain(a.dkim.iter())
                    .chain(a.dmarc.iter())
                    .chain(a.other_methods.iter())
                    .collect();
                let found: Vec<String> = outcomes
                    .iter()
                    .filter(|o| o.method == want)
                    .map(|o| format!("{}={}", o.method, o.result.as_str()))
                    .collect();
                let m = outcomes
                    .iter()
                    .any(|o| o.method == want && o.result == *result);
                (
                    m,
                    if found.is_empty() {
                        format!("no recorded {want} result")
                    } else {
                        format!("recorded {}", found.join(", "))
                    },
                )
            }
            None => (false, "no authentication recorded (not a failure)".into()),
        },
        AuthMissing => (
            msg.authentication.is_none(),
            if msg.authentication.is_none() {
                "no authentication recorded".into()
            } else {
                "authentication was recorded".into()
            },
        ),
        DisplayNameWarning(want) => {
            let have = msg
                .authentication
                .as_ref()
                .is_some_and(|a| a.display_name_warning);
            (have == *want, format!("display-name warning: {have}"))
        }
        IsUnread(want) => (
            msg.is_unread() == *want,
            format!("unread: {}", msg.is_unread()),
        ),
        IsFlagged(want) => (
            msg.flags.flagged == *want,
            format!("flagged: {}", msg.flags.flagged),
        ),
        Label(p) => {
            let m = msg.labels.iter().any(|l| p.matches(l).unwrap_or(false));
            (
                m,
                format!(
                    "labels: {}",
                    detail_list(msg.labels.iter().map(String::as_str))
                ),
            )
        }
        DateBefore(t) => (msg.date_unix < *t, format!("date is {}", msg.date_unix)),
        DateAfter(t) => (msg.date_unix >= *t, format!("date is {}", msg.date_unix)),
        Automated(want) => (
            msg.is_automated() == *want,
            format!("automated: {}", msg.is_automated()),
        ),
        Not(inner) => {
            let e = eval_condition(inner, msg);
            (!e.matched, format!("inner: {}", e.detail))
        }
    };
    ConditionExplanation {
        condition: cond.describe(),
        matched,
        detail,
    }
}

fn system_folder_id(folders: &[Folder], account_id: &str, kind: FolderKind) -> Option<String> {
    folders
        .iter()
        .find(|f| f.account_id == account_id && f.kind == kind)
        .map(|f| f.id.clone())
}

/// Simulate one action on the working clone. Returns a note
/// when the action cannot take effect (unknown folder etc.).
fn simulate_action(
    action: &FilterAction,
    work: &mut Message,
    folders: &[Folder],
) -> Option<String> {
    use FilterAction::*;
    match action {
        MoveToFolder(fid) => match folders.iter().find(|f| &f.id == fid) {
            Some(f) if matches!(f.kind, FolderKind::Sent | FolderKind::Outbox) => Some(format!(
                "folder {fid} is a {} folder; rules may not file mail as sent/queued, move not simulated",
                f.kind.label()
            )),
            Some(_) => {
                work.folder_id = fid.clone();
                None
            }
            None => Some(format!("folder {fid} does not exist; move not simulated")),
        },
        MoveToArchive | MoveToSpam | DeleteToTrash => {
            let kind = match action {
                MoveToArchive => FolderKind::Archive,
                MoveToSpam => FolderKind::Spam,
                _ => FolderKind::Trash,
            };
            match system_folder_id(folders, &work.account_id, kind) {
                Some(fid) => {
                    work.folder_id = fid;
                    None
                }
                None => Some(format!(
                    "account has no {} folder; move not simulated",
                    kind.label()
                )),
            }
        }
        Tag(t) => {
            let tag = sanitize_display_text(t, 64);
            if !tag.is_empty()
                && !work.labels.iter().any(|l| fold_case(l) == fold_case(&tag))
                && work.labels.len() < 64
            {
                work.labels.push(tag);
            }
            None
        }
        RemoveTag(t) => {
            let want = fold_case(t.trim());
            work.labels.retain(|l| fold_case(l) != want);
            None
        }
        Flag => {
            work.flags.flagged = true;
            None
        }
        Unflag => {
            work.flags.flagged = false;
            None
        }
        MarkRead => {
            work.flags.read = true;
            None
        }
        MarkUnread => {
            work.flags.read = false;
            None
        }
        ForwardPlan { .. } | StopProcessing => None,
    }
}

// ---------------- rule set ----------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilterRuleSet {
    pub rules: Vec<FilterRule>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosticSeverity {
    Error,
    Warning,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleDiagnostic {
    pub severity: DiagnosticSeverity,
    pub rule_id: Option<String>,
    pub message: String,
}

impl RuleDiagnostic {
    fn error(rule_id: Option<&str>, message: impl Into<String>) -> RuleDiagnostic {
        RuleDiagnostic {
            severity: DiagnosticSeverity::Error,
            rule_id: rule_id.map(str::to_string),
            message: message.into(),
        }
    }
    fn warning(rule_id: Option<&str>, message: impl Into<String>) -> RuleDiagnostic {
        RuleDiagnostic {
            severity: DiagnosticSeverity::Warning,
            rule_id: rule_id.map(str::to_string),
            message: message.into(),
        }
    }
    pub fn describe(&self) -> String {
        format!(
            "{}: {}{}",
            match self.severity {
                DiagnosticSeverity::Error => "error",
                DiagnosticSeverity::Warning => "warning",
            },
            self.rule_id
                .as_deref()
                .map(|id| format!("[{id}] "))
                .unwrap_or_default(),
            self.message
        )
    }
}

impl FilterRuleSet {
    pub fn new(rules: Vec<FilterRule>) -> FilterRuleSet {
        FilterRuleSet { rules }
    }

    /// Evaluation order: priority ascending, stable for ties.
    pub fn ordered(&self) -> Vec<&FilterRule> {
        let mut idx: Vec<usize> = (0..self.rules.len()).collect();
        idx.sort_by_key(|&i| self.rules[i].priority);
        idx.into_iter().map(|i| &self.rules[i]).collect()
    }

    pub fn uses_body(&self) -> bool {
        self.rules.iter().any(|r| r.enabled && r.uses_body())
    }

    /// Dry-run one message. `folders` resolves archive/spam/
    /// trash and validates move targets; pass `&store.folders`
    /// when available, `&[]` for a pure preview (moves then
    /// report as not simulated). Nothing is mutated.
    pub fn evaluate(&self, msg: &Message, folders: &[Folder]) -> FilterEvaluation {
        let diagnostics = self.validate();
        // Set-level errors (no rule id, e.g. too many rules)
        // stop the whole set: an over-limit set runs nothing
        // rather than silently running past its bound.
        let set_error: Option<String> = diagnostics
            .iter()
            .find(|d| d.severity == DiagnosticSeverity::Error && d.rule_id.is_none())
            .map(|d| d.message.clone());
        // Per-rule errors by id. The duplicate-id error is
        // handled by occurrence below so the first rule with
        // an id still runs and only later duplicates skip;
        // any other error on a duplicated id poisons both
        // (identity is ambiguous, neither is trusted).
        let invalid: std::collections::HashMap<&str, String> = diagnostics
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error && d.message != "duplicate rule id")
            .filter_map(|d| d.rule_id.as_deref().map(|id| (id, d.message.clone())))
            .collect();
        let mut seen_ids = std::collections::HashSet::new();
        let duplicate_ids: std::collections::HashSet<&str> = self
            .rules
            .iter()
            .filter(|r| !seen_ids.insert(r.id.as_str()))
            .map(|r| r.id.as_str())
            .collect();
        let mut occurrence = std::collections::HashMap::<&str, usize>::new();
        let mut work = msg.clone();
        let mut out = FilterEvaluation {
            message_id: msg.id.clone(),
            rules: Vec::new(),
            matched_rule_ids: Vec::new(),
            planned_actions: Vec::new(),
            forward_plans: Vec::new(),
            stopped_by: None,
            resulting_folder_id: msg.folder_id.clone(),
            resulting_read: msg.flags.read,
            resulting_flagged: msg.flags.flagged,
            resulting_labels: msg.labels.clone(),
        };
        let mut stopped_by: Option<String> = None;
        for rule in self.ordered() {
            let occ = {
                let n = occurrence.entry(rule.id.as_str()).or_insert(0);
                let cur = *n;
                *n += 1;
                cur
            };
            let mut eval = RuleEvaluation {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                priority: rule.priority,
                matched: false,
                skipped_reason: None,
                conditions: Vec::new(),
                planned_actions: Vec::new(),
                stop_after: false,
            };
            if let Some(by) = &stopped_by {
                eval.skipped_reason = Some(format!("stopped by rule {by:?}"));
                out.rules.push(eval);
                continue;
            }
            if let Some(why) = &set_error {
                eval.skipped_reason = Some(format!("invalid rule set: {why}"));
                out.rules.push(eval);
                continue;
            }
            if !rule.enabled {
                eval.skipped_reason = Some("disabled".into());
                out.rules.push(eval);
                continue;
            }
            if occ > 0 && duplicate_ids.contains(rule.id.as_str()) {
                eval.skipped_reason = Some("invalid: duplicate rule id".into());
                out.rules.push(eval);
                continue;
            }
            if let Some(why) = invalid.get(rule.id.as_str()) {
                eval.skipped_reason = Some(format!("invalid: {why}"));
                out.rules.push(eval);
                continue;
            }
            eval.conditions = rule
                .conditions
                .iter()
                .map(|c| eval_condition(c, &work))
                .collect();
            eval.matched = match rule.mode {
                MatchMode::All => eval.conditions.iter().all(|c| c.matched),
                MatchMode::Any => eval.conditions.iter().any(|c| c.matched),
            };
            if eval.matched {
                out.matched_rule_ids.push(rule.id.clone());
                let mut stop = rule.stop_processing;
                for action in &rule.actions {
                    let note = simulate_action(action, &mut work, folders);
                    let mut description = action.describe();
                    if let Some(note) = note {
                        description = format!("{description} ({note})");
                    }
                    if let FilterAction::ForwardPlan { to, note } = action {
                        out.forward_plans.push(ForwardPlan {
                            rule_id: rule.id.clone(),
                            message_id: msg.id.clone(),
                            to: to.clone(),
                            subject: format!("Fwd: {}", msg.subject_display()),
                            note: note.clone(),
                        });
                    }
                    if matches!(action, FilterAction::StopProcessing) {
                        stop = true;
                    }
                    let planned = PlannedAction {
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                        action: action.clone(),
                        description,
                    };
                    eval.planned_actions.push(planned.clone());
                    out.planned_actions.push(planned);
                    if matches!(action, FilterAction::StopProcessing) {
                        // Stop means stop: actions after it in
                        // the same rule are unreachable, not
                        // quietly executed before stopping.
                        break;
                    }
                }
                eval.stop_after = stop;
                if stop {
                    stopped_by = Some(rule.name.clone());
                }
            }
            out.rules.push(eval);
        }
        out.stopped_by = stopped_by;
        out.resulting_folder_id = work.folder_id;
        out.resulting_read = work.flags.read;
        out.resulting_flagged = work.flags.flagged;
        out.resulting_labels = work.labels;
        out
    }

    /// Dry-run a batch (bounded). Returns one evaluation per
    /// message, in input order.
    pub fn evaluate_batch(
        &self,
        messages: &[Message],
        folders: &[Folder],
    ) -> Vec<FilterEvaluation> {
        self.evaluate_batch_report(messages, folders).0
    }

    /// [`FilterRuleSet::evaluate_batch`] plus whether the
    /// batch bound truncated the input, so callers never
    /// mistake a partial preview for a complete one.
    pub fn evaluate_batch_report(
        &self,
        messages: &[Message],
        folders: &[Folder],
    ) -> (Vec<FilterEvaluation>, bool) {
        let truncated = messages.len() > MAX_BATCH_MESSAGES;
        (
            messages
                .iter()
                .take(MAX_BATCH_MESSAGES)
                .map(|m| self.evaluate(m, folders))
                .collect(),
            truncated,
        )
    }
}

// ---------------- validation & conflicts ----------------

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 78
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn validate_condition(
    cond: &FilterCondition,
    rule_id: &str,
    depth: usize,
    out: &mut Vec<RuleDiagnostic>,
) {
    use FilterCondition::*;
    if let Some(p) = cond.pattern() {
        if p.text.trim().is_empty() {
            out.push(RuleDiagnostic::error(
                Some(rule_id),
                format!(
                    "{}: pattern is empty (an empty pattern never matches)",
                    cond.describe()
                ),
            ));
        }
        if p.text.chars().count() > MAX_PATTERN_CHARS {
            out.push(RuleDiagnostic::error(
                Some(rule_id),
                format!("pattern longer than {MAX_PATTERN_CHARS} chars"),
            ));
        }
        if p.mode == TextMatch::Regex {
            if let Err(e) = crate::regex::Regex::compile_unicode_fold(&p.text, p.case_insensitive) {
                out.push(RuleDiagnostic::error(
                    Some(rule_id),
                    format!("invalid regex {:?}: {e}", p.text),
                ));
            }
        }
    }
    match cond {
        SenderDomain { domain, .. } => {
            if normalize_domain(domain).is_none_or(|d| !d.contains('.')) {
                out.push(RuleDiagnostic::error(
                    Some(rule_id),
                    format!("invalid sender domain {domain:?}"),
                ));
            }
        }
        Header { name, .. } | HeaderExists { name } => {
            if !valid_header_name(name) {
                out.push(RuleDiagnostic::error(
                    Some(rule_id),
                    format!("invalid header name {name:?}"),
                ));
            }
        }
        AuthMethod { method, .. } => {
            if method.is_empty()
                || method.len() > 32
                || !method
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                out.push(RuleDiagnostic::error(
                    Some(rule_id),
                    format!("invalid auth method {method:?}"),
                ));
            }
        }
        Not(inner) => {
            if depth >= MAX_NOT_DEPTH {
                out.push(RuleDiagnostic::error(
                    Some(rule_id),
                    "condition nesting too deep",
                ));
            } else {
                validate_condition(inner, rule_id, depth + 1, out);
            }
        }
        _ => {}
    }
}

fn contradictory_actions(a: &FilterAction, b: &FilterAction) -> Option<String> {
    use FilterAction::*;
    let pair = match (a, b) {
        (MarkRead, MarkUnread) | (MarkUnread, MarkRead) => {
            Some("mark read vs mark unread".to_string())
        }
        (Flag, Unflag) | (Unflag, Flag) => Some("flag vs unflag".to_string()),
        (Tag(t), RemoveTag(u)) | (RemoveTag(u), Tag(t))
            if fold_case(t.trim()) == fold_case(u.trim()) =>
        {
            Some(format!("tag vs remove tag {t:?}"))
        }
        _ if a.is_move() && b.is_move() && a != b => {
            Some(format!("{} vs {}", a.describe(), b.describe()))
        }
        _ => None,
    };
    pair
}

/// Semantic equivalence for duplicate detection: patterns
/// that differ only by case folding, domains that differ
/// only by `@`/trailing dot/case, and `Not` of equivalents
/// are duplicates even though they are not `==`.
fn patterns_equivalent(a: &Pattern, b: &Pattern) -> bool {
    a.mode == b.mode
        && a.case_insensitive == b.case_insensitive
        && if a.case_insensitive {
            fold_case(&a.text) == fold_case(&b.text)
        } else {
            a.text == b.text
        }
}

fn conditions_equivalent(a: &FilterCondition, b: &FilterCondition) -> bool {
    use FilterCondition::*;
    match (a, b) {
        (Sender(x), Sender(y))
        | (Recipient(x), Recipient(y))
        | (Subject(x), Subject(y))
        | (Body(x), Body(y))
        | (AttachmentName(x), AttachmentName(y))
        | (AttachmentType(x), AttachmentType(y))
        | (Label(x), Label(y)) => patterns_equivalent(x, y),
        (
            Header {
                name: n,
                pattern: x,
            },
            Header {
                name: m,
                pattern: y,
            },
        ) => n.eq_ignore_ascii_case(m) && patterns_equivalent(x, y),
        (
            SenderDomain {
                domain: d,
                include_subdomains: i,
            },
            SenderDomain {
                domain: e,
                include_subdomains: j,
            },
        ) => i == j && normalize_domain(d) == normalize_domain(e),
        (Not(x), Not(y)) => conditions_equivalent(x, y),
        _ => a == b,
    }
}

fn actions_equivalent(a: &FilterAction, b: &FilterAction) -> bool {
    use FilterAction::*;
    match (a, b) {
        (Tag(x), Tag(y)) | (RemoveTag(x), RemoveTag(y)) => {
            fold_case(x.trim()) == fold_case(y.trim())
        }
        _ => a == b,
    }
}

/// Could one message satisfy both conditions? Conservative:
/// only the clearly-disjoint same-field cases return false;
/// anything uncertain may overlap (conflict warnings are
/// labelled potential). Used for cross-rule conflict
/// analysis, not for matching.
fn conditions_may_overlap(a: &FilterCondition, b: &FilterCondition) -> bool {
    use FilterCondition::*;
    if conditions_equivalent(a, b) {
        return true;
    }
    match (a, b) {
        (IsUnread(x), IsUnread(y))
        | (IsFlagged(x), IsFlagged(y))
        | (HasAttachment(x), HasAttachment(y))
        | (Automated(x), Automated(y))
        | (DisplayNameWarning(x), DisplayNameWarning(y)) => x == y,
        (AuthVerdictIs(x), AuthVerdictIs(y)) => x == y,
        (AuthMissing, AuthVerdictIs(_))
        | (AuthVerdictIs(_), AuthMissing)
        | (AuthMissing, AuthMethod { .. })
        | (AuthMethod { .. }, AuthMissing)
        | (AuthMissing, DisplayNameWarning(true))
        | (DisplayNameWarning(true), AuthMissing) => false,
        (HasAttachment(false), AttachmentName(_))
        | (AttachmentName(_), HasAttachment(false))
        | (HasAttachment(false), AttachmentType(_))
        | (AttachmentType(_), HasAttachment(false))
        | (HasAttachment(false), AttachmentSizeAtLeast(_))
        | (AttachmentSizeAtLeast(_), HasAttachment(false)) => false,
        (SizeAtLeast(lo), SizeAtMost(hi)) | (SizeAtMost(hi), SizeAtLeast(lo)) => lo <= hi,
        (DateAfter(lo), DateBefore(hi)) | (DateBefore(hi), DateAfter(lo)) => lo < hi,
        (AttachmentCountAtLeast(lo), AttachmentCountAtMost(hi))
        | (AttachmentCountAtMost(hi), AttachmentCountAtLeast(lo)) => lo <= hi,
        (HasAttachment(true), AttachmentCountAtMost(0))
        | (AttachmentCountAtMost(0), HasAttachment(true)) => false,
        (HasAttachment(false), AttachmentCountAtLeast(n))
        | (AttachmentCountAtLeast(n), HasAttachment(false)) => *n == 0,
        (
            SenderDomain {
                domain: d,
                include_subdomains: i,
            },
            SenderDomain {
                domain: e,
                include_subdomains: j,
            },
        ) => match (normalize_domain(d), normalize_domain(e)) {
            (Some(d), Some(e)) => {
                d == e
                    || (*i && d.len() < e.len() && e.ends_with(&format!(".{d}")))
                    || (*j && e.len() < d.len() && d.ends_with(&format!(".{e}")))
            }
            _ => false,
        },
        _ => {
            let (pa, pb) = (a.pattern(), b.pattern());
            match (pa, pb) {
                (Some(x), Some(y))
                    if std::mem::discriminant(a) == std::mem::discriminant(b)
                        && x.mode == TextMatch::Is
                        && y.mode == TextMatch::Is =>
                {
                    fold_case(x.text.trim()) == fold_case(y.text.trim())
                }
                _ => true,
            }
        }
    }
}

/// Could one message match both rules (heuristic)?
fn rules_may_overlap(a: &FilterRule, b: &FilterRule) -> bool {
    if a.always_matches() || b.always_matches() {
        return true;
    }
    if a.mode == MatchMode::All && b.mode == MatchMode::All {
        for x in &a.conditions {
            for y in &b.conditions {
                if !conditions_may_overlap(x, y) {
                    return false;
                }
            }
        }
    }
    true
}

impl FilterRuleSet {
    /// Structural validation + intra-rule contradictions +
    /// cross-rule conflict/reachability analysis. Errors keep
    /// a rule from evaluating; warnings do not.
    pub fn validate(&self) -> Vec<RuleDiagnostic> {
        let mut out = Vec::new();
        if self.rules.len() > MAX_FILTER_RULES {
            out.push(RuleDiagnostic::error(
                None,
                format!("too many rules (max {MAX_FILTER_RULES})"),
            ));
        }
        let mut ids = std::collections::HashSet::new();
        let mut names = std::collections::HashSet::new();
        for rule in &self.rules {
            let id = rule.id.as_str();
            if id.trim().is_empty() || id.chars().count() > 128 {
                out.push(RuleDiagnostic::error(
                    Some(id),
                    "rule id is empty or too long",
                ));
            }
            if !ids.insert(id.to_string()) {
                out.push(RuleDiagnostic::error(Some(id), "duplicate rule id"));
            }
            if rule.name.trim().is_empty()
                || rule.name.chars().count() > 120
                || rule.name.chars().any(|c| c.is_control())
                || id.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                out.push(RuleDiagnostic::error(
                    Some(id),
                    "rule name is empty or too long",
                ));
            }
            if !names.insert(fold_case(rule.name.trim())) {
                out.push(RuleDiagnostic::warning(
                    Some(id),
                    format!("another rule is also named {:?}", rule.name),
                ));
            }
            if rule.conditions.is_empty() {
                out.push(RuleDiagnostic::error(
                    Some(id),
                    "rule has no conditions (it would match everything)",
                ));
            }
            if rule.conditions.len() > MAX_FILTER_CONDITIONS {
                out.push(RuleDiagnostic::error(
                    Some(id),
                    format!("too many conditions (max {MAX_FILTER_CONDITIONS})"),
                ));
            }
            if rule.actions.is_empty() {
                out.push(RuleDiagnostic::error(Some(id), "rule has no actions"));
            }
            if rule.actions.len() > MAX_FILTER_ACTIONS {
                out.push(RuleDiagnostic::error(
                    Some(id),
                    format!("too many actions (max {MAX_FILTER_ACTIONS})"),
                ));
            }
            for cond in &rule.conditions {
                validate_condition(cond, id, 0, &mut out);
            }
            // Duplicate conditions/actions.
            for (i, c) in rule.conditions.iter().enumerate() {
                if rule.conditions[..i]
                    .iter()
                    .any(|prev| conditions_equivalent(prev, c))
                {
                    out.push(RuleDiagnostic::warning(
                        Some(id),
                        format!("duplicate condition: {}", c.describe()),
                    ));
                }
            }
            for (i, a) in rule.actions.iter().enumerate() {
                if rule.actions[..i]
                    .iter()
                    .any(|prev| actions_equivalent(prev, a))
                {
                    out.push(RuleDiagnostic::warning(
                        Some(id),
                        format!("duplicate action: {}", a.describe()),
                    ));
                }
                for b in &rule.actions[..i] {
                    if let Some(what) = contradictory_actions(a, b) {
                        out.push(RuleDiagnostic::warning(
                            Some(id),
                            format!(
                                "contradictory actions in one rule: {what} (later action wins)"
                            ),
                        ));
                    }
                }
            }
            // Action payload checks.
            for action in &rule.actions {
                match action {
                    FilterAction::Tag(t) | FilterAction::RemoveTag(t) => {
                        if t.trim().is_empty()
                            || t.chars().count() > 64
                            || t.chars().any(|c| c.is_control())
                        {
                            out.push(RuleDiagnostic::error(
                                Some(id),
                                format!("invalid tag {t:?}"),
                            ));
                        }
                    }
                    FilterAction::MoveToFolder(fid) => {
                        if fid.trim().is_empty() || fid.chars().count() > 256 {
                            out.push(RuleDiagnostic::error(
                                Some(id),
                                "move target folder id is empty or too long",
                            ));
                        }
                    }
                    FilterAction::ForwardPlan { to, note } => {
                        if to.is_empty() || to.len() > MAX_FORWARD_RECIPIENTS {
                            out.push(RuleDiagnostic::error(
                                Some(id),
                                format!(
                                    "forward plan needs 1..={MAX_FORWARD_RECIPIENTS} recipients"
                                ),
                            ));
                        }
                        let mut seen_to = std::collections::HashSet::new();
                        for addr in to {
                            if !seen_to.insert(fold_case(addr.trim())) {
                                out.push(RuleDiagnostic::warning(
                                    Some(id),
                                    format!("duplicate forward recipient {addr:?}"),
                                ));
                            }
                            if !is_valid_email(addr) {
                                out.push(RuleDiagnostic::error(
                                    Some(id),
                                    format!("invalid forward recipient {addr:?}"),
                                ));
                            }
                        }
                        if note.as_ref().is_some_and(|n| n.chars().count() > 500) {
                            out.push(RuleDiagnostic::error(
                                Some(id),
                                "forward note too long (max 500 chars)",
                            ));
                        }
                    }
                    _ => {}
                }
            }
            if let Some(stop_at) = rule
                .actions
                .iter()
                .position(|a| matches!(a, FilterAction::StopProcessing))
            {
                let unreachable = rule.actions.len() - stop_at - 1;
                if unreachable > 0 {
                    out.push(RuleDiagnostic::warning(
                        Some(id),
                        format!(
                            "{unreachable} action(s) after stop-processing are unreachable and will not run"
                        ),
                    ));
                }
            }
            // All-mode range contradictions can never match.
            if rule.mode == MatchMode::All {
                let mut size_lo = 0u64;
                let mut size_hi = u64::MAX;
                let mut att_lo = 0u32;
                let mut att_hi = u32::MAX;
                let mut date_lo = i64::MIN;
                let mut date_hi = i64::MAX;
                let mut auth_missing = false;
                let mut auth_present = false;
                for c in &rule.conditions {
                    match c {
                        FilterCondition::SizeAtLeast(n) => size_lo = size_lo.max(*n),
                        FilterCondition::SizeAtMost(n) => size_hi = size_hi.min(*n),
                        FilterCondition::AttachmentCountAtLeast(n) => att_lo = att_lo.max(*n),
                        FilterCondition::AttachmentCountAtMost(n) => att_hi = att_hi.min(*n),
                        FilterCondition::DateAfter(t) => date_lo = date_lo.max(*t),
                        FilterCondition::DateBefore(t) => date_hi = date_hi.min(*t),
                        FilterCondition::AuthMissing => auth_missing = true,
                        FilterCondition::AuthVerdictIs(_)
                        | FilterCondition::AuthMethod { .. }
                        | FilterCondition::DisplayNameWarning(true) => auth_present = true,
                        _ => {}
                    }
                }
                if size_lo > size_hi {
                    out.push(RuleDiagnostic::warning(
                        Some(id),
                        "size conditions contradict; rule can never match",
                    ));
                }
                if att_lo > att_hi {
                    out.push(RuleDiagnostic::warning(
                        Some(id),
                        "attachment-count conditions contradict; rule can never match",
                    ));
                }
                if date_lo >= date_hi {
                    out.push(RuleDiagnostic::warning(
                        Some(id),
                        "date conditions contradict; rule can never match",
                    ));
                }
                if auth_missing && auth_present {
                    out.push(RuleDiagnostic::warning(
                        Some(id),
                        "auth-missing plus an auth-result condition can never both match",
                    ));
                }
                let bool_fields: [(&str, fn(&FilterCondition) -> Option<bool>); 5] = [
                    ("unread", |c| match c {
                        FilterCondition::IsUnread(v) => Some(*v),
                        _ => None,
                    }),
                    ("flagged", |c| match c {
                        FilterCondition::IsFlagged(v) => Some(*v),
                        _ => None,
                    }),
                    ("automated", |c| match c {
                        FilterCondition::Automated(v) => Some(*v),
                        _ => None,
                    }),
                    ("display-name-warning", |c| match c {
                        FilterCondition::DisplayNameWarning(v) => Some(*v),
                        _ => None,
                    }),
                    ("has-attachment", |c| match c {
                        FilterCondition::HasAttachment(v) => Some(*v),
                        _ => None,
                    }),
                ];
                for (field, pick) in bool_fields {
                    let values: Vec<bool> = rule.conditions.iter().filter_map(pick).collect();
                    if values.contains(&true) && values.contains(&false) {
                        out.push(RuleDiagnostic::warning(
                            Some(id),
                            format!("{field} conditions contradict; rule can never match"),
                        ));
                    }
                }
                let verdicts: Vec<AuthVerdict> = rule
                    .conditions
                    .iter()
                    .filter_map(|c| match c {
                        FilterCondition::AuthVerdictIs(v) => Some(*v),
                        _ => None,
                    })
                    .collect();
                if verdicts.len() > 1 && verdicts.iter().any(|v| *v != verdicts[0]) {
                    out.push(RuleDiagnostic::warning(
                        Some(id),
                        "auth verdict conditions contradict; rule can never match",
                    ));
                }
                let no_attachment = rule
                    .conditions
                    .iter()
                    .any(|c| matches!(c, FilterCondition::HasAttachment(false)));
                let attachment_detail = rule.conditions.iter().any(|c| {
                    matches!(
                        c,
                        FilterCondition::AttachmentName(_)
                            | FilterCondition::AttachmentType(_)
                            | FilterCondition::AttachmentSizeAtLeast(_)
                    ) || matches!(c, FilterCondition::AttachmentCountAtLeast(n) if *n >= 1)
                });
                let wants_attachment = rule
                    .conditions
                    .iter()
                    .any(|c| matches!(c, FilterCondition::HasAttachment(true)));
                let zero_attachments = rule
                    .conditions
                    .iter()
                    .any(|c| matches!(c, FilterCondition::AttachmentCountAtMost(0)));
                if (no_attachment && attachment_detail) || (wants_attachment && zero_attachments) {
                    out.push(RuleDiagnostic::warning(
                        Some(id),
                        "attachment conditions contradict; rule can never match",
                    ));
                }
                for c in &rule.conditions {
                    if let FilterCondition::Not(inner) = c {
                        if rule
                            .conditions
                            .iter()
                            .any(|other| conditions_equivalent(other, inner))
                        {
                            out.push(RuleDiagnostic::warning(
                                Some(id),
                                format!(
                                    "condition and its negation both required ({}); rule can never match",
                                    inner.describe()
                                ),
                            ));
                            break;
                        }
                    }
                }
            }
        }
        // Cross-rule: potentially conflicting pairs at any
        // priority (evaluation order is deterministic, so the
        // later rule wins and is named). Heuristic, labelled
        // as such: contradictory actions plus conditions that
        // may overlap (see rules_may_overlap). Rules with
        // validation errors never run, so they neither
        // conflict nor shadow later rules.
        let error_ids: std::collections::HashSet<String> = out
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
            .filter_map(|d| d.rule_id.clone())
            .collect();
        let ordered = self.ordered();
        for (i, a) in ordered.iter().enumerate() {
            if !a.enabled || error_ids.contains(&a.id) {
                continue;
            }
            for b in &ordered[i + 1..] {
                if !b.enabled || error_ids.contains(&b.id) {
                    continue;
                }
                if !rules_may_overlap(a, b) {
                    continue;
                }
                let mut whats: Vec<String> = Vec::new();
                for aa in &a.actions {
                    for bb in &b.actions {
                        if let Some(what) = contradictory_actions(aa, bb) {
                            if !whats.contains(&what) {
                                whats.push(what);
                            }
                        }
                    }
                }
                if !whats.is_empty() {
                    out.push(RuleDiagnostic::warning(
                        Some(&a.id),
                        format!(
                            "potential conflict with rule {:?} (priority {} vs {}): {} (later rule in evaluation order wins)",
                            b.name,
                            a.priority,
                            b.priority,
                            whats.join(", ")
                        ),
                    ));
                }
            }
        }
        // Reachability: an enabled, valid, always-matching
        // stop rule makes every later rule unreachable.
        let mut blocker: Option<&FilterRule> = None;
        for rule in &ordered {
            if let Some(b) = blocker {
                if rule.enabled && !error_ids.contains(&rule.id) {
                    out.push(RuleDiagnostic::warning(
                        Some(&rule.id),
                        format!(
                            "unreachable: rule {:?} matches everything and stops processing",
                            b.name
                        ),
                    ));
                }
            } else if rule.enabled
                && !error_ids.contains(&rule.id)
                && rule.always_matches()
                && (rule.stop_processing
                    || rule
                        .actions
                        .iter()
                        .any(|a| matches!(a, FilterAction::StopProcessing)))
            {
                blocker = Some(rule);
            }
        }
        out
    }

    /// [`FilterRuleSet::validate`] plus store-aware checks:
    /// move targets exist and are not Sent/Outbox (moving mail
    /// there would fake a sent/queued state), forward plans
    /// are not addressed only to the account itself.
    pub fn validate_against_store(&self, store: &MailStore) -> Vec<RuleDiagnostic> {
        let mut out = self.validate();
        let own: Vec<String> = store
            .accounts
            .iter()
            .map(|a| a.email.to_ascii_lowercase())
            .collect();
        for rule in &self.rules {
            for action in &rule.actions {
                match action {
                    FilterAction::MoveToFolder(fid) => match store.folder(fid) {
                        None => out.push(RuleDiagnostic::error(
                            Some(&rule.id),
                            format!("move target folder {fid} does not exist"),
                        )),
                        Some(f) if matches!(f.kind, FolderKind::Sent | FolderKind::Outbox) => {
                            out.push(RuleDiagnostic::error(
                                Some(&rule.id),
                                format!(
                                    "move target {:?} is a {} folder; rules may not file mail as sent/queued",
                                    f.name,
                                    f.kind.label()
                                ),
                            ))
                        }
                        Some(_) => {}
                    },
                    FilterAction::ForwardPlan { to, .. } => {
                        if !to.is_empty()
                            && to.iter().all(|t| own.contains(&t.to_ascii_lowercase()))
                        {
                            out.push(RuleDiagnostic::warning(
                                Some(&rule.id),
                                "forward plan only addresses this account itself",
                            ));
                        }
                    }
                    _ => {}
                }
            }
        }
        out
    }

    pub fn has_errors(&self) -> bool {
        self.validate()
            .iter()
            .any(|d| d.severity == DiagnosticSeverity::Error)
    }
}

// ---------------- apply ----------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ApplyOptions {
    /// Materialise forward plans as local drafts (never
    /// queued or sent). Default false: plans are only reported.
    pub create_forward_drafts: bool,
    /// Unix time stamped on any created draft.
    pub now_unix: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyReport {
    pub evaluation: FilterEvaluation,
    /// Actions actually executed, in order.
    pub executed: Vec<String>,
    /// Planned actions that could not execute, with reasons.
    pub failed: Vec<String>,
    pub forward_plans: Vec<ForwardPlan>,
    /// Draft ids created for forward plans (only when the
    /// host opted in); drafts are local, never queued.
    pub forward_draft_ids: Vec<String>,
}

impl FilterRuleSet {
    /// Apply to one stored message. Evaluation (with
    /// simulation) decides the plan; execution then goes
    /// through the store's own move/flag/trash methods so
    /// pending server deltas are queued exactly as for manual
    /// edits. Forward plans never send or queue mail.
    pub fn apply(
        &self,
        store: &mut MailStore,
        message_id: &str,
        options: ApplyOptions,
    ) -> Result<ApplyReport, String> {
        let msg = store
            .message(message_id)
            .cloned()
            .ok_or_else(|| format!("no message with id {message_id}"))?;
        let evaluation = self.evaluate(&msg, &store.folders);
        let mut report = ApplyReport {
            forward_plans: evaluation.forward_plans.clone(),
            evaluation,
            executed: Vec::new(),
            failed: Vec::new(),
            forward_draft_ids: Vec::new(),
        };
        let planned = report.evaluation.planned_actions.clone();
        for p in &planned {
            let ok = match &p.action {
                FilterAction::MoveToFolder(fid) => {
                    // Same refusal as dry-run simulation and
                    // validate_against_store: apply must not
                    // bypass it by skipping store validation.
                    match store.folder(fid) {
                        Some(f) if matches!(f.kind, FolderKind::Sent | FolderKind::Outbox) => false,
                        _ => store.move_message(message_id, fid),
                    }
                }
                FilterAction::MoveToArchive => {
                    move_to_system(store, message_id, FolderKind::Archive)
                }
                FilterAction::MoveToSpam => move_to_system(store, message_id, FolderKind::Spam),
                FilterAction::DeleteToTrash => {
                    // Already in Trash counts as done, not failure.
                    let in_trash = store.message(message_id).is_some_and(|m| {
                        store
                            .system_folder(&m.account_id, FolderKind::Trash)
                            .is_some_and(|t| t.id == m.folder_id)
                    });
                    in_trash || store.trash_message(message_id)
                }
                FilterAction::Tag(t) => {
                    let tag = sanitize_display_text(t, 64);
                    match store.message_mut(message_id) {
                        Some(m) => {
                            if tag.is_empty() {
                                false
                            } else if m.labels.iter().any(|l| fold_case(l) == fold_case(&tag)) {
                                true
                            } else if m.labels.len() >= 64 {
                                false
                            } else {
                                m.labels.push(tag);
                                true
                            }
                        }
                        None => false,
                    }
                }
                FilterAction::RemoveTag(t) => match store.message_mut(message_id) {
                    Some(m) => {
                        let want = fold_case(t.trim());
                        m.labels.retain(|l| fold_case(l) != want);
                        true
                    }
                    None => false,
                },
                FilterAction::Flag => store.set_flagged(message_id, true),
                FilterAction::Unflag => store.set_flagged(message_id, false),
                FilterAction::MarkRead => store.mark_read(message_id, true),
                FilterAction::MarkUnread => store.mark_read(message_id, false),
                FilterAction::ForwardPlan { .. } => true, // plan recorded above
                FilterAction::StopProcessing => true,
            };
            if ok {
                report
                    .executed
                    .push(format!("{}: {}", p.rule_name, p.description));
            } else {
                report.failed.push(format!(
                    "{}: {} (could not execute)",
                    p.rule_name, p.description
                ));
            }
        }
        if options.create_forward_drafts {
            for plan in &report.forward_plans.clone() {
                let Some(orig) = store.message(message_id).cloned() else {
                    break;
                };
                let mut n = store.drafts.len() + 1;
                let draft_id = loop {
                    let candidate = format!("filter-forward-{message_id}-{n}");
                    if store.drafts.iter().all(|d| d.id != candidate) {
                        break candidate;
                    }
                    n += 1;
                };
                let mut draft = ComposeDraft::new(&draft_id, &orig.account_id, options.now_unix);
                draft.to = plan.to.clone();
                draft.subject = plan.subject.clone();
                let body: String = orig.body_text.chars().take(65_536).collect();
                draft.body = format!(
                    "{}\n\n---------- Forwarded message ----------\nFrom: {}\nSubject: {}\nDate: {}\n\n{}",
                    plan.note.as_deref().unwrap_or(""),
                    orig.from.full(),
                    orig.subject_display(),
                    crate::interop::rfc2822_date(orig.date_unix),
                    body
                );
                store.drafts.push(draft);
                report.forward_draft_ids.push(draft_id);
            }
        }
        Ok(report)
    }

    /// Apply to every message in one folder (bounded batch).
    /// Returns (messages with at least one matched rule,
    /// executed action lines).
    pub fn apply_to_folder(
        &self,
        store: &mut MailStore,
        folder_id: &str,
        options: ApplyOptions,
    ) -> (usize, Vec<String>) {
        let ids: Vec<String> = store
            .messages
            .iter()
            .filter(|m| m.folder_id == folder_id)
            .take(MAX_BATCH_MESSAGES)
            .map(|m| m.id.clone())
            .collect();
        let mut touched = 0;
        let mut lines = Vec::new();
        for id in ids {
            if let Ok(report) = self.apply(store, &id, options) {
                if !report.evaluation.matched_rule_ids.is_empty() {
                    touched += 1;
                    lines.extend(report.executed);
                    lines.extend(report.failed);
                }
            }
            if lines.len() >= 4096 {
                lines.truncate(4096);
                break;
            }
        }
        (touched, lines)
    }
}

fn move_to_system(store: &mut MailStore, message_id: &str, kind: FolderKind) -> bool {
    let target = store
        .message(message_id)
        .map(|m| m.account_id.clone())
        .and_then(|acc| store.system_folder(&acc, kind).map(|f| f.id.clone()));
    match target {
        Some(fid) => store.move_message(message_id, &fid),
        None => false,
    }
}

// ---------------- legacy Rule conversion ----------------

impl From<&Rule> for FilterRule {
    fn from(rule: &Rule) -> FilterRule {
        let conditions = rule
            .conditions
            .iter()
            .map(|c| match c {
                Condition::FromContains(n) => {
                    FilterCondition::Sender(Pattern::contains(n.trim().to_string()))
                }
                Condition::ToContains(n) => {
                    FilterCondition::Recipient(Pattern::contains(n.trim().to_string()))
                }
                Condition::SubjectContains(n) => {
                    FilterCondition::Subject(Pattern::contains(n.trim().to_string()))
                }
                Condition::BodyContains(n) => {
                    FilterCondition::Body(Pattern::contains(n.trim().to_string()))
                }
                Condition::HasAttachment => FilterCondition::HasAttachment(true),
                Condition::IsUnread => FilterCondition::IsUnread(true),
                Condition::FromDomain(n) => FilterCondition::SenderDomain {
                    domain: n.clone(),
                    include_subdomains: false,
                },
                Condition::LabelContains(n) => {
                    FilterCondition::Label(Pattern::contains(n.trim().to_string()))
                }
                Condition::AttachmentNameContains(n) => {
                    FilterCondition::AttachmentName(Pattern::contains(n.trim().to_string()))
                }
                Condition::IsFlagged => FilterCondition::IsFlagged(true),
                Condition::DateBefore(t) => FilterCondition::DateBefore(*t),
                Condition::DateAfter(t) => FilterCondition::DateAfter(*t),
            })
            .collect();
        let actions = rule
            .actions
            .iter()
            .map(|a| match a {
                RuleAction::MoveToFolder(f) => FilterAction::MoveToFolder(f.clone()),
                RuleAction::MarkRead => FilterAction::MarkRead,
                RuleAction::Flag => FilterAction::Flag,
                RuleAction::AddLabel(l) => FilterAction::Tag(l.clone()),
                RuleAction::MoveToTrash => FilterAction::DeleteToTrash,
                RuleAction::MarkUnread => FilterAction::MarkUnread,
                RuleAction::Unflag => FilterAction::Unflag,
                RuleAction::MoveToArchive => FilterAction::MoveToArchive,
            })
            .collect();
        FilterRule {
            id: rule.id.clone(),
            name: rule.name.clone(),
            enabled: rule.enabled,
            priority: 100,
            mode: rule.mode,
            conditions,
            actions,
            stop_processing: rule.stop_processing,
        }
    }
}

impl FilterRuleSet {
    pub fn from_legacy(rules: &[Rule]) -> FilterRuleSet {
        // Legacy order is evaluation order; encode it as
        // ascending priorities so conversion preserves it.
        FilterRuleSet {
            rules: rules
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    let mut f = FilterRule::from(r);
                    f.priority = 100 + i as i32;
                    f
                })
                .collect(),
        }
    }

    /// Convert back to legacy store rules. A rule with any
    /// unmappable condition/action is skipped whole (never
    /// silently weakened) and named in the unmapped list.
    pub fn to_legacy(&self) -> (Vec<Rule>, Vec<String>) {
        let mut rules = Vec::new();
        let mut unmapped = Vec::new();
        for rule in self.ordered() {
            let mut conditions = Vec::new();
            let mut actions = Vec::new();
            let mut problems = Vec::new();
            for c in &rule.conditions {
                match legacy_condition(c) {
                    Some(l) => conditions.push(l),
                    None => problems.push(format!("condition: {}", c.describe())),
                }
            }
            for a in &rule.actions {
                match legacy_action(a) {
                    Some(l) => actions.push(l),
                    None => problems.push(format!("action: {}", a.describe())),
                }
            }
            if problems.is_empty() {
                rules.push(Rule {
                    id: rule.id.clone(),
                    name: rule.name.clone(),
                    enabled: rule.enabled,
                    mode: rule.mode,
                    conditions,
                    actions,
                    stop_processing: rule.stop_processing,
                });
            } else {
                unmapped.push(format!(
                    "rule {:?} skipped (legacy rules cannot express {}); priority {} also has no legacy equivalent beyond order",
                    rule.name,
                    problems.join(", "),
                    rule.priority
                ));
            }
        }
        (rules, unmapped)
    }
}

fn legacy_contains(p: &Pattern) -> Option<String> {
    // Legacy contains-matching trims its needle, so a filter
    // pattern whose edge spaces are significant has no exact
    // legacy equivalent; report it unmapped instead of
    // silently widening the match.
    if p.mode == TextMatch::Contains
        && p.case_insensitive
        && p.text.trim() == p.text
        && !p.text.is_empty()
    {
        Some(p.text.clone())
    } else {
        None
    }
}

fn legacy_condition(c: &FilterCondition) -> Option<Condition> {
    use FilterCondition::*;
    Some(match c {
        Sender(p) => Condition::FromContains(legacy_contains(p)?),
        Recipient(p) => Condition::ToContains(legacy_contains(p)?),
        Subject(p) => Condition::SubjectContains(legacy_contains(p)?),
        Body(p) => Condition::BodyContains(legacy_contains(p)?),
        Label(p) => Condition::LabelContains(legacy_contains(p)?),
        AttachmentName(p) => Condition::AttachmentNameContains(legacy_contains(p)?),
        SenderDomain {
            domain,
            include_subdomains: false,
        } => Condition::FromDomain(domain.clone()),
        HasAttachment(true) => Condition::HasAttachment,
        IsUnread(true) => Condition::IsUnread,
        IsFlagged(true) => Condition::IsFlagged,
        DateBefore(t) => Condition::DateBefore(*t),
        DateAfter(t) => Condition::DateAfter(*t),
        _ => return None,
    })
}

fn legacy_action(a: &FilterAction) -> Option<RuleAction> {
    use FilterAction::*;
    Some(match a {
        MoveToFolder(f) => RuleAction::MoveToFolder(f.clone()),
        MoveToArchive => RuleAction::MoveToArchive,
        Tag(t) => RuleAction::AddLabel(t.clone()),
        Flag => RuleAction::Flag,
        Unflag => RuleAction::Unflag,
        MarkRead => RuleAction::MarkRead,
        MarkUnread => RuleAction::MarkUnread,
        DeleteToTrash => RuleAction::MoveToTrash,
        _ => return None,
    })
}

// ---------------- JSON import / export ----------------

/// Integers beyond f64's exact range travel as strings so
/// export/import round-trips extremes (SizeAtMost(u64::MAX),
/// DateAfter(i64::MIN)) instead of refusing or rounding them.
/// Import accepts both forms; export uses a number whenever
/// it is exact, keeping ordinary documents unchanged.
fn json_u64(n: u64) -> Json {
    if n <= (1u64 << 53) - 1 {
        Json::Num(n as f64)
    } else {
        Json::Str(n.to_string())
    }
}

fn json_i64(n: i64) -> Json {
    if n.unsigned_abs() <= (1u64 << 53) - 1 {
        Json::Num(n as f64)
    } else {
        Json::Str(n.to_string())
    }
}

fn parse_json_u64(j: &Json) -> Option<u64> {
    j.as_u64()
        .or_else(|| j.as_str().and_then(|t| t.trim().parse::<u64>().ok()))
}

fn parse_json_i64(j: &Json) -> Option<i64> {
    j.as_i64()
        .or_else(|| j.as_str().and_then(|t| t.trim().parse::<i64>().ok()))
}

/// A present-but-wrong-typed boolean is an import error,
/// never a silent default: `"value": "false"` must not
/// import as true.
fn opt_bool(j: &Json, key: &str) -> Result<Option<bool>, String> {
    match j.get(key) {
        None => Ok(None),
        Some(v) => v
            .as_bool()
            .map(Some)
            .ok_or_else(|| format!("\"{key}\" must be a boolean")),
    }
}

fn pattern_json(p: &Pattern) -> Json {
    Json::Obj(vec![
        ("match".into(), Json::Str(p.mode.as_str().into())),
        ("text".into(), Json::Str(p.text.clone())),
        ("case_insensitive".into(), Json::Bool(p.case_insensitive)),
    ])
}

fn pattern_from_json(j: &Json) -> Result<Pattern, String> {
    let mode = j
        .get("match")
        .and_then(Json::as_str)
        .and_then(TextMatch::parse)
        .ok_or("pattern needs a known \"match\" kind")?;
    let text = j
        .get("text")
        .and_then(Json::as_str)
        .ok_or("pattern needs \"text\"")?
        .to_string();
    Ok(Pattern {
        mode,
        text,
        case_insensitive: opt_bool(j, "case_insensitive")?.unwrap_or(true),
    })
}

fn condition_json(c: &FilterCondition) -> Json {
    use FilterCondition::*;
    let (kind, mut fields): (&str, Vec<(String, Json)>) = match c {
        Sender(p) => ("sender", vec![("pattern".into(), pattern_json(p))]),
        SenderDomain {
            domain,
            include_subdomains,
        } => (
            "sender_domain",
            vec![
                ("domain".into(), Json::Str(domain.clone())),
                ("include_subdomains".into(), Json::Bool(*include_subdomains)),
            ],
        ),
        Recipient(p) => ("recipient", vec![("pattern".into(), pattern_json(p))]),
        Subject(p) => ("subject", vec![("pattern".into(), pattern_json(p))]),
        Body(p) => ("body", vec![("pattern".into(), pattern_json(p))]),
        Header { name, pattern } => (
            "header",
            vec![
                ("name".into(), Json::Str(name.clone())),
                ("pattern".into(), pattern_json(pattern)),
            ],
        ),
        HeaderExists { name } => (
            "header_exists",
            vec![("name".into(), Json::Str(name.clone()))],
        ),
        SizeAtLeast(n) => ("size_at_least", vec![("bytes".into(), json_u64(*n))]),
        SizeAtMost(n) => ("size_at_most", vec![("bytes".into(), json_u64(*n))]),
        AttachmentCountAtLeast(n) => (
            "attachment_count_at_least",
            vec![("count".into(), json_u64(u64::from(*n)))],
        ),
        AttachmentCountAtMost(n) => (
            "attachment_count_at_most",
            vec![("count".into(), json_u64(u64::from(*n)))],
        ),
        HasAttachment(v) => ("has_attachment", vec![("value".into(), Json::Bool(*v))]),
        AttachmentName(p) => ("attachment_name", vec![("pattern".into(), pattern_json(p))]),
        AttachmentType(p) => ("attachment_type", vec![("pattern".into(), pattern_json(p))]),
        AttachmentSizeAtLeast(n) => (
            "attachment_size_at_least",
            vec![("bytes".into(), json_u64(*n))],
        ),
        AuthVerdictIs(v) => (
            "auth_verdict",
            vec![("verdict".into(), Json::Str(v.as_str().into()))],
        ),
        AuthMethod { method, result } => (
            "auth_method",
            vec![
                ("method".into(), Json::Str(method.clone())),
                ("result".into(), Json::Str(result.as_str().into())),
            ],
        ),
        AuthMissing => ("auth_missing", vec![]),
        DisplayNameWarning(v) => (
            "display_name_warning",
            vec![("value".into(), Json::Bool(*v))],
        ),
        IsUnread(v) => ("is_unread", vec![("value".into(), Json::Bool(*v))]),
        IsFlagged(v) => ("is_flagged", vec![("value".into(), Json::Bool(*v))]),
        Label(p) => ("label", vec![("pattern".into(), pattern_json(p))]),
        DateBefore(t) => ("date_before", vec![("unix".into(), json_i64(*t))]),
        DateAfter(t) => ("date_after", vec![("unix".into(), json_i64(*t))]),
        Automated(v) => ("automated", vec![("value".into(), Json::Bool(*v))]),
        Not(inner) => ("not", vec![("condition".into(), condition_json(inner))]),
    };
    let mut obj = vec![("kind".to_string(), Json::Str(kind.into()))];
    obj.append(&mut fields);
    Json::Obj(obj)
}

fn condition_from_json(j: &Json, depth: usize) -> Result<FilterCondition, String> {
    use FilterCondition::*;
    if depth > MAX_NOT_DEPTH {
        return Err("condition nesting too deep".into());
    }
    let kind = j
        .get("kind")
        .and_then(Json::as_str)
        .ok_or("condition needs a \"kind\"")?;
    let pattern = |j: &Json| -> Result<Pattern, String> {
        pattern_from_json(j.get("pattern").ok_or("condition needs \"pattern\"")?)
    };
    let value = |j: &Json| -> Result<bool, String> { Ok(opt_bool(j, "value")?.unwrap_or(true)) };
    let bytes = |j: &Json| -> Result<u64, String> {
        j.get("bytes")
            .and_then(parse_json_u64)
            .ok_or_else(|| "condition needs \"bytes\"".to_string())
    };
    let count = |j: &Json| -> Result<u32, String> {
        j.get("count")
            .and_then(parse_json_u64)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| "condition needs bounded \"count\"".to_string())
    };
    let unix = |j: &Json| -> Result<i64, String> {
        j.get("unix")
            .and_then(parse_json_i64)
            .ok_or_else(|| "condition needs \"unix\"".to_string())
    };
    Ok(match kind {
        "sender" => Sender(pattern(j)?),
        "sender_domain" => SenderDomain {
            domain: j
                .get("domain")
                .and_then(Json::as_str)
                .ok_or("sender_domain needs \"domain\"")?
                .to_string(),
            include_subdomains: opt_bool(j, "include_subdomains")?.unwrap_or(false),
        },
        "recipient" => Recipient(pattern(j)?),
        "subject" => Subject(pattern(j)?),
        "body" => Body(pattern(j)?),
        "header" => Header {
            name: j
                .get("name")
                .and_then(Json::as_str)
                .ok_or("header needs \"name\"")?
                .to_string(),
            pattern: pattern(j)?,
        },
        "header_exists" => HeaderExists {
            name: j
                .get("name")
                .and_then(Json::as_str)
                .ok_or("header_exists needs \"name\"")?
                .to_string(),
        },
        "size_at_least" => SizeAtLeast(bytes(j)?),
        "size_at_most" => SizeAtMost(bytes(j)?),
        "attachment_count_at_least" => AttachmentCountAtLeast(count(j)?),
        "attachment_count_at_most" => AttachmentCountAtMost(count(j)?),
        "has_attachment" => HasAttachment(value(j)?),
        "attachment_name" => AttachmentName(pattern(j)?),
        "attachment_type" => AttachmentType(pattern(j)?),
        "attachment_size_at_least" => AttachmentSizeAtLeast(bytes(j)?),
        "auth_verdict" => AuthVerdictIs(
            j.get("verdict")
                .and_then(Json::as_str)
                .and_then(AuthVerdict::parse)
                .ok_or("auth_verdict needs a known \"verdict\"")?,
        ),
        "auth_method" => AuthMethod {
            method: j
                .get("method")
                .and_then(Json::as_str)
                .ok_or("auth_method needs \"method\"")?
                .to_ascii_lowercase(),
            result: {
                let token = j
                    .get("result")
                    .and_then(Json::as_str)
                    .ok_or("auth_method needs \"result\"")?;
                let parsed = AuthResult::parse(token);
                if parsed == AuthResult::Other && token != "other" {
                    return Err(format!("unknown auth result {token:?}"));
                }
                parsed
            },
        },
        "auth_missing" => AuthMissing,
        "display_name_warning" => DisplayNameWarning(value(j)?),
        "is_unread" => IsUnread(value(j)?),
        "is_flagged" => IsFlagged(value(j)?),
        "label" => Label(pattern(j)?),
        "date_before" => DateBefore(unix(j)?),
        "date_after" => DateAfter(unix(j)?),
        "automated" => Automated(value(j)?),
        "not" => Not(Box::new(condition_from_json(
            j.get("condition").ok_or("not needs \"condition\"")?,
            depth + 1,
        )?)),
        other => return Err(format!("unknown condition kind {other:?}")),
    })
}

fn action_json(a: &FilterAction) -> Json {
    use FilterAction::*;
    let (kind, mut fields): (&str, Vec<(String, Json)>) = match a {
        MoveToFolder(f) => (
            "move_to_folder",
            vec![("folder_id".into(), Json::Str(f.clone()))],
        ),
        MoveToArchive => ("move_to_archive", vec![]),
        MoveToSpam => ("move_to_spam", vec![]),
        Tag(t) => ("tag", vec![("label".into(), Json::Str(t.clone()))]),
        RemoveTag(t) => ("remove_tag", vec![("label".into(), Json::Str(t.clone()))]),
        Flag => ("flag", vec![]),
        Unflag => ("unflag", vec![]),
        MarkRead => ("mark_read", vec![]),
        MarkUnread => ("mark_unread", vec![]),
        ForwardPlan { to, note } => (
            "forward_plan",
            vec![
                (
                    "to".into(),
                    Json::Arr(to.iter().cloned().map(Json::Str).collect()),
                ),
                (
                    "note".into(),
                    note.clone().map(Json::Str).unwrap_or(Json::Null),
                ),
            ],
        ),
        DeleteToTrash => ("delete_to_trash", vec![]),
        StopProcessing => ("stop_processing", vec![]),
    };
    let mut obj = vec![("kind".to_string(), Json::Str(kind.into()))];
    obj.append(&mut fields);
    Json::Obj(obj)
}

fn action_from_json(j: &Json) -> Result<FilterAction, String> {
    use FilterAction::*;
    let kind = j
        .get("kind")
        .and_then(Json::as_str)
        .ok_or("action needs a \"kind\"")?;
    Ok(match kind {
        "move_to_folder" => MoveToFolder(
            j.get("folder_id")
                .and_then(Json::as_str)
                .ok_or("move_to_folder needs \"folder_id\"")?
                .to_string(),
        ),
        "move_to_archive" => MoveToArchive,
        "move_to_spam" => MoveToSpam,
        "tag" => Tag(j
            .get("label")
            .and_then(Json::as_str)
            .ok_or("tag needs \"label\"")?
            .to_string()),
        "remove_tag" => RemoveTag(
            j.get("label")
                .and_then(Json::as_str)
                .ok_or("remove_tag needs \"label\"")?
                .to_string(),
        ),
        "flag" => Flag,
        "unflag" => Unflag,
        "mark_read" => MarkRead,
        "mark_unread" => MarkUnread,
        "forward_plan" => ForwardPlan {
            to: j
                .get("to")
                .and_then(Json::as_arr)
                .ok_or("forward_plan needs \"to\" array")?
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_string)
                        .ok_or_else(|| "forward_plan recipients must be strings".to_string())
                })
                .collect::<Result<Vec<_>, _>>()?,
            note: match j.get("note") {
                None | Some(Json::Null) => None,
                Some(v) => Some(
                    v.as_str()
                        .ok_or("forward_plan \"note\" must be a string or null")?
                        .to_string(),
                ),
            },
        },
        "delete_to_trash" => DeleteToTrash,
        "stop_processing" => StopProcessing,
        other => return Err(format!("unknown action kind {other:?}")),
    })
}

impl FilterRuleSet {
    pub fn export_json(&self) -> String {
        let rules: Vec<Json> = self
            .rules
            .iter()
            .map(|r| {
                Json::Obj(vec![
                    ("id".into(), Json::Str(r.id.clone())),
                    ("name".into(), Json::Str(r.name.clone())),
                    ("enabled".into(), Json::Bool(r.enabled)),
                    ("priority".into(), Json::Num(r.priority as f64)),
                    (
                        "mode".into(),
                        Json::Str(
                            match r.mode {
                                MatchMode::All => "all",
                                MatchMode::Any => "any",
                            }
                            .into(),
                        ),
                    ),
                    ("stop_processing".into(), Json::Bool(r.stop_processing)),
                    (
                        "conditions".into(),
                        Json::Arr(r.conditions.iter().map(condition_json).collect()),
                    ),
                    (
                        "actions".into(),
                        Json::Arr(r.actions.iter().map(action_json).collect()),
                    ),
                ])
            })
            .collect();
        Json::Obj(vec![
            (
                "format".into(),
                Json::Str("crabby-mail-filter-rules".into()),
            ),
            ("version".into(), Json::Num(1.0)),
            ("rules".into(), Json::Arr(rules)),
        ])
        .to_string_pretty()
    }

    /// Bounded import. Unknown kinds and any validation
    /// *error* refuse the whole set (no partial import);
    /// warnings are available via [`FilterRuleSet::validate`]
    /// on the returned set.
    pub fn import_json(text: &str) -> Result<FilterRuleSet, String> {
        if text.len() > MAX_RULE_SET_JSON_BYTES {
            return Err(format!(
                "rule set JSON exceeds {MAX_RULE_SET_JSON_BYTES} bytes"
            ));
        }
        let root = parse_json(text)?;
        if root.get("format").and_then(Json::as_str) != Some("crabby-mail-filter-rules") {
            return Err("not a crabby-mail-filter-rules document".into());
        }
        if root.get("version").and_then(Json::as_i64) != Some(1) {
            return Err("unsupported filter-rules version".into());
        }
        let items = root
            .get("rules")
            .and_then(Json::as_arr)
            .ok_or("document needs a \"rules\" array")?;
        if items.len() > MAX_FILTER_RULES {
            return Err(format!("too many rules (max {MAX_FILTER_RULES})"));
        }
        let mut rules = Vec::new();
        for item in items {
            for (key, max) in [
                ("conditions", MAX_FILTER_CONDITIONS),
                ("actions", MAX_FILTER_ACTIONS),
            ] {
                if item
                    .get(key)
                    .and_then(Json::as_arr)
                    .is_some_and(|a| a.len() > max)
                {
                    return Err(format!("rule has too many {key} (max {max})"));
                }
            }
            let conditions = item
                .get("conditions")
                .and_then(Json::as_arr)
                .ok_or("rule needs a \"conditions\" array")?
                .iter()
                .map(|c| condition_from_json(c, 0))
                .collect::<Result<Vec<_>, _>>()?;
            let actions = item
                .get("actions")
                .and_then(Json::as_arr)
                .ok_or("rule needs an \"actions\" array")?
                .iter()
                .map(action_from_json)
                .collect::<Result<Vec<_>, _>>()?;
            rules.push(FilterRule {
                id: item
                    .get("id")
                    .and_then(Json::as_str)
                    .ok_or("rule needs \"id\"")?
                    .to_string(),
                name: item
                    .get("name")
                    .and_then(Json::as_str)
                    .ok_or("rule needs \"name\"")?
                    .to_string(),
                enabled: opt_bool(item, "enabled")?.unwrap_or(true),
                priority: match item.get("priority") {
                    None => 100,
                    Some(v) => {
                        let n = parse_json_i64(v).ok_or("rule \"priority\" must be an integer")?;
                        i32::try_from(n)
                            .ok()
                            .filter(|n| (-1_000_000..=1_000_000).contains(n))
                            .ok_or("rule \"priority\" out of range")?
                    }
                },
                mode: match item.get("mode") {
                    None => MatchMode::All,
                    Some(v) => match v.as_str() {
                        Some("all") => MatchMode::All,
                        Some("any") => MatchMode::Any,
                        _ => return Err("rule \"mode\" must be \"all\" or \"any\"".into()),
                    },
                },
                conditions,
                actions,
                stop_processing: opt_bool(item, "stop_processing")?.unwrap_or(false),
            });
        }
        let set = FilterRuleSet { rules };
        let errors: Vec<String> = set
            .validate()
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
            .map(|d| d.describe())
            .collect();
        if errors.is_empty() {
            Ok(set)
        } else {
            Err(format!("invalid rule set: {}", errors.join("; ")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authentication::evaluate_sender_authentication;
    use crate::{demo_mailbox, Attachment, Flags};

    fn msg() -> Message {
        Message {
            id: "m1".into(),
            account_id: "acc".into(),
            folder_id: "inbox".into(),
            message_id_header: Some("abc@example.com".into()),
            in_reply_to: None,
            references: Vec::new(),
            from: Address::new(Some("Alice Billing"), "alice@billing.example.com"),
            to: vec![Address::new(None, "me@example.org")],
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: "Invoice #42 due".into(),
            date_unix: 1_700_000_000,
            body_text: "Please pay the invoice total. Secret body word: zebra.".into(),
            body_html: None,
            flags: Flags::default(),
            attachments: vec![Attachment {
                filename: "invoice-42.pdf".into(),
                content_type: "application/pdf".into(),
                size_bytes: 2048,
                data: Vec::new(),
                mime_section: None,
                transfer_encoding: None,
            }],
            labels: vec!["Finance".into()],
            modseq: None,
            list_unsubscribe: None,
            list_unsubscribe_post: false,
            list_id: Some("billing.example.com".into()),
            auto_submitted: None,
            authentication: None,
            autocrypt: None,
            autocrypt_gossip: Vec::new(),
            arc_headers: Vec::new(),
            report_body: None,
            tnef_summary: None,
            smime_summary: None,
            list_post: None,
            list_help: None,
            list_subscribe: None,
        }
    }

    fn rule(
        id: &str,
        priority: i32,
        conds: Vec<FilterCondition>,
        acts: Vec<FilterAction>,
    ) -> FilterRule {
        FilterRule {
            priority,
            conditions: conds,
            actions: acts,
            ..FilterRule::new(id, id)
        }
    }

    #[test]
    fn glob_and_pattern_modes_are_bounded_and_exact() {
        assert!(glob_matches("*.pdf", "invoice-42.pdf"));
        assert!(glob_matches("inv?ice-*", "invoice-42"));
        assert!(!glob_matches("*.pdf", "invoice-42.pdf.bak"));
        assert!(!glob_matches("*a*a*a*b", &"a".repeat(5000)));
        let p = Pattern::new(TextMatch::StartsWith, "invoice");
        assert_eq!(p.matches("Invoice #42"), Ok(true));
        let cs = Pattern {
            case_insensitive: false,
            ..p.clone()
        };
        assert_eq!(cs.matches("Invoice #42"), Ok(false));
        let re = Pattern::new(TextMatch::Regex, r"^invoice #[0-9]+");
        assert_eq!(re.matches("Invoice #42 due"), Ok(true));
        let bad = Pattern::new(TextMatch::Regex, "([");
        assert!(bad.matches("x").is_err());
        assert_eq!(Pattern::contains("").matches("anything"), Ok(false));
    }

    #[test]
    fn conditions_cover_sender_subject_body_header_size_attachments_auth() {
        let mut m = msg();
        m.authentication = evaluate_sender_authentication(
            &m.from.clone(),
            None,
            &["mx.example.org; dmarc=fail header.from=billing.example.com; spf=pass smtp.mailfrom=billing.example.com".to_string()],
            None,
            &[],
        );
        let set = FilterRuleSet::new(vec![rule(
            "r1",
            10,
            vec![
                FilterCondition::SenderDomain {
                    domain: "example.com".into(),
                    include_subdomains: true,
                },
                FilterCondition::Subject(Pattern::new(TextMatch::Glob, "invoice *")),
                FilterCondition::Body(Pattern::contains("zebra")),
                FilterCondition::Header {
                    name: "list-id".into(),
                    pattern: Pattern::contains("billing"),
                },
                FilterCondition::SizeAtLeast(2000),
                FilterCondition::AttachmentType(Pattern::contains("pdf")),
                FilterCondition::AttachmentSizeAtLeast(1024),
                FilterCondition::AuthVerdictIs(AuthVerdict::Failed),
                FilterCondition::AuthMethod {
                    method: "spf".into(),
                    result: AuthResult::Pass,
                },
                FilterCondition::Not(Box::new(FilterCondition::Automated(true))),
            ],
            vec![FilterAction::Tag("Bills".into()), FilterAction::MarkRead],
        )]);
        let eval = set.evaluate(&m, &[]);
        assert_eq!(eval.matched_rule_ids, vec!["r1".to_string()]);
        assert!(
            eval.rules[0].conditions.iter().all(|c| c.matched),
            "{:?}",
            eval.rules[0].conditions
        );
        // Body content is never echoed into explanations
        // (the caller-supplied pattern text itself may appear).
        assert!(!format!("{:?}", eval).contains("Secret body word"));
        assert!(eval.resulting_read);
        assert!(eval.resulting_labels.contains(&"Bills".to_string()));
        // Unstored header honestly never matches; auth absence
        // is not a failure verdict.
        let set2 = FilterRuleSet::new(vec![
            rule(
                "h",
                1,
                vec![FilterCondition::HeaderExists {
                    name: "X-Custom".into(),
                }],
                vec![FilterAction::Flag],
            ),
            rule(
                "a",
                2,
                vec![FilterCondition::AuthMissing],
                vec![FilterAction::Flag],
            ),
        ]);
        let bare = msg();
        let eval2 = set2.evaluate(&bare, &[]);
        assert_eq!(eval2.matched_rule_ids, vec!["a".to_string()]);
        assert!(eval2.rules[0].conditions[0].detail.contains("not stored"));
    }

    #[test]
    fn priority_stop_and_simulation_drive_dry_run() {
        let m = msg();
        let mut stopper = rule(
            "first",
            1,
            vec![FilterCondition::Subject(Pattern::contains("invoice"))],
            vec![FilterAction::Tag("Seen".into())],
        );
        stopper.stop_processing = true;
        let set = FilterRuleSet::new(vec![
            rule(
                "later",
                50,
                vec![FilterCondition::Label(Pattern::contains("seen"))],
                vec![FilterAction::Flag],
            ),
            stopper,
            rule(
                "never",
                60,
                vec![FilterCondition::Subject(Pattern::contains("invoice"))],
                vec![FilterAction::DeleteToTrash],
            ),
        ]);
        let eval = set.evaluate(&m, &[]);
        // Priority order, not set order; stop skips the rest
        // (including the rule that would have matched the
        // simulated tag).
        assert_eq!(eval.rules[0].rule_id, "first");
        assert_eq!(eval.matched_rule_ids, vec!["first".to_string()]);
        assert_eq!(eval.stopped_by.as_deref(), Some("first"));
        assert!(eval.rules[1]
            .skipped_reason
            .as_deref()
            .unwrap()
            .contains("stopped"));
        // Without stop, the simulated tag feeds the next rule.
        let mut set2 = set.clone();
        set2.rules
            .iter_mut()
            .for_each(|r| r.stop_processing = false);
        let eval2 = set2.evaluate(&m, &[]);
        assert!(eval2.matched_rule_ids.contains(&"later".to_string()));
        assert!(eval2.resulting_flagged);
    }

    #[test]
    fn validation_conflicts_and_reachability() {
        let set = FilterRuleSet::new(vec![
            rule(
                "bad",
                1,
                vec![FilterCondition::Subject(Pattern::new(
                    TextMatch::Regex,
                    "([",
                ))],
                vec![FilterAction::ForwardPlan {
                    to: vec!["not-an-email".into()],
                    note: None,
                }],
            ),
            rule(
                "contra",
                5,
                vec![
                    FilterCondition::SizeAtLeast(100),
                    FilterCondition::SizeAtMost(10),
                ],
                vec![FilterAction::MarkRead, FilterAction::MarkUnread],
            ),
            rule(
                "a",
                9,
                vec![FilterCondition::Subject(Pattern::contains("x"))],
                vec![FilterAction::MarkRead],
            ),
            rule(
                "b",
                9,
                vec![FilterCondition::Subject(Pattern::contains("x"))],
                vec![FilterAction::MarkUnread],
            ),
            {
                let mut r = rule(
                    "all",
                    20,
                    vec![FilterCondition::SizeAtLeast(0)],
                    vec![FilterAction::Tag("All".into())],
                );
                r.stop_processing = true;
                r
            },
            rule(
                "shadowed",
                30,
                vec![FilterCondition::Subject(Pattern::contains("y"))],
                vec![FilterAction::Flag],
            ),
        ]);
        let diags = set.validate();
        let text: Vec<String> = diags.iter().map(|d| d.describe()).collect();
        assert!(text.iter().any(|t| t.contains("invalid regex")), "{text:?}");
        assert!(
            text.iter().any(|t| t.contains("invalid forward recipient")),
            "{text:?}"
        );
        assert!(
            text.iter()
                .any(|t| t.contains("size conditions contradict")),
            "{text:?}"
        );
        assert!(
            text.iter().any(|t| t.contains("contradictory actions")),
            "{text:?}"
        );
        assert!(
            text.iter().any(|t| t.contains("potential conflict")),
            "{text:?}"
        );
        assert!(text.iter().any(|t| t.contains("unreachable")), "{text:?}");
        assert!(set.has_errors());
        // Invalid rules are skipped in evaluation, not run.
        let m = msg();
        let eval = set.evaluate(&m, &[]);
        let bad = eval.rules.iter().find(|r| r.rule_id == "bad").unwrap();
        assert!(bad.skipped_reason.as_deref().unwrap().contains("invalid"));
    }

    #[test]
    fn json_round_trip_and_import_refusals() {
        let set = FilterRuleSet::new(vec![
            rule(
                "r1",
                7,
                vec![
                    FilterCondition::Sender(Pattern::new(TextMatch::Glob, "*@example.com")),
                    FilterCondition::AuthMethod {
                        method: "dmarc".into(),
                        result: AuthResult::Fail,
                    },
                    FilterCondition::Not(Box::new(FilterCondition::HasAttachment(false))),
                ],
                vec![
                    FilterAction::MoveToArchive,
                    FilterAction::ForwardPlan {
                        to: vec!["team@example.org".into()],
                        note: Some("triage".into()),
                    },
                    FilterAction::StopProcessing,
                ],
            ),
            rule(
                "r2",
                8,
                vec![FilterCondition::SizeAtMost(5000)],
                vec![FilterAction::DeleteToTrash],
            ),
        ]);
        let json = set.export_json();
        let back = FilterRuleSet::import_json(&json).unwrap();
        assert_eq!(back, set);
        assert!(FilterRuleSet::import_json("{}").is_err());
        assert!(FilterRuleSet::import_json(&json.replace("sender", "telepathy")).is_err());
        assert!(FilterRuleSet::import_json(&"x".repeat(MAX_RULE_SET_JSON_BYTES + 1)).is_err());
        // A structurally invalid set refuses import whole.
        let bad = json.replace("team@example.org", "nope");
        assert!(FilterRuleSet::import_json(&bad).is_err());
    }

    #[test]
    fn legacy_conversion_round_trips_and_reports_unmapped() {
        let legacy = vec![Rule {
            id: "l1".into(),
            name: "Invoices".into(),
            enabled: true,
            mode: MatchMode::All,
            conditions: vec![Condition::SubjectContains("invoice".into())],
            actions: vec![RuleAction::AddLabel("Finance".into()), RuleAction::MarkRead],
            stop_processing: false,
        }];
        let set = FilterRuleSet::from_legacy(&legacy);
        let (back, unmapped) = set.to_legacy();
        assert_eq!(back, legacy);
        assert!(unmapped.is_empty());
        let rich = FilterRuleSet::new(vec![rule(
            "rich",
            1,
            vec![FilterCondition::AuthVerdictIs(AuthVerdict::Failed)],
            vec![FilterAction::MoveToSpam],
        )]);
        let (back2, unmapped2) = rich.to_legacy();
        assert!(back2.is_empty());
        assert_eq!(unmapped2.len(), 1);
        assert!(unmapped2[0].contains("auth verdict"));
    }

    #[test]
    fn apply_executes_through_store_and_forward_is_plan_only() {
        let mut store = demo_mailbox(1_700_000_000);
        let account = store.accounts[0].id.clone();
        let inbox = store
            .system_folder(&account, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let trash = store
            .system_folder(&account, FolderKind::Trash)
            .unwrap()
            .id
            .clone();
        let id = store
            .messages
            .iter()
            .find(|m| m.folder_id == inbox)
            .unwrap()
            .id
            .clone();
        let subject_word = store
            .message(&id)
            .unwrap()
            .subject
            .split_whitespace()
            .next()
            .unwrap()
            .to_string();
        let drafts_before = store.drafts.len();
        let set = FilterRuleSet::new(vec![rule(
            "apply",
            1,
            vec![FilterCondition::Subject(Pattern::contains(subject_word))],
            vec![
                FilterAction::Tag("Triaged".into()),
                FilterAction::MarkRead,
                FilterAction::ForwardPlan {
                    to: vec!["team@example.org".into()],
                    note: None,
                },
                FilterAction::DeleteToTrash,
            ],
        )]);
        // Store-aware validation: Sent is not a legal target.
        let sent = store
            .system_folder(&account, FolderKind::Sent)
            .unwrap()
            .id
            .clone();
        let bad = FilterRuleSet::new(vec![rule(
            "bad",
            1,
            vec![FilterCondition::Subject(Pattern::contains("x"))],
            vec![FilterAction::MoveToFolder(sent)],
        )]);
        assert!(bad
            .validate_against_store(&store)
            .iter()
            .any(|d| d.severity == DiagnosticSeverity::Error));
        // Default apply: forward is a plan only, no draft, no send.
        let report = set.apply(&mut store, &id, ApplyOptions::default()).unwrap();
        assert_eq!(report.forward_plans.len(), 1);
        assert!(report.forward_draft_ids.is_empty());
        assert_eq!(store.drafts.len(), drafts_before);
        let m = store.message(&id).unwrap();
        assert_eq!(m.folder_id, trash);
        assert!(m.flags.read);
        assert!(m.labels.contains(&"Triaged".to_string()));
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        // Opt-in draft materialisation: local draft, still not queued.
        let outbox_before = store.outbox_queue.len();
        let report2 = set
            .apply(
                &mut store,
                &id,
                ApplyOptions {
                    create_forward_drafts: true,
                    now_unix: 1_700_000_100,
                },
            )
            .unwrap();
        assert_eq!(report2.forward_draft_ids.len(), 1);
        assert_eq!(store.outbox_queue.len(), outbox_before);
        let draft = store
            .drafts
            .iter()
            .find(|d| d.id == report2.forward_draft_ids[0])
            .unwrap();
        assert_eq!(draft.to, vec!["team@example.org".to_string()]);
        assert!(draft.subject.starts_with("Fwd: "));
        assert!(set
            .apply(&mut store, "no-such-id", ApplyOptions::default())
            .is_err());
    }
    #[test]
    fn unicode_case_folding_across_modes_and_tags() {
        assert_eq!(Pattern::contains("strasse").matches("Straße"), Ok(true));
        assert_eq!(Pattern::contains("STRASSE").matches("straße"), Ok(true));
        assert_eq!(Pattern::contains("οδος").matches("ΟΔΟΣ"), Ok(true));
        assert_eq!(
            Pattern::new(TextMatch::Glob, "café-*.pdf").matches("CAFÉ-1.PDF"),
            Ok(true)
        );
        assert_eq!(
            Pattern::new(TextMatch::Regex, "café").matches("CAFÉ"),
            Ok(true)
        );
        assert_eq!(
            Pattern::new(TextMatch::Regex, "straße").matches("STRAßE"),
            Ok(true)
        );
        let cs = Pattern {
            case_insensitive: false,
            ..Pattern::contains("strasse")
        };
        assert_eq!(cs.matches("Straße"), Ok(false));
        let set = FilterRuleSet::new(vec![
            rule(
                "tag",
                1,
                vec![FilterCondition::Subject(Pattern::contains("invoice"))],
                vec![FilterAction::Tag("Straße".into())],
            ),
            rule(
                "untag",
                2,
                vec![FilterCondition::Label(Pattern::contains("STRASSE"))],
                vec![FilterAction::RemoveTag("strasse".into())],
            ),
        ]);
        let eval = set.evaluate(&msg(), &[]);
        assert_eq!(eval.matched_rule_ids.len(), 2);
        assert!(
            !eval.resulting_labels.iter().any(|l| l == "Straße"),
            "{:?}",
            eval.resulting_labels
        );
    }

    #[test]
    fn stop_processing_action_truncates_rest_of_rule() {
        let set = FilterRuleSet::new(vec![
            rule(
                "stopper",
                1,
                vec![FilterCondition::Subject(Pattern::contains("invoice"))],
                vec![
                    FilterAction::Tag("Before".into()),
                    FilterAction::StopProcessing,
                    FilterAction::Tag("After".into()),
                    FilterAction::DeleteToTrash,
                ],
            ),
            rule(
                "later",
                2,
                vec![FilterCondition::Subject(Pattern::contains("invoice"))],
                vec![FilterAction::Tag("Later".into())],
            ),
        ]);
        let eval = set.evaluate(&msg(), &[]);
        assert!(eval.resulting_labels.contains(&"Before".to_string()));
        assert!(!eval.resulting_labels.contains(&"After".to_string()));
        assert!(!eval.resulting_labels.contains(&"Later".to_string()));
        assert_eq!(eval.stopped_by.as_deref(), Some("stopper"));
        assert_eq!(eval.planned_actions.len(), 2);
        let text: Vec<String> = set.validate().iter().map(|d| d.describe()).collect();
        assert!(
            text.iter().any(|t| t.contains("after stop-processing")),
            "{text:?}"
        );
    }

    #[test]
    fn attachment_size_zero_and_sender_domain_hostile() {
        let mut bare = msg();
        bare.attachments.clear();
        let set = FilterRuleSet::new(vec![rule(
            "att0",
            1,
            vec![FilterCondition::AttachmentSizeAtLeast(0)],
            vec![FilterAction::Flag],
        )]);
        assert!(set.evaluate(&bare, &[]).matched_rule_ids.is_empty());
        let mut zero = msg();
        zero.attachments[0].size_bytes = 0;
        assert_eq!(set.evaluate(&zero, &[]).matched_rule_ids.len(), 1);
        let domain_rule = |include: bool| {
            FilterRuleSet::new(vec![rule(
                "dom",
                1,
                vec![FilterCondition::SenderDomain {
                    domain: "example.com".into(),
                    include_subdomains: include,
                }],
                vec![FilterAction::Flag],
            )])
        };
        for (email, include, want) in [
            ("example.com", false, false),
            ("@example.com", false, false),
            ("a@.example.com", true, false),
            ("a@mail.example.com.", true, true),
            ("a@example.com.", false, true),
            ("a@badexample.com", true, false),
            ("a@mail.example.com", false, false),
        ] {
            let mut m = msg();
            m.from = Address::new(None, email);
            assert_eq!(
                !domain_rule(include)
                    .evaluate(&m, &[])
                    .matched_rule_ids
                    .is_empty(),
                want,
                "{email} include={include}"
            );
        }
        for bad in [
            ".example.com",
            "example..com",
            "-bad.example.com",
            "exa_mple.com",
            "example.com-",
        ] {
            let set = FilterRuleSet::new(vec![rule(
                "dom",
                1,
                vec![FilterCondition::SenderDomain {
                    domain: bad.into(),
                    include_subdomains: false,
                }],
                vec![FilterAction::Flag],
            )]);
            assert!(set.has_errors(), "{bad} should be invalid");
        }
    }

    #[test]
    fn dry_run_and_apply_agree_and_refuse_sent_move() {
        let mut store = demo_mailbox(1_700_000_000);
        let account = store.accounts[0].id.clone();
        let inbox = store
            .system_folder(&account, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let sent = store
            .system_folder(&account, FolderKind::Sent)
            .unwrap()
            .id
            .clone();
        let archive = store
            .system_folder(&account, FolderKind::Archive)
            .unwrap()
            .id
            .clone();
        let id = store
            .messages
            .iter()
            .find(|m| m.folder_id == inbox)
            .unwrap()
            .id
            .clone();
        let word = store
            .message(&id)
            .unwrap()
            .subject
            .split_whitespace()
            .next()
            .unwrap()
            .to_string();
        let bad = FilterRuleSet::new(vec![rule(
            "sent",
            1,
            vec![FilterCondition::Subject(Pattern::contains(word.clone()))],
            vec![FilterAction::MoveToFolder(sent)],
        )]);
        let dry = bad.evaluate(store.message(&id).unwrap(), &store.folders);
        assert_eq!(dry.resulting_folder_id, inbox);
        let report = bad.apply(&mut store, &id, ApplyOptions::default()).unwrap();
        assert_eq!(report.failed.len(), 1, "{:?}", report);
        assert_eq!(store.message(&id).unwrap().folder_id, inbox);
        let set = FilterRuleSet::new(vec![
            rule(
                "one",
                1,
                vec![FilterCondition::Subject(Pattern::contains(word))],
                vec![
                    FilterAction::Tag("Triaged".into()),
                    FilterAction::MarkRead,
                    FilterAction::Flag,
                ],
            ),
            rule(
                "two",
                2,
                vec![FilterCondition::Label(Pattern::contains("triaged"))],
                vec![FilterAction::MoveToArchive],
            ),
        ]);
        let dry = set.evaluate(store.message(&id).unwrap(), &store.folders);
        let report = set.apply(&mut store, &id, ApplyOptions::default()).unwrap();
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        let m = store.message(&id).unwrap();
        assert_eq!(m.folder_id, archive);
        assert_eq!(m.folder_id, dry.resulting_folder_id);
        assert_eq!(m.flags.read, dry.resulting_read);
        assert_eq!(m.flags.flagged, dry.resulting_flagged);
        assert_eq!(m.labels, dry.resulting_labels);
        let full_id = store
            .messages
            .iter()
            .find(|m| m.folder_id == inbox)
            .map(|m| m.id.clone());
        if let Some(full_id) = full_id {
            let word = store
                .message(&full_id)
                .unwrap()
                .subject
                .split_whitespace()
                .next()
                .unwrap()
                .to_string();
            store.message_mut(&full_id).unwrap().labels =
                (0..64).map(|i| format!("label-{i}")).collect();
            let set = FilterRuleSet::new(vec![rule(
                "tag",
                1,
                vec![FilterCondition::Subject(Pattern::contains(word))],
                vec![FilterAction::Tag("OneMore".into())],
            )]);
            let dry = set.evaluate(store.message(&full_id).unwrap(), &store.folders);
            assert!(!dry.resulting_labels.contains(&"OneMore".to_string()));
            let report = set
                .apply(&mut store, &full_id, ApplyOptions::default())
                .unwrap();
            assert_eq!(report.failed.len(), 1, "{:?}", report);
            assert!(!store
                .message(&full_id)
                .unwrap()
                .labels
                .contains(&"OneMore".to_string()));
        }
    }

    #[test]
    fn over_limit_and_duplicate_ids_do_not_run() {
        let many: Vec<FilterRule> = (0..=MAX_FILTER_RULES)
            .map(|i| {
                rule(
                    &format!("r{i}"),
                    i as i32,
                    vec![FilterCondition::SizeAtLeast(0)],
                    vec![FilterAction::Tag("All".into())],
                )
            })
            .collect();
        let eval = FilterRuleSet::new(many).evaluate(&msg(), &[]);
        assert!(eval.matched_rule_ids.is_empty());
        assert!(eval.rules.iter().all(|r| r
            .skipped_reason
            .as_deref()
            .is_some_and(|s| s.contains("too many"))));
        let set = FilterRuleSet::new(vec![
            rule(
                "dup",
                1,
                vec![FilterCondition::Subject(Pattern::contains("invoice"))],
                vec![FilterAction::Tag("First".into())],
            ),
            rule(
                "dup",
                2,
                vec![FilterCondition::Subject(Pattern::contains("invoice"))],
                vec![FilterAction::Tag("Second".into())],
            ),
        ]);
        let eval = set.evaluate(&msg(), &[]);
        assert!(eval.resulting_labels.contains(&"First".to_string()));
        assert!(!eval.resulting_labels.contains(&"Second".to_string()));
        assert!(eval.rules[1]
            .skipped_reason
            .as_deref()
            .is_some_and(|s| s.contains("duplicate")));
    }

    #[test]
    fn json_import_rejects_silent_defaults_and_round_trips_extremes() {
        let set = FilterRuleSet::new(vec![rule(
            "r",
            1,
            vec![
                FilterCondition::SizeAtMost(u64::MAX),
                FilterCondition::DateAfter(i64::MIN),
                FilterCondition::AttachmentCountAtMost(u32::MAX),
                FilterCondition::HasAttachment(true),
            ],
            vec![FilterAction::Flag],
        )]);
        let json = set.export_json();
        assert_eq!(FilterRuleSet::import_json(&json).unwrap(), set);
        for mutated in [
            json.replace("\"all\"", "\"sometimes\""),
            json.replace("\"enabled\": true", "\"enabled\": \"yes\""),
            json.replace("\"value\": true", "\"value\": \"false\""),
            json.replace("\"priority\": 1", "\"priority\": \"high\""),
            json.replace("\"priority\": 1", "\"priority\": 9999999999"),
        ] {
            assert!(FilterRuleSet::import_json(&mutated).is_err(), "{mutated}");
        }
    }

    #[test]
    fn conflict_and_contradiction_depth() {
        let set = FilterRuleSet::new(vec![
            rule(
                "never",
                1,
                vec![
                    FilterCondition::IsUnread(true),
                    FilterCondition::IsUnread(false),
                    FilterCondition::HasAttachment(false),
                    FilterCondition::AttachmentName(Pattern::contains("pdf")),
                ],
                vec![FilterAction::Flag],
            ),
            rule(
                "early",
                2,
                vec![FilterCondition::Subject(Pattern::contains("inv"))],
                vec![FilterAction::MarkRead],
            ),
            rule(
                "late",
                9,
                vec![FilterCondition::Subject(Pattern::contains("invoice"))],
                vec![FilterAction::MarkUnread],
            ),
        ]);
        let text: Vec<String> = set.validate().iter().map(|d| d.describe()).collect();
        assert!(
            text.iter()
                .any(|t| t.contains("unread conditions contradict")),
            "{text:?}"
        );
        assert!(
            text.iter()
                .any(|t| t.contains("attachment conditions contradict")),
            "{text:?}"
        );
        assert!(
            text.iter()
                .any(|t| t.contains("potential conflict") && t.contains("late")),
            "{text:?}"
        );
        let mut any_stop = rule(
            "any",
            1,
            vec![
                FilterCondition::SizeAtLeast(0),
                FilterCondition::Subject(Pattern::contains("zzz")),
            ],
            vec![FilterAction::Tag("All".into())],
        );
        any_stop.mode = MatchMode::Any;
        any_stop.stop_processing = true;
        let mut invalid_stop = rule(
            "badstop",
            1,
            vec![FilterCondition::SizeAtLeast(0)],
            vec![FilterAction::ForwardPlan {
                to: vec!["nope".into()],
                note: None,
            }],
        );
        invalid_stop.stop_processing = true;
        let shadowed = || {
            rule(
                "shadowed",
                2,
                vec![FilterCondition::Subject(Pattern::contains("invoice"))],
                vec![FilterAction::Flag],
            )
        };
        let text: Vec<String> = FilterRuleSet::new(vec![any_stop, shadowed()])
            .validate()
            .iter()
            .map(|d| d.describe())
            .collect();
        assert!(text.iter().any(|t| t.contains("unreachable")), "{text:?}");
        let text: Vec<String> = FilterRuleSet::new(vec![invalid_stop, shadowed()])
            .validate()
            .iter()
            .map(|d| d.describe())
            .collect();
        assert!(!text.iter().any(|t| t.contains("unreachable")), "{text:?}");
    }

    #[test]
    fn body_html_only_recipient_bcc_and_boundaries() {
        let mut m = msg();
        m.body_text = String::new();
        m.body_html = Some(
            "<html><script>scriptword</script><body><p>htmlword here</p></body></html>".into(),
        );
        m.bcc = vec![Address::new(None, "hidden@example.org")];
        let set = FilterRuleSet::new(vec![
            rule(
                "html",
                1,
                vec![FilterCondition::Body(Pattern::contains("htmlword"))],
                vec![FilterAction::Flag],
            ),
            rule(
                "script",
                2,
                vec![FilterCondition::Body(Pattern::contains("scriptword"))],
                vec![FilterAction::Flag],
            ),
            rule(
                "bcc",
                3,
                vec![FilterCondition::Recipient(Pattern::contains("hidden@"))],
                vec![FilterAction::Flag],
            ),
            rule(
                "bounds",
                4,
                vec![
                    FilterCondition::DateAfter(m.date_unix),
                    FilterCondition::AttachmentCountAtLeast(1),
                    FilterCondition::AttachmentCountAtMost(1),
                ],
                vec![FilterAction::Flag],
            ),
            rule(
                "before",
                5,
                vec![FilterCondition::DateBefore(m.date_unix)],
                vec![FilterAction::Flag],
            ),
        ]);
        let eval = set.evaluate(&m, &[]);
        assert_eq!(
            eval.matched_rule_ids,
            vec!["html".to_string(), "bcc".to_string(), "bounds".to_string()]
        );
        let size = message_size_bytes(&m);
        let set = FilterRuleSet::new(vec![rule(
            "size",
            1,
            vec![
                FilterCondition::SizeAtLeast(size),
                FilterCondition::SizeAtMost(size),
            ],
            vec![FilterAction::Flag],
        )]);
        assert_eq!(set.evaluate(&m, &[]).matched_rule_ids.len(), 1);
    }

    #[test]
    fn glob_escape_and_hostile_patterns() {
        assert!(glob_matches(r"report\*.pdf", "report*.pdf"));
        assert!(!glob_matches(r"report\*.pdf", "reportX.pdf"));
        assert!(glob_matches(r"a\\b", r"a\b"));
        assert!(glob_matches(r"what\?", "what?"));
        let evil = Pattern::new(TextMatch::Regex, "(a+)+$");
        let value = format!("{}b", "a".repeat(40));
        assert!(matches!(evil.matches(&value), Ok(false) | Err(_)));
        for conds in [
            Vec::new(),
            vec![FilterCondition::Subject(Pattern::contains("   "))],
        ] {
            let mut r = rule("empty", 1, conds, vec![FilterAction::Flag]);
            r.mode = MatchMode::Any;
            let eval = FilterRuleSet::new(vec![r]).evaluate(&msg(), &[]);
            assert!(eval.matched_rule_ids.is_empty());
            assert!(eval.rules[0].skipped_reason.is_some());
        }
    }

    #[test]
    fn explanation_sanitizes_hostile_names() {
        let mut m = msg();
        m.attachments[0].filename = "evil\u{1b}[31m\u{202e}fdp.exe".into();
        m.labels = vec!["bad\u{202e}label".into()];
        let set = FilterRuleSet::new(vec![rule(
            "x",
            1,
            vec![
                FilterCondition::AttachmentName(Pattern::contains("evil")),
                FilterCondition::Label(Pattern::contains("bad")),
            ],
            vec![FilterAction::Flag],
        )]);
        let eval = set.evaluate(&m, &[]);
        let details: String = eval.rules[0]
            .conditions
            .iter()
            .map(|c| c.detail.clone())
            .collect();
        assert!(!details.contains('\u{1b}'), "{details:?}");
        assert!(!details.contains('\u{202e}'), "{details:?}");
    }
}
