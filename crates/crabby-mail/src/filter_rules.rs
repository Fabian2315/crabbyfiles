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
//!   plus per-rule stop-processing;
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
            return crate::regex::regex_matches(&self.text, &bounded, self.case_insensitive);
        }
        let (hay, needle) = if self.case_insensitive {
            (value.to_lowercase(), self.text.to_lowercase())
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
/// both sides already capped by the caller.
pub fn glob_matches(pattern: &str, value: &str) -> bool {
    let p: Vec<char> = pattern.chars().take(MAX_PATTERN_CHARS).collect();
    let v: Vec<char> = value.chars().take(65_536).collect();
    let (mut pi, mut vi) = (0usize, 0usize);
    let (mut star, mut mark) = (usize::MAX, 0usize);
    while vi < v.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == v[vi]) {
            pi += 1;
            vi += 1;
        } else if pi < p.len() && p[pi] == '*' {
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
    while pi < p.len() && p[pi] == '*' {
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
    /// analysis): All-mode with only always-true conditions.
    fn always_matches(&self) -> bool {
        self.mode == MatchMode::All
            && !self.conditions.is_empty()
            && self.conditions.iter().all(|c| {
                matches!(
                    c,
                    FilterCondition::SizeAtLeast(0) | FilterCondition::AttachmentCountAtLeast(0)
                )
            })
    }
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

fn addr_matches(p: &Pattern, a: &Address) -> Result<bool, String> {
    Ok(p.matches(&a.email)? || p.matches(&a.full())?)
}

fn eval_condition(cond: &FilterCondition, msg: &Message) -> ConditionExplanation {
    use FilterCondition::*;
    let (matched, detail) = match cond {
        Sender(p) => match addr_matches(p, &msg.from) {
            Ok(m) => (m, format!("sender is {}", msg.from.full())),
            Err(e) => (false, e),
        },
        SenderDomain {
            domain,
            include_subdomains,
        } => {
            let want = domain.trim().trim_start_matches('@').to_ascii_lowercase();
            let have = msg
                .from
                .email
                .rsplit('@')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            let m = !want.is_empty()
                && (have == want
                    || (*include_subdomains
                        && have
                            .strip_suffix(&want)
                            .is_some_and(|pre| pre.ends_with('.'))));
            (m, format!("sender domain is {have}"))
        }
        Recipient(p) => {
            let mut m = false;
            let mut err = None;
            for a in msg.to.iter().chain(&msg.cc) {
                match addr_matches(p, a) {
                    Ok(true) => {
                        m = true;
                        break;
                    }
                    Ok(false) => {}
                    Err(e) => err = Some(e),
                }
            }
            (m, err.unwrap_or_else(|| "checked To/Cc recipients".into()))
        }
        Subject(p) => match p.matches(&msg.subject) {
            Ok(m) => (m, format!("subject is {:?}", msg.subject_display())),
            Err(e) => (false, e),
        },
        Body(p) => {
            let scanned: String = msg.body_text.chars().take(MAX_BODY_SCAN_CHARS).collect();
            let truncated = msg.body_text.chars().count() > MAX_BODY_SCAN_CHARS;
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
                    msg.attachments
                        .iter()
                        .map(|a| a.filename.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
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
                    msg.attachments
                        .iter()
                        .map(|a| a.content_type.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )
        }
        AttachmentSizeAtLeast(n) => {
            let biggest = msg
                .attachments
                .iter()
                .map(|a| a.size_bytes.max(a.data.len() as u64))
                .max()
                .unwrap_or(0);
            (
                biggest >= *n,
                format!("largest attachment is {biggest} bytes"),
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
            (m, format!("labels: {}", msg.labels.join(", ")))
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
        MoveToFolder(fid) => {
            if folders.iter().any(|f| &f.id == fid) {
                work.folder_id = fid.clone();
                None
            } else {
                Some(format!("folder {fid} does not exist; move not simulated"))
            }
        }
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
            if !tag.is_empty() && !work.labels.contains(&tag) && work.labels.len() < 64 {
                work.labels.push(tag);
            }
            None
        }
        RemoveTag(t) => {
            work.labels.retain(|l| !l.eq_ignore_ascii_case(t.trim()));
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
        let invalid: std::collections::HashMap<&str, String> = diagnostics
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
            .filter_map(|d| d.rule_id.as_deref().map(|id| (id, d.message.clone())))
            .collect();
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
            if !rule.enabled {
                eval.skipped_reason = Some("disabled".into());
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
        messages
            .iter()
            .take(MAX_BATCH_MESSAGES)
            .map(|m| self.evaluate(m, folders))
            .collect()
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
            if let Err(e) = crate::regex::Regex::compile(&p.text, p.case_insensitive) {
                out.push(RuleDiagnostic::error(
                    Some(rule_id),
                    format!("invalid regex {:?}: {e}", p.text),
                ));
            }
        }
    }
    match cond {
        SenderDomain { domain, .. } => {
            let d = domain.trim().trim_start_matches('@');
            if d.is_empty()
                || d.len() > 253
                || d.chars()
                    .any(|c| c.is_whitespace() || c.is_control() || c == '@')
                || !d.contains('.')
            {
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
        (Tag(t), RemoveTag(u)) | (RemoveTag(u), Tag(t)) if t.eq_ignore_ascii_case(u) => {
            Some(format!("tag vs remove tag {t:?}"))
        }
        _ if a.is_move() && b.is_move() && a != b => {
            Some(format!("{} vs {}", a.describe(), b.describe()))
        }
        _ => None,
    };
    pair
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
            if rule.name.trim().is_empty() || rule.name.chars().count() > 120 {
                out.push(RuleDiagnostic::error(
                    Some(id),
                    "rule name is empty or too long",
                ));
            }
            if !names.insert(rule.name.to_ascii_lowercase()) {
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
                if rule.conditions[..i].contains(c) {
                    out.push(RuleDiagnostic::warning(
                        Some(id),
                        format!("duplicate condition: {}", c.describe()),
                    ));
                }
            }
            for (i, a) in rule.actions.iter().enumerate() {
                if rule.actions[..i].contains(a) {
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
                        for addr in to {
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
                        FilterCondition::AuthVerdictIs(_) | FilterCondition::AuthMethod { .. } => {
                            auth_present = true
                        }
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
            }
        }
        // Cross-rule: potentially conflicting pairs. Heuristic,
        // labelled as such: same priority, contradictory
        // actions, and overlapping conditions (a shared
        // identical condition, or either rule always matches).
        let ordered = self.ordered();
        for (i, a) in ordered.iter().enumerate() {
            if !a.enabled {
                continue;
            }
            for b in &ordered[i + 1..] {
                if !b.enabled || a.priority != b.priority {
                    continue;
                }
                let overlap = a.always_matches()
                    || b.always_matches()
                    || a.conditions.iter().any(|c| b.conditions.contains(c));
                if !overlap {
                    continue;
                }
                for aa in &a.actions {
                    for bb in &b.actions {
                        if let Some(what) = contradictory_actions(aa, bb) {
                            out.push(RuleDiagnostic::warning(
                                Some(&a.id),
                                format!(
                                    "potential conflict with rule {:?} at the same priority {}: {what} (later rule in set order wins)",
                                    b.name, a.priority
                                ),
                            ));
                        }
                    }
                }
            }
        }
        // Reachability: an enabled always-matching stop rule
        // makes every later rule unreachable.
        let mut blocker: Option<&FilterRule> = None;
        for rule in &ordered {
            if let Some(b) = blocker {
                if rule.enabled {
                    out.push(RuleDiagnostic::warning(
                        Some(&rule.id),
                        format!(
                            "unreachable: rule {:?} matches everything and stops processing",
                            b.name
                        ),
                    ));
                }
            } else if rule.enabled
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
                FilterAction::MoveToFolder(fid) => store.move_message(message_id, fid),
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
                            if !tag.is_empty() && !m.labels.contains(&tag) && m.labels.len() < 64 {
                                m.labels.push(tag);
                            }
                            true
                        }
                        None => false,
                    }
                }
                FilterAction::RemoveTag(t) => match store.message_mut(message_id) {
                    Some(m) => {
                        m.labels.retain(|l| !l.eq_ignore_ascii_case(t.trim()));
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
                Condition::FromContains(n) => FilterCondition::Sender(Pattern::contains(n.clone())),
                Condition::ToContains(n) => {
                    FilterCondition::Recipient(Pattern::contains(n.clone()))
                }
                Condition::SubjectContains(n) => {
                    FilterCondition::Subject(Pattern::contains(n.clone()))
                }
                Condition::BodyContains(n) => FilterCondition::Body(Pattern::contains(n.clone())),
                Condition::HasAttachment => FilterCondition::HasAttachment(true),
                Condition::IsUnread => FilterCondition::IsUnread(true),
                Condition::FromDomain(n) => FilterCondition::SenderDomain {
                    domain: n.clone(),
                    include_subdomains: false,
                },
                Condition::LabelContains(n) => FilterCondition::Label(Pattern::contains(n.clone())),
                Condition::AttachmentNameContains(n) => {
                    FilterCondition::AttachmentName(Pattern::contains(n.clone()))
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
    if p.mode == TextMatch::Contains && p.case_insensitive {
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
        case_insensitive: j
            .get("case_insensitive")
            .and_then(Json::as_bool)
            .unwrap_or(true),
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
        SizeAtLeast(n) => (
            "size_at_least",
            vec![("bytes".into(), Json::Num(*n as f64))],
        ),
        SizeAtMost(n) => ("size_at_most", vec![("bytes".into(), Json::Num(*n as f64))]),
        AttachmentCountAtLeast(n) => (
            "attachment_count_at_least",
            vec![("count".into(), Json::Num(*n as f64))],
        ),
        AttachmentCountAtMost(n) => (
            "attachment_count_at_most",
            vec![("count".into(), Json::Num(*n as f64))],
        ),
        HasAttachment(v) => ("has_attachment", vec![("value".into(), Json::Bool(*v))]),
        AttachmentName(p) => ("attachment_name", vec![("pattern".into(), pattern_json(p))]),
        AttachmentType(p) => ("attachment_type", vec![("pattern".into(), pattern_json(p))]),
        AttachmentSizeAtLeast(n) => (
            "attachment_size_at_least",
            vec![("bytes".into(), Json::Num(*n as f64))],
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
        DateBefore(t) => ("date_before", vec![("unix".into(), Json::Num(*t as f64))]),
        DateAfter(t) => ("date_after", vec![("unix".into(), Json::Num(*t as f64))]),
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
    let value = |j: &Json| j.get("value").and_then(Json::as_bool).unwrap_or(true);
    let bytes = |j: &Json| -> Result<u64, String> {
        j.get("bytes")
            .and_then(Json::as_u64)
            .filter(|n| *n <= (1u64 << 40))
            .ok_or_else(|| "condition needs bounded \"bytes\"".to_string())
    };
    Ok(match kind {
        "sender" => Sender(pattern(j)?),
        "sender_domain" => SenderDomain {
            domain: j
                .get("domain")
                .and_then(Json::as_str)
                .ok_or("sender_domain needs \"domain\"")?
                .to_string(),
            include_subdomains: j
                .get("include_subdomains")
                .and_then(Json::as_bool)
                .unwrap_or(false),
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
        "attachment_count_at_least" => AttachmentCountAtLeast(
            j.get("count")
                .and_then(Json::as_u64)
                .filter(|n| *n <= 10_000)
                .ok_or("attachment_count_at_least needs bounded \"count\"")? as u32,
        ),
        "attachment_count_at_most" => AttachmentCountAtMost(
            j.get("count")
                .and_then(Json::as_u64)
                .filter(|n| *n <= 10_000)
                .ok_or("attachment_count_at_most needs bounded \"count\"")? as u32,
        ),
        "has_attachment" => HasAttachment(value(j)),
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
        "display_name_warning" => DisplayNameWarning(value(j)),
        "is_unread" => IsUnread(value(j)),
        "is_flagged" => IsFlagged(value(j)),
        "label" => Label(pattern(j)?),
        "date_before" => DateBefore(
            j.get("unix")
                .and_then(Json::as_i64)
                .ok_or("date_before needs \"unix\"")?,
        ),
        "date_after" => DateAfter(
            j.get("unix")
                .and_then(Json::as_i64)
                .ok_or("date_after needs \"unix\"")?,
        ),
        "automated" => Automated(value(j)),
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
            note: j.get("note").and_then(Json::as_str).map(str::to_string),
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
                enabled: item.get("enabled").and_then(Json::as_bool).unwrap_or(true),
                priority: item
                    .get("priority")
                    .and_then(Json::as_i64)
                    .unwrap_or(100)
                    .clamp(-1_000_000, 1_000_000) as i32,
                mode: match item.get("mode").and_then(Json::as_str) {
                    Some("any") => MatchMode::Any,
                    _ => MatchMode::All,
                },
                conditions,
                actions,
                stop_processing: item
                    .get("stop_processing")
                    .and_then(Json::as_bool)
                    .unwrap_or(false),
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
}
