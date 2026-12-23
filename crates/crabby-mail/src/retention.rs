//! Mail Leap-13: retention-policy and mailbox-storage planner.
//!
//! What already existed and is *not* duplicated here: the local
//! filter/rules engine ([`crate::filter_rules`], per-message
//! condition/action matching on arrival or on demand), Sieve
//! ([`crate::sieve`], server-side scripts), duplicate detection
//! ([`crate::triage::duplicate_groups`]), and sender-volume counts
//! ([`crate::conversation::sender_volume`]). None of those answer
//! the mailbox-aging questions: "what would a keep-N-days policy
//! archive or trash, what is protected from it and why, how much
//! space would that actually reclaim against my quota, and where
//! is my storage going by folder / sender domain / age?"
//!
//! This module is that planner layer, pure and deterministic:
//!
//! * [`RetentionPolicy`] — an ordered (priority, then id) policy
//!   scoped to all folders, folder kinds, or folder ids, matching
//!   on age plus optional automated/list-only and minimum-size
//!   gates, with an archive / trash / review-only outcome.
//!   Protections (flagged, unread, answered, labels, sender
//!   domains incl. subdomains, keep-newest-N-per-sender) are
//!   per-policy and win over that policy's action: the first
//!   matching policy decides, so a protection is never silently
//!   bypassed by a later policy trashing the same message.
//! * [`validate_retention_policies`] — structural errors (which
//!   exclude a policy from planning), plus warnings for dangerous
//!   or dead configuration: immediate (0-day) retention, trash
//!   scoped everywhere, archive policies that can only no-op,
//!   priority ties with conflicting actions, and policies shadowed
//!   by an earlier broader policy so they can never fire.
//! * [`plan_retention`] — a dry run over the local store. Every
//!   non-kept (and every protection-kept) message is an item with
//!   its age, stored-size estimate, deciding policy, and reasons.
//!   Drafts, Outbox mail, and future-dated messages are hard-kept;
//!   already-archived / already-trashed mail is a stated no-op,
//!   never double-counted. Quota projection is honest: archiving
//!   reclaims nothing, and trashing reclaims nothing until a
//!   separate expunge the user performs — the projection is
//!   labelled "after expunge", and quota selection ranks trash
//!   candidates (size, age, automated/list) until the target is
//!   met or reports the shortfall.
//! * [`storage_report`] — where the bytes are: totals, attachment
//!   share, unread/flagged counts, age buckets, and top folders /
//!   sender domains / largest messages (metadata only, subjects
//!   truncated; bodies are never read beyond their stored length
//!   via [`crate::filter_rules::message_size_bytes`]).
//!
//! Honest scope: planning only. Nothing here moves, trashes,
//! expunges, or syncs anything; applying a plan is the host's
//! explicit, confirmed action through the existing move/trash
//! surfaces, and permanent deletion stays user-only. Sizes are
//! the local stored-size estimate, not wire or server quota
//! accounting, and are labelled as such wherever reported.

use std::collections::{HashMap, HashSet};

use crate::filter_rules::message_size_bytes;
use crate::{Folder, FolderKind, MailStore, Message};

/// Most policies one plan considers; extras are diagnosed, not
/// silently dropped.
pub const MAX_RETENTION_POLICIES: usize = 128;
/// Most messages one plan/report scans; the remainder is counted
/// as truncated in the report.
pub const MAX_RETENTION_MESSAGES: usize = 200_000;
/// Hard cap on items returned by one plan.
pub const MAX_RETENTION_ITEMS: usize = 5_000;
/// Longest policy id / name accepted (chars).
pub const MAX_POLICY_TEXT_CHARS: usize = 120;
/// Oldest retention age accepted (days, ~100 years).
pub const MAX_RETENTION_AGE_DAYS: u32 = 36_500;
/// Largest keep-newest-per-sender value accepted.
pub const MAX_KEEP_NEWEST_PER_SENDER: usize = 1_000;
/// Most protected labels / sender domains per policy.
pub const MAX_POLICY_PROTECTIONS: usize = 256;
/// Subject characters carried on a plan item / largest row.
pub const MAX_RETENTION_SUBJECT_CHARS: usize = 120;
/// Rows in each top-N bucket list.
pub const MAX_RETENTION_BUCKETS: usize = 20;

const DAY_SECS: i64 = 86_400;

/// What a matching, unprotected message should become. `Review`
/// never moves anything: it surfaces the message for a human.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RetentionAction {
    Archive,
    Trash,
    Review,
}

impl RetentionAction {
    pub fn as_str(self) -> &'static str {
        match self {
            RetentionAction::Archive => "archive",
            RetentionAction::Trash => "trash",
            RetentionAction::Review => "review",
        }
    }
}

/// The per-message outcome of a plan. `Keep` covers both "no
/// policy matched" and "matched but protected / no-op"; the
/// item's reasons say which.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RetentionDecision {
    Keep,
    Archive,
    Trash,
    Review,
}

impl RetentionDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            RetentionDecision::Keep => "keep",
            RetentionDecision::Archive => "archive",
            RetentionDecision::Trash => "trash",
            RetentionDecision::Review => "review",
        }
    }
    fn from_action(action: RetentionAction) -> RetentionDecision {
        match action {
            RetentionAction::Archive => RetentionDecision::Archive,
            RetentionAction::Trash => RetentionDecision::Trash,
            RetentionAction::Review => RetentionDecision::Review,
        }
    }
}

/// Which folders a policy applies to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RetentionScope {
    AllFolders,
    FolderKinds(Vec<FolderKind>),
    FolderIds(Vec<String>),
}

impl RetentionScope {
    fn matches(&self, folder: Option<&Folder>, folder_id: &str) -> bool {
        match self {
            RetentionScope::AllFolders => true,
            RetentionScope::FolderKinds(kinds) => folder.is_some_and(|f| kinds.contains(&f.kind)),
            RetentionScope::FolderIds(ids) => ids.iter().any(|id| id == folder_id),
        }
    }
    fn is_empty(&self) -> bool {
        match self {
            RetentionScope::AllFolders => false,
            RetentionScope::FolderKinds(kinds) => kinds.is_empty(),
            RetentionScope::FolderIds(ids) => ids.is_empty(),
        }
    }
    /// True when every folder `other` can match is also matched by
    /// `self`, as far as can be decided without a store. Kinds vs
    /// ids cannot be compared without one, so that pair is false.
    fn is_superset_of(&self, other: &RetentionScope) -> bool {
        match (self, other) {
            (RetentionScope::AllFolders, _) => true,
            (_, RetentionScope::AllFolders) => false,
            (RetentionScope::FolderKinds(a), RetentionScope::FolderKinds(b)) => {
                b.iter().all(|k| a.contains(k))
            }
            (RetentionScope::FolderIds(a), RetentionScope::FolderIds(b)) => {
                b.iter().all(|id| a.contains(id))
            }
            _ => false,
        }
    }
    fn describe(&self) -> String {
        match self {
            RetentionScope::AllFolders => "all folders".to_string(),
            RetentionScope::FolderKinds(kinds) => format!(
                "folder kinds [{}]",
                kinds
                    .iter()
                    .map(|k| k.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            RetentionScope::FolderIds(ids) => format!("folders [{}]", ids.join(", ")),
        }
    }
}

/// One retention policy. Construct with [`RetentionPolicy::new`]
/// (flagged + unread protected by default) and override fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionPolicy {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    /// Lower runs first; ties break by id so ordering is stable.
    pub priority: i32,
    pub scope: RetentionScope,
    /// Messages younger than this many days never match.
    pub min_age_days: u32,
    pub action: RetentionAction,
    pub protect_flagged: bool,
    pub protect_unread: bool,
    pub protect_answered: bool,
    /// Labels (case-insensitive) that protect a message.
    pub protected_labels: Vec<String>,
    /// Sender domains (exact or subdomain) that protect a message.
    pub protected_sender_domains: Vec<String>,
    /// Only automated (`Auto-Submitted`) or mailing-list mail
    /// (`List-Id` / `List-Unsubscribe`) matches.
    pub only_automated_or_list: bool,
    /// Only messages whose stored-size estimate is at least this
    /// many bytes match.
    pub min_size_bytes: Option<u64>,
    /// The newest N messages from each sender (within this
    /// policy's scope) are protected. 0 disables.
    pub keep_newest_per_sender: usize,
}

impl RetentionPolicy {
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        action: RetentionAction,
        min_age_days: u32,
    ) -> RetentionPolicy {
        RetentionPolicy {
            id: id.into(),
            name: name.into(),
            enabled: true,
            priority: 100,
            scope: RetentionScope::AllFolders,
            min_age_days,
            action,
            protect_flagged: true,
            protect_unread: true,
            protect_answered: false,
            protected_labels: Vec::new(),
            protected_sender_domains: Vec::new(),
            only_automated_or_list: false,
            min_size_bytes: None,
            keep_newest_per_sender: 0,
        }
    }

    /// True when this policy's gates (scope, age, automated/size)
    /// match, before protections are considered.
    fn gates_match(&self, msg: &Message, folder: Option<&Folder>, age_days: i64) -> bool {
        if !self.scope.matches(folder, &msg.folder_id) {
            return false;
        }
        if age_days < i64::from(self.min_age_days) {
            return false;
        }
        if self.only_automated_or_list && !is_automated_or_list(msg) {
            return false;
        }
        if let Some(min) = self.min_size_bytes {
            if message_size_bytes(msg) < min {
                return false;
            }
        }
        true
    }

    /// Why this policy protects `msg`, if it does.
    fn protection(&self, msg: &Message, keep_newest: &HashSet<String>) -> Option<String> {
        if self.protect_flagged && msg.flags.flagged {
            return Some("flagged".to_string());
        }
        if self.protect_unread && !msg.flags.read {
            return Some("unread".to_string());
        }
        if self.protect_answered && msg.flags.answered {
            return Some("answered".to_string());
        }
        for label in &msg.labels {
            if self
                .protected_labels
                .iter()
                .any(|p| p.eq_ignore_ascii_case(label.trim()))
            {
                return Some(format!("label '{label}' is protected"));
            }
        }
        let domain = sender_domain(msg);
        if !domain.is_empty()
            && self
                .protected_sender_domains
                .iter()
                .any(|p| domain_matches(&domain, p))
        {
            return Some(format!("sender domain {domain} is protected"));
        }
        if keep_newest.contains(&msg.id) {
            return Some(format!(
                "among the newest {} from this sender",
                self.keep_newest_per_sender
            ));
        }
        None
    }
}

fn is_automated_or_list(msg: &Message) -> bool {
    msg.is_automated() || msg.list_id.is_some() || msg.list_unsubscribe.is_some()
}

/// Lowercased sender domain, or empty when the address has none.
pub fn sender_domain(msg: &Message) -> String {
    match msg.from.email.rsplit_once('@') {
        Some((_, domain)) => domain.trim().trim_end_matches('.').to_ascii_lowercase(),
        None => String::new(),
    }
}

/// Exact-or-subdomain domain match, case-insensitive.
fn domain_matches(domain: &str, protected: &str) -> bool {
    let protected = protected.trim().trim_end_matches('.').to_ascii_lowercase();
    !protected.is_empty()
        && (domain == protected
            || domain
                .strip_suffix(&protected)
                .is_some_and(|head| head.ends_with('.')))
}

fn valid_domain(domain: &str) -> bool {
    let domain = domain.trim();
    !domain.is_empty()
        && domain.len() <= 253
        && domain.contains('.')
        && !domain.starts_with(['.', '-'])
        && !domain.ends_with(['.', '-'])
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && !domain.contains("..")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RetentionSeverity {
    Error,
    Warning,
}

impl RetentionSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            RetentionSeverity::Error => "error",
            RetentionSeverity::Warning => "warning",
        }
    }
}

/// One validation finding. Errors exclude the named policy from
/// planning; warnings plan anyway but say what is risky or dead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionDiagnostic {
    pub severity: RetentionSeverity,
    pub policy_id: Option<String>,
    pub code: &'static str,
    pub message: String,
}

impl RetentionDiagnostic {
    fn error(policy_id: Option<&str>, code: &'static str, message: String) -> Self {
        RetentionDiagnostic {
            severity: RetentionSeverity::Error,
            policy_id: policy_id.map(str::to_string),
            code,
            message,
        }
    }
    fn warning(policy_id: Option<&str>, code: &'static str, message: String) -> Self {
        RetentionDiagnostic {
            severity: RetentionSeverity::Warning,
            policy_id: policy_id.map(str::to_string),
            code,
            message,
        }
    }
    pub fn describe(&self) -> String {
        match &self.policy_id {
            Some(id) => format!("[{}] policy {id}: {}", self.severity.as_str(), self.message),
            None => format!("[{}] {}", self.severity.as_str(), self.message),
        }
    }
}

/// Validate a policy set without a store: structural errors,
/// dangerous-configuration warnings, priority-tie conflicts, and
/// shadowed (unreachable) policies. Deterministic order: set-level
/// findings first, then per-policy in input order, then pairwise.
pub fn validate_retention_policies(policies: &[RetentionPolicy]) -> Vec<RetentionDiagnostic> {
    let mut out = Vec::new();
    if policies.len() > MAX_RETENTION_POLICIES {
        out.push(RetentionDiagnostic::error(
            None,
            "too_many_policies",
            format!(
                "{} policies supplied, at most {MAX_RETENTION_POLICIES} are considered; \
                 the rest are ignored by planning",
                policies.len()
            ),
        ));
    }
    let considered = &policies[..policies.len().min(MAX_RETENTION_POLICIES)];

    let mut seen_ids: HashSet<&str> = HashSet::new();
    for policy in considered {
        let id = policy.id.trim();
        let named = if id.is_empty() { None } else { Some(id) };
        if id.is_empty() {
            out.push(RetentionDiagnostic::error(
                None,
                "empty_id",
                "a policy has an empty id and cannot be planned".to_string(),
            ));
        } else if !seen_ids.insert(id) {
            out.push(RetentionDiagnostic::error(
                named,
                "duplicate_id",
                format!("duplicate policy id '{id}'; only the first is planned"),
            ));
        }
        if policy.id.chars().count() > MAX_POLICY_TEXT_CHARS
            || policy.name.chars().count() > MAX_POLICY_TEXT_CHARS
        {
            out.push(RetentionDiagnostic::error(
                named,
                "text_too_long",
                format!("policy id/name exceeds {MAX_POLICY_TEXT_CHARS} characters"),
            ));
        }
        if policy.name.trim().is_empty() {
            out.push(RetentionDiagnostic::warning(
                named,
                "empty_name",
                "policy has no display name".to_string(),
            ));
        }
        if policy.min_age_days > MAX_RETENTION_AGE_DAYS {
            out.push(RetentionDiagnostic::error(
                named,
                "age_out_of_range",
                format!(
                    "min_age_days {} exceeds {MAX_RETENTION_AGE_DAYS}",
                    policy.min_age_days
                ),
            ));
        }
        if policy.scope.is_empty() {
            out.push(RetentionDiagnostic::error(
                named,
                "empty_scope",
                "policy scope names no folders and can never match".to_string(),
            ));
        }
        if policy.keep_newest_per_sender > MAX_KEEP_NEWEST_PER_SENDER {
            out.push(RetentionDiagnostic::error(
                named,
                "keep_newest_out_of_range",
                format!(
                    "keep_newest_per_sender {} exceeds {MAX_KEEP_NEWEST_PER_SENDER}",
                    policy.keep_newest_per_sender
                ),
            ));
        }
        if policy.protected_labels.len() > MAX_POLICY_PROTECTIONS
            || policy.protected_sender_domains.len() > MAX_POLICY_PROTECTIONS
        {
            out.push(RetentionDiagnostic::error(
                named,
                "too_many_protections",
                format!("more than {MAX_POLICY_PROTECTIONS} protected labels/domains"),
            ));
        }
        for label in &policy.protected_labels {
            if label.trim().is_empty() {
                out.push(RetentionDiagnostic::warning(
                    named,
                    "empty_protected_label",
                    "a protected label is empty and protects nothing".to_string(),
                ));
            }
        }
        for domain in &policy.protected_sender_domains {
            if !valid_domain(domain) {
                out.push(RetentionDiagnostic::warning(
                    named,
                    "invalid_protected_domain",
                    format!("protected sender domain '{domain}' is not a valid domain"),
                ));
            }
        }
        if !policy.enabled {
            continue;
        }
        if policy.min_age_days == 0 && policy.action != RetentionAction::Review {
            out.push(RetentionDiagnostic::warning(
                named,
                "immediate_retention",
                format!(
                    "min_age_days is 0: matching mail is {}d immediately, including mail \
                     that arrived today",
                    policy.action.as_str()
                ),
            ));
        }
        if policy.action == RetentionAction::Trash
            && matches!(policy.scope, RetentionScope::AllFolders)
        {
            out.push(RetentionDiagnostic::warning(
                named,
                "trash_everywhere",
                "trash policy is scoped to all folders (Sent and custom folders included; \
                 Drafts/Outbox stay hard-kept)"
                    .to_string(),
            ));
        }
        if policy.action == RetentionAction::Trash && policy.min_age_days < 30 {
            out.push(RetentionDiagnostic::warning(
                named,
                "short_trash_horizon",
                format!(
                    "trash after {} day(s) is under 30; confirm this is intended",
                    policy.min_age_days
                ),
            ));
        }
        if policy.action == RetentionAction::Archive {
            if let RetentionScope::FolderKinds(kinds) = &policy.scope {
                if !kinds.is_empty() && kinds.iter().all(|k| *k == FolderKind::Archive) {
                    out.push(RetentionDiagnostic::warning(
                        named,
                        "archive_noop_scope",
                        "archive policy only scopes the Archive folder, where archiving is \
                         already a no-op"
                            .to_string(),
                    ));
                }
            }
        }
        if let RetentionScope::FolderKinds(kinds) = &policy.scope {
            if kinds.contains(&FolderKind::Drafts) || kinds.contains(&FolderKind::Outbox) {
                out.push(RetentionDiagnostic::warning(
                    named,
                    "scope_includes_hard_kept",
                    "scope includes Drafts/Outbox, which planning always hard-keeps".to_string(),
                ));
            }
            let mut unique = HashSet::new();
            if kinds.iter().any(|k| !unique.insert(*k)) {
                out.push(RetentionDiagnostic::warning(
                    named,
                    "duplicate_scope_kind",
                    "scope lists a folder kind more than once".to_string(),
                ));
            }
        }
    }

    // Pairwise: priority ties with conflicting actions, and
    // shadowing. Only enabled, structurally usable policies take
    // part; ordering is the planner's (priority, then id).
    let mut ordered: Vec<&RetentionPolicy> = considered
        .iter()
        .filter(|p| p.enabled && !p.id.trim().is_empty() && !p.scope.is_empty())
        .collect();
    ordered.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    for (i, earlier) in ordered.iter().enumerate() {
        for later in &ordered[i + 1..] {
            if earlier.priority == later.priority
                && earlier.action != later.action
                && (earlier.scope.is_superset_of(&later.scope)
                    || later.scope.is_superset_of(&earlier.scope))
            {
                out.push(RetentionDiagnostic::warning(
                    Some(&later.id),
                    "priority_tie_conflict",
                    format!(
                        "same priority {} as policy '{}' with a different action ({} vs {}); \
                         id order decides, which is rarely intended",
                        earlier.priority,
                        earlier.id,
                        earlier.action.as_str(),
                        later.action.as_str()
                    ),
                ));
            }
            let gates_weaker_or_equal = earlier.min_age_days <= later.min_age_days
                && (!earlier.only_automated_or_list || later.only_automated_or_list)
                && match (earlier.min_size_bytes, later.min_size_bytes) {
                    (None, _) => true,
                    (Some(a), Some(b)) => a <= b,
                    (Some(_), None) => false,
                };
            if earlier.scope.is_superset_of(&later.scope) && gates_weaker_or_equal {
                out.push(RetentionDiagnostic::warning(
                    Some(&later.id),
                    "shadowed_policy",
                    format!(
                        "policy '{}' ({}, {}) matches everything this policy can match and \
                         runs first, so this policy can never decide a message",
                        earlier.id,
                        earlier.scope.describe(),
                        earlier.action.as_str()
                    ),
                ));
            }
        }
    }
    out
}

/// Planning inputs. `now_unix` is explicit so plans are
/// reproducible; quota/target are stored-size estimates, not
/// server accounting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionConfig {
    pub now_unix: i64,
    /// Mailbox quota in bytes, when known.
    pub quota_bytes: Option<u64>,
    /// Desired ceiling after expunge; defaults to the quota.
    pub target_bytes: Option<u64>,
    /// Items to return (clamped to 1..=[`MAX_RETENTION_ITEMS`]).
    pub max_items: usize,
    /// Also return plain keeps (no policy matched). Protection
    /// keeps are always returned.
    pub include_kept: bool,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        RetentionConfig {
            now_unix: 0,
            quota_bytes: None,
            target_bytes: None,
            max_items: 1_000,
            include_kept: false,
        }
    }
}

/// One message's planned outcome, with the reasons a human (or an
/// agent) needs to trust or override it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionItem {
    pub message_id: String,
    pub folder_id: String,
    pub folder_kind: Option<FolderKind>,
    pub subject: String,
    pub sender_domain: String,
    pub age_days: i64,
    pub size_bytes: u64,
    pub attachment_bytes: u64,
    pub decision: RetentionDecision,
    pub policy_id: Option<String>,
    pub reasons: Vec<String>,
    /// Selected by quota ranking: trashing (and expunging) the
    /// selected set reaches the target, if the shortfall is zero.
    pub quota_selected: bool,
    /// Quota ranking score (higher = trash sooner): stored size
    /// plus age and automated/list bonuses. Relative only.
    pub score: i64,
}

/// Count + stored bytes for one key (folder, domain, age bucket).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetentionBucket {
    pub key: String,
    pub count: usize,
    pub bytes: u64,
}

/// Aggregate outcome of a plan. Byte figures are stored-size
/// estimates; `projected_bytes_after_expunge` assumes every
/// planned trash item is trashed *and* expunged by the user.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetentionReport {
    pub messages_scanned: usize,
    pub messages_truncated: usize,
    pub policies_considered: usize,
    pub policies_disabled: usize,
    pub policies_invalid: usize,
    pub total_bytes: u64,
    pub kept_count: usize,
    pub kept_bytes: u64,
    pub protected_count: usize,
    pub future_dated_count: usize,
    pub archive_count: usize,
    pub archive_bytes: u64,
    pub trash_count: usize,
    pub trash_bytes: u64,
    pub review_count: usize,
    pub review_bytes: u64,
    pub projected_bytes_after_expunge: u64,
    pub quota_bytes: Option<u64>,
    pub target_bytes: Option<u64>,
    /// Bytes over the quota before the plan (0 when no quota).
    pub over_quota_bytes: u64,
    /// Bytes still over the target after trashing everything the
    /// plan allows (0 when the target is reachable or unset).
    pub quota_shortfall_bytes: u64,
    pub quota_selected_count: usize,
    pub items_returned: usize,
    pub items_truncated: usize,
}

/// A full dry-run plan: items, aggregates, top buckets over the
/// whole scanned store, and the validation diagnostics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionPlan {
    pub items: Vec<RetentionItem>,
    pub report: RetentionReport,
    pub by_folder: Vec<RetentionBucket>,
    pub by_sender_domain: Vec<RetentionBucket>,
    pub diagnostics: Vec<RetentionDiagnostic>,
}

impl RetentionPlan {
    pub fn summary(&self) -> String {
        let r = &self.report;
        format!(
            "retention plan: {} scanned, {} archive, {} trash ({} bytes, reclaimed only \
             after expunge), {} review, {} protected-kept; projected {} of {} bytes \
             (stored-size estimate); nothing moved",
            r.messages_scanned,
            r.archive_count,
            r.trash_count,
            r.trash_bytes,
            r.review_count,
            r.protected_count,
            r.projected_bytes_after_expunge,
            r.total_bytes
        )
    }
    pub fn describe_lines(&self) -> Vec<String> {
        let mut lines = vec![self.summary()];
        for d in &self.diagnostics {
            lines.push(d.describe());
        }
        if self.report.quota_shortfall_bytes > 0 {
            lines.push(format!(
                "quota shortfall: {} bytes over target even after trashing every \
                 planned candidate",
                self.report.quota_shortfall_bytes
            ));
        }
        lines
    }
}

fn truncate_subject(subject: &str) -> String {
    let mut out: String = subject.chars().take(MAX_RETENTION_SUBJECT_CHARS).collect();
    if subject.chars().count() > MAX_RETENTION_SUBJECT_CHARS {
        out.push_str("...");
    }
    out
}

fn attachment_bytes(msg: &Message) -> u64 {
    msg.attachments
        .iter()
        .map(|a| a.size_bytes.max(a.data.len() as u64))
        .sum()
}

fn age_days(now_unix: i64, date_unix: i64) -> i64 {
    (now_unix - date_unix).div_euclid(DAY_SECS)
}

fn top_buckets(map: HashMap<String, (usize, u64)>) -> Vec<RetentionBucket> {
    let mut buckets: Vec<RetentionBucket> = map
        .into_iter()
        .map(|(key, (count, bytes))| RetentionBucket { key, count, bytes })
        .collect();
    buckets.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.key.cmp(&b.key))
    });
    buckets.truncate(MAX_RETENTION_BUCKETS);
    buckets
}

/// Dry-run `policies` over `store`. Pure: the store is not
/// mutated and nothing is moved, trashed, or expunged.
pub fn plan_retention(
    store: &MailStore,
    policies: &[RetentionPolicy],
    config: &RetentionConfig,
) -> RetentionPlan {
    let diagnostics = validate_retention_policies(policies);
    let considered = &policies[..policies.len().min(MAX_RETENTION_POLICIES)];
    let mut seen: HashSet<&str> = HashSet::new();
    let mut active: Vec<&RetentionPolicy> = Vec::new();
    let mut disabled = 0usize;
    let mut invalid = 0usize;
    for policy in considered {
        if !seen.insert(policy.id.trim()) {
            invalid += 1;
            continue;
        }
        if !policy.enabled {
            disabled += 1;
            continue;
        }
        if policy.id.trim().is_empty()
            || policy.id.chars().count() > MAX_POLICY_TEXT_CHARS
            || policy.name.chars().count() > MAX_POLICY_TEXT_CHARS
            || policy.scope.is_empty()
            || policy.min_age_days > MAX_RETENTION_AGE_DAYS
            || policy.keep_newest_per_sender > MAX_KEEP_NEWEST_PER_SENDER
            || policy.protected_labels.len() > MAX_POLICY_PROTECTIONS
            || policy.protected_sender_domains.len() > MAX_POLICY_PROTECTIONS
        {
            invalid += 1;
            continue;
        }
        active.push(policy);
    }
    active.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));

    let folders: HashMap<&str, &Folder> =
        store.folders.iter().map(|f| (f.id.as_str(), f)).collect();
    let scanned = &store.messages[..store.messages.len().min(MAX_RETENTION_MESSAGES)];

    // Keep-newest protection sets, per policy: newest N per sender
    // within the policy's scope (age/automated gates do not apply;
    // the point is the sender's latest mail survives).
    let mut keep_newest: HashMap<&str, HashSet<String>> = HashMap::new();
    for policy in &active {
        if policy.keep_newest_per_sender == 0 {
            continue;
        }
        let mut by_sender: HashMap<String, Vec<&Message>> = HashMap::new();
        for msg in scanned {
            let folder = folders.get(msg.folder_id.as_str()).copied();
            if policy.scope.matches(folder, &msg.folder_id) {
                by_sender
                    .entry(msg.from.email.trim().to_ascii_lowercase())
                    .or_default()
                    .push(msg);
            }
        }
        let mut protected = HashSet::new();
        for mut msgs in by_sender.into_values() {
            msgs.sort_by(|a, b| b.date_unix.cmp(&a.date_unix).then_with(|| a.id.cmp(&b.id)));
            for msg in msgs.into_iter().take(policy.keep_newest_per_sender) {
                protected.insert(msg.id.clone());
            }
        }
        keep_newest.insert(policy.id.as_str(), protected);
    }
    let empty_set: HashSet<String> = HashSet::new();

    let mut report = RetentionReport {
        messages_scanned: scanned.len(),
        messages_truncated: store.messages.len() - scanned.len(),
        policies_considered: considered.len(),
        policies_disabled: disabled,
        policies_invalid: invalid,
        quota_bytes: config.quota_bytes,
        target_bytes: config.target_bytes.or(config.quota_bytes),
        ..RetentionReport::default()
    };
    let mut items: Vec<RetentionItem> = Vec::new();
    let mut folder_buckets: HashMap<String, (usize, u64)> = HashMap::new();
    let mut domain_buckets: HashMap<String, (usize, u64)> = HashMap::new();

    for msg in scanned {
        let folder = folders.get(msg.folder_id.as_str()).copied();
        let size = message_size_bytes(msg);
        report.total_bytes = report.total_bytes.saturating_add(size);
        let folder_key = folder
            .map(|f| f.name.clone())
            .unwrap_or_else(|| msg.folder_id.clone());
        let entry = folder_buckets.entry(folder_key).or_default();
        entry.0 += 1;
        entry.1 = entry.1.saturating_add(size);
        let domain = sender_domain(msg);
        let domain_key = if domain.is_empty() {
            "(unknown)".to_string()
        } else {
            domain.clone()
        };
        let entry = domain_buckets.entry(domain_key).or_default();
        entry.0 += 1;
        entry.1 = entry.1.saturating_add(size);

        let age = age_days(config.now_unix, msg.date_unix);
        let mut decision = RetentionDecision::Keep;
        let mut policy_id: Option<String> = None;
        let mut reasons: Vec<String> = Vec::new();
        let mut protected = false;
        let mut matched_keep = false;

        if age < 0 {
            report.future_dated_count += 1;
            protected = true;
            reasons.push(format!(
                "future-dated ({} day(s) ahead); hard-kept until its date passes",
                -age
            ));
        } else if msg.flags.draft
            || matches!(
                folder.map(|f| f.kind),
                Some(FolderKind::Drafts | FolderKind::Outbox)
            )
        {
            protected = true;
            reasons.push("draft/outbox mail is hard-kept".to_string());
        } else if msg.flags.deleted {
            decision = RetentionDecision::Review;
            reasons.push("already marked deleted; expunge is a separate user action".to_string());
        } else {
            for policy in &active {
                if !policy.gates_match(msg, folder, age) {
                    continue;
                }
                policy_id = Some(policy.id.clone());
                reasons.push(format!(
                    "policy '{}' matched: {} day(s) old (min {}), scope {}",
                    policy.id,
                    age,
                    policy.min_age_days,
                    policy.scope.describe()
                ));
                if policy.only_automated_or_list {
                    reasons.push("automated/list mail".to_string());
                }
                let keep_set = keep_newest.get(policy.id.as_str()).unwrap_or(&empty_set);
                if let Some(why) = policy.protection(msg, keep_set) {
                    protected = true;
                    reasons.push(format!("protected: {why}"));
                } else {
                    decision = RetentionDecision::from_action(policy.action);
                    match (policy.action, folder.map(|f| f.kind)) {
                        (RetentionAction::Archive, Some(FolderKind::Archive)) => {
                            decision = RetentionDecision::Keep;
                            matched_keep = true;
                            reasons.push("already in Archive; no-op".to_string());
                        }
                        (RetentionAction::Trash, Some(FolderKind::Trash)) => {
                            decision = RetentionDecision::Keep;
                            matched_keep = true;
                            reasons.push(
                                "already in Trash; reclaim needs expunge, not planned here"
                                    .to_string(),
                            );
                        }
                        _ => {}
                    }
                }
                break;
            }
            if policy_id.is_none() {
                reasons.push("no retention policy matched".to_string());
            }
        }

        match decision {
            RetentionDecision::Keep => {
                report.kept_count += 1;
                report.kept_bytes = report.kept_bytes.saturating_add(size);
                if protected {
                    report.protected_count += 1;
                }
            }
            RetentionDecision::Archive => {
                report.archive_count += 1;
                report.archive_bytes = report.archive_bytes.saturating_add(size);
            }
            RetentionDecision::Trash => {
                report.trash_count += 1;
                report.trash_bytes = report.trash_bytes.saturating_add(size);
            }
            RetentionDecision::Review => {
                report.review_count += 1;
                report.review_bytes = report.review_bytes.saturating_add(size);
            }
        }

        let score = (size.min(i64::MAX as u64) as i64)
            .saturating_add(age.max(0).saturating_mul(1_024))
            .saturating_add(if is_automated_or_list(msg) {
                1_048_576
            } else {
                0
            });
        if decision != RetentionDecision::Keep || protected || matched_keep || config.include_kept {
            items.push(RetentionItem {
                message_id: msg.id.clone(),
                folder_id: msg.folder_id.clone(),
                folder_kind: folder.map(|f| f.kind),
                subject: truncate_subject(&msg.subject),
                sender_domain: domain,
                age_days: age,
                size_bytes: size,
                attachment_bytes: attachment_bytes(msg),
                decision,
                policy_id,
                reasons,
                quota_selected: false,
                score,
            });
        }
    }

    report.projected_bytes_after_expunge = report.total_bytes.saturating_sub(report.trash_bytes);
    if let Some(quota) = config.quota_bytes {
        report.over_quota_bytes = report.total_bytes.saturating_sub(quota);
    }
    if let Some(target) = report.target_bytes {
        if report.total_bytes > target {
            let need = report.total_bytes - target;
            let mut trash_items: Vec<&mut RetentionItem> = items
                .iter_mut()
                .filter(|i| i.decision == RetentionDecision::Trash)
                .collect();
            trash_items.sort_by(|a, b| {
                b.score
                    .cmp(&a.score)
                    .then_with(|| a.message_id.cmp(&b.message_id))
            });
            let mut reclaimed: u64 = 0;
            for item in trash_items {
                if reclaimed >= need {
                    break;
                }
                item.quota_selected = true;
                reclaimed = reclaimed.saturating_add(item.size_bytes);
                report.quota_selected_count += 1;
            }
            report.quota_shortfall_bytes = need.saturating_sub(reclaimed);
        }
    }

    // Most actionable first: trash, archive, review, protected
    // keeps, plain keeps; larger first within a decision.
    fn rank(d: RetentionDecision) -> u8 {
        match d {
            RetentionDecision::Trash => 0,
            RetentionDecision::Archive => 1,
            RetentionDecision::Review => 2,
            RetentionDecision::Keep => 3,
        }
    }
    items.sort_by(|a, b| {
        rank(a.decision)
            .cmp(&rank(b.decision))
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.message_id.cmp(&b.message_id))
    });
    let max_items = config.max_items.clamp(1, MAX_RETENTION_ITEMS);
    if items.len() > max_items {
        report.items_truncated = items.len() - max_items;
        items.truncate(max_items);
    }
    report.items_returned = items.len();

    RetentionPlan {
        items,
        report,
        by_folder: top_buckets(folder_buckets),
        by_sender_domain: top_buckets(domain_buckets),
        diagnostics,
    }
}

/// One of the largest stored messages (metadata only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LargestMessage {
    pub message_id: String,
    pub folder_id: String,
    pub subject: String,
    pub sender_domain: String,
    pub date_unix: i64,
    pub size_bytes: u64,
    pub attachment_bytes: u64,
}

/// Where mailbox storage goes, without any policy. Age buckets
/// are relative to `now_unix`; sizes are stored-size estimates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageReport {
    pub messages_scanned: usize,
    pub messages_truncated: usize,
    pub total_bytes: u64,
    pub attachment_bytes: u64,
    pub unread_count: usize,
    pub flagged_count: usize,
    pub with_attachments_count: usize,
    pub oldest_date_unix: Option<i64>,
    pub newest_date_unix: Option<i64>,
    pub age_buckets: Vec<RetentionBucket>,
    pub by_folder: Vec<RetentionBucket>,
    pub by_sender_domain: Vec<RetentionBucket>,
    pub largest: Vec<LargestMessage>,
}

impl StorageReport {
    pub fn summary(&self) -> String {
        format!(
            "storage: {} message(s), {} bytes stored-size estimate ({} attachment), \
             {} unread, {} flagged",
            self.messages_scanned,
            self.total_bytes,
            self.attachment_bytes,
            self.unread_count,
            self.flagged_count
        )
    }
}

const AGE_BUCKET_LABELS: [&str; 6] = [
    "future-dated",
    "0-30 days",
    "31-90 days",
    "91-365 days",
    "1-3 years",
    "over 3 years",
];

fn age_bucket_index(age: i64) -> usize {
    match age {
        i64::MIN..=-1 => 0,
        0..=30 => 1,
        31..=90 => 2,
        91..=365 => 3,
        366..=1_095 => 4,
        _ => 5,
    }
}

/// Storage breakdown over the local store. `top_n` bounds the
/// largest-messages list (clamped to 1..=[`MAX_RETENTION_BUCKETS`]
/// times five).
pub fn storage_report(store: &MailStore, now_unix: i64, top_n: usize) -> StorageReport {
    let folders: HashMap<&str, &Folder> =
        store.folders.iter().map(|f| (f.id.as_str(), f)).collect();
    let scanned = &store.messages[..store.messages.len().min(MAX_RETENTION_MESSAGES)];
    let mut report = StorageReport {
        messages_scanned: scanned.len(),
        messages_truncated: store.messages.len() - scanned.len(),
        total_bytes: 0,
        attachment_bytes: 0,
        unread_count: 0,
        flagged_count: 0,
        with_attachments_count: 0,
        oldest_date_unix: None,
        newest_date_unix: None,
        age_buckets: AGE_BUCKET_LABELS
            .iter()
            .map(|label| RetentionBucket {
                key: label.to_string(),
                count: 0,
                bytes: 0,
            })
            .collect(),
        by_folder: Vec::new(),
        by_sender_domain: Vec::new(),
        largest: Vec::new(),
    };
    let mut folder_buckets: HashMap<String, (usize, u64)> = HashMap::new();
    let mut domain_buckets: HashMap<String, (usize, u64)> = HashMap::new();
    let mut largest: Vec<LargestMessage> = Vec::new();
    for msg in scanned {
        let size = message_size_bytes(msg);
        let att = attachment_bytes(msg);
        report.total_bytes = report.total_bytes.saturating_add(size);
        report.attachment_bytes = report.attachment_bytes.saturating_add(att);
        if !msg.flags.read {
            report.unread_count += 1;
        }
        if msg.flags.flagged {
            report.flagged_count += 1;
        }
        if !msg.attachments.is_empty() {
            report.with_attachments_count += 1;
        }
        report.oldest_date_unix = Some(
            report
                .oldest_date_unix
                .map_or(msg.date_unix, |o| o.min(msg.date_unix)),
        );
        report.newest_date_unix = Some(
            report
                .newest_date_unix
                .map_or(msg.date_unix, |n| n.max(msg.date_unix)),
        );
        let bucket = &mut report.age_buckets[age_bucket_index(age_days(now_unix, msg.date_unix))];
        bucket.count += 1;
        bucket.bytes = bucket.bytes.saturating_add(size);
        let folder_key = folders
            .get(msg.folder_id.as_str())
            .map(|f| f.name.clone())
            .unwrap_or_else(|| msg.folder_id.clone());
        let entry = folder_buckets.entry(folder_key).or_default();
        entry.0 += 1;
        entry.1 = entry.1.saturating_add(size);
        let domain = sender_domain(msg);
        let entry = domain_buckets
            .entry(if domain.is_empty() {
                "(unknown)".to_string()
            } else {
                domain.clone()
            })
            .or_default();
        entry.0 += 1;
        entry.1 = entry.1.saturating_add(size);
        largest.push(LargestMessage {
            message_id: msg.id.clone(),
            folder_id: msg.folder_id.clone(),
            subject: truncate_subject(&msg.subject),
            sender_domain: domain,
            date_unix: msg.date_unix,
            size_bytes: size,
            attachment_bytes: att,
        });
    }
    largest.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.message_id.cmp(&b.message_id))
    });
    largest.truncate(top_n.clamp(1, MAX_RETENTION_BUCKETS * 5));
    report.largest = largest;
    report.by_folder = top_buckets(folder_buckets);
    report.by_sender_domain = top_buckets(domain_buckets);
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Address, Attachment, Flags};

    const NOW: i64 = 1_800_000_000;

    fn msg(id: &str, folder_id: &str, from: &str, age_days: i64) -> Message {
        Message {
            id: id.into(),
            account_id: "acc".into(),
            folder_id: folder_id.into(),
            message_id_header: Some(format!("{id}@example.com")),
            in_reply_to: None,
            references: Vec::new(),
            from: Address::new(None, from),
            to: vec![Address::new(None, "me@example.org")],
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: format!("Subject {id}"),
            date_unix: NOW - age_days * DAY_SECS,
            body_text: "body".into(),
            body_html: None,
            flags: Flags {
                read: true,
                ..Flags::default()
            },
            attachments: Vec::new(),
            labels: Vec::new(),
            modseq: None,
            list_unsubscribe: None,
            list_unsubscribe_post: false,
            list_id: None,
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

    fn store(messages: Vec<Message>) -> MailStore {
        let mut store = MailStore::default();
        for (id, name, kind) in [
            ("inbox", "Inbox", FolderKind::Inbox),
            ("archive", "Archive", FolderKind::Archive),
            ("trash", "Trash", FolderKind::Trash),
            ("drafts", "Drafts", FolderKind::Drafts),
            ("sent", "Sent", FolderKind::Sent),
        ] {
            store.folders.push(Folder {
                id: id.into(),
                account_id: "acc".into(),
                name: name.into(),
                kind,
                parent_id: None,
                remote_status: None,
                remote_id: None,
            });
        }
        store.messages = messages;
        store
    }

    fn config() -> RetentionConfig {
        RetentionConfig {
            now_unix: NOW,
            ..RetentionConfig::default()
        }
    }

    fn item<'a>(plan: &'a RetentionPlan, id: &str) -> &'a RetentionItem {
        plan.items
            .iter()
            .find(|i| i.message_id == id)
            .unwrap_or_else(|| panic!("no item {id}: {:?}", plan.items))
    }

    #[test]
    fn first_matching_policy_decides_and_protection_wins() {
        let mut flagged = msg("flagged", "inbox", "a@news.example.com", 400);
        flagged.flags.flagged = true;
        let store = store(vec![
            msg("old", "inbox", "a@news.example.com", 400),
            flagged,
            msg("young", "inbox", "a@news.example.com", 10),
        ]);
        let mut archive =
            RetentionPolicy::new("archive-old", "Archive", RetentionAction::Archive, 365);
        archive.priority = 10;
        let mut trash = RetentionPolicy::new("trash-old", "Trash", RetentionAction::Trash, 365);
        trash.priority = 20;
        let plan = plan_retention(&store, &[trash, archive], &config());
        // Archive runs first; the later trash policy never decides,
        // and the flagged message is protection-kept, not trashed.
        assert_eq!(item(&plan, "old").decision, RetentionDecision::Archive);
        assert_eq!(item(&plan, "old").policy_id.as_deref(), Some("archive-old"));
        let kept = item(&plan, "flagged");
        assert_eq!(kept.decision, RetentionDecision::Keep);
        assert!(kept
            .reasons
            .iter()
            .any(|r| r.contains("protected: flagged")));
        assert_eq!(plan.report.protected_count, 1);
        assert_eq!(plan.report.trash_count, 0);
        // Young mail matched nothing and is not returned by default.
        assert!(plan.items.iter().all(|i| i.message_id != "young"));
        assert_eq!(plan.report.kept_count, 2);
    }

    #[test]
    fn hard_keeps_future_drafts_and_noops_are_stated() {
        let mut draft = msg("draft", "drafts", "me@example.org", 900);
        draft.flags.draft = true;
        let store = store(vec![
            msg("future", "inbox", "a@example.com", -5),
            draft,
            msg("archived", "archive", "a@example.com", 900),
            msg("trashed", "trash", "a@example.com", 900),
        ]);
        let policy = RetentionPolicy::new("p", "P", RetentionAction::Archive, 365);
        let plan = plan_retention(&store, &[policy], &config());
        assert_eq!(item(&plan, "future").decision, RetentionDecision::Keep);
        assert_eq!(plan.report.future_dated_count, 1);
        assert_eq!(item(&plan, "draft").decision, RetentionDecision::Keep);
        let archived = item(&plan, "archived");
        assert_eq!(archived.decision, RetentionDecision::Keep);
        assert!(archived
            .reasons
            .iter()
            .any(|r| r.contains("already in Archive")));
        // Trash-folder mail under an archive policy would archive
        // out of Trash only if scoped there; AllFolders matches it.
        assert_eq!(item(&plan, "trashed").decision, RetentionDecision::Archive);
        assert_eq!(plan.report.archive_count, 1);
    }

    #[test]
    fn scope_age_size_and_automated_gates() {
        let mut list = msg("list", "inbox", "a@list.example.com", 100);
        list.list_id = Some("list.example.com".into());
        let mut big = msg("big", "inbox", "a@example.com", 100);
        big.attachments.push(Attachment {
            filename: "big.bin".into(),
            content_type: "application/octet-stream".into(),
            size_bytes: 10_000_000,
            data: Vec::new(),
            mime_section: None,
            transfer_encoding: None,
        });
        let store = store(vec![
            list,
            big,
            msg("plain", "inbox", "a@example.com", 100),
            msg("sent-old", "sent", "me@example.org", 100),
        ]);
        let mut policy = RetentionPolicy::new("p", "P", RetentionAction::Trash, 90);
        policy.scope = RetentionScope::FolderKinds(vec![FolderKind::Inbox]);
        policy.only_automated_or_list = true;
        let plan = plan_retention(&store, &[policy.clone()], &config());
        assert_eq!(plan.report.trash_count, 1);
        assert_eq!(item(&plan, "list").decision, RetentionDecision::Trash);

        policy.only_automated_or_list = false;
        policy.min_size_bytes = Some(1_000_000);
        let plan = plan_retention(&store, &[policy], &config());
        assert_eq!(plan.report.trash_count, 1);
        assert_eq!(item(&plan, "big").decision, RetentionDecision::Trash);
        assert!(item(&plan, "big").attachment_bytes >= 10_000_000);
    }

    #[test]
    fn protected_labels_domains_and_keep_newest() {
        let mut labelled = msg("labelled", "inbox", "a@example.com", 400);
        labelled.labels = vec!["Taxes".into()];
        let store = store(vec![
            labelled,
            msg("bank", "inbox", "alerts@mail.bank.example.com", 400),
            msg("newest", "inbox", "news@example.com", 400),
            msg("older", "inbox", "news@example.com", 500),
        ]);
        let mut policy = RetentionPolicy::new("p", "P", RetentionAction::Trash, 365);
        policy.protected_labels = vec!["taxes".into()];
        policy.protected_sender_domains = vec!["bank.example.com".into()];
        policy.keep_newest_per_sender = 1;
        let plan = plan_retention(&store, &[policy], &config());
        assert_eq!(item(&plan, "labelled").decision, RetentionDecision::Keep);
        assert_eq!(item(&plan, "bank").decision, RetentionDecision::Keep);
        assert_eq!(item(&plan, "newest").decision, RetentionDecision::Keep);
        assert_eq!(item(&plan, "older").decision, RetentionDecision::Trash);
        assert_eq!(plan.report.protected_count, 3);
    }

    #[test]
    fn quota_selection_ranks_and_reports_shortfall() {
        let mut big = msg("big", "inbox", "a@list.example.com", 400);
        big.list_id = Some("list.example.com".into());
        big.body_text = "x".repeat(5_000);
        let mut small = msg("small", "inbox", "a@example.com", 400);
        small.body_text = "x".repeat(100);
        let store = store(vec![big, small, msg("kept", "inbox", "b@example.com", 1)]);
        let policy = RetentionPolicy::new("p", "P", RetentionAction::Trash, 365);
        let total = storage_report(&store, NOW, 10).total_bytes;
        let mut cfg = config();
        cfg.quota_bytes = Some(total - 1_000);
        let plan = plan_retention(&store, &[policy.clone()], &cfg);
        assert_eq!(plan.report.over_quota_bytes, 1_000);
        // The big automated message alone covers the target.
        assert!(item(&plan, "big").quota_selected);
        assert!(!item(&plan, "small").quota_selected);
        assert_eq!(plan.report.quota_shortfall_bytes, 0);
        assert_eq!(
            plan.report.projected_bytes_after_expunge,
            total - plan.report.trash_bytes
        );
        // An unreachable target reports the shortfall honestly.
        cfg.target_bytes = Some(1);
        let plan = plan_retention(&store, &[policy], &cfg);
        assert!(plan.report.quota_shortfall_bytes > 0);
        assert_eq!(plan.report.quota_selected_count, 2);
    }

    #[test]
    fn validation_errors_warnings_and_shadowing() {
        let mut broad = RetentionPolicy::new("broad", "Broad", RetentionAction::Trash, 0);
        broad.priority = 1;
        let mut narrow = RetentionPolicy::new("narrow", "Narrow", RetentionAction::Archive, 365);
        narrow.priority = 2;
        narrow.scope = RetentionScope::FolderKinds(vec![FolderKind::Inbox]);
        let mut dupe = RetentionPolicy::new("broad", "Dupe", RetentionAction::Review, 10);
        dupe.priority = 3;
        let mut empty = RetentionPolicy::new("empty", "Empty", RetentionAction::Trash, 10);
        empty.scope = RetentionScope::FolderIds(Vec::new());
        empty.protected_sender_domains = vec!["not a domain".into()];
        let diagnostics = validate_retention_policies(&[broad.clone(), narrow, dupe, empty]);
        let codes: Vec<&str> = diagnostics.iter().map(|d| d.code).collect();
        for expected in [
            "immediate_retention",
            "trash_everywhere",
            "short_trash_horizon",
            "shadowed_policy",
            "duplicate_id",
            "empty_scope",
            "invalid_protected_domain",
        ] {
            assert!(codes.contains(&expected), "missing {expected}: {codes:?}");
        }
        // Invalid/duplicate policies are excluded from planning.
        let store = store(vec![msg("m", "inbox", "a@example.com", 400)]);
        let plan = plan_retention(
            &store,
            &[
                broad,
                RetentionPolicy::new("broad", "Dupe", RetentionAction::Review, 10),
            ],
            &config(),
        );
        assert_eq!(plan.report.policies_invalid, 1);
        assert_eq!(item(&plan, "m").decision, RetentionDecision::Trash);
    }

    #[test]
    fn priority_tie_conflict_and_archive_noop_scope_warn() {
        let mut a = RetentionPolicy::new("a", "A", RetentionAction::Archive, 365);
        a.scope = RetentionScope::FolderKinds(vec![FolderKind::Archive]);
        let mut b = RetentionPolicy::new("b", "B", RetentionAction::Trash, 365);
        b.scope = RetentionScope::FolderKinds(vec![FolderKind::Archive]);
        let codes: Vec<&str> = validate_retention_policies(&[a, b])
            .iter()
            .map(|d| d.code)
            .collect();
        assert!(codes.contains(&"priority_tie_conflict"), "{codes:?}");
        assert!(codes.contains(&"archive_noop_scope"), "{codes:?}");
    }

    #[test]
    fn storage_report_buckets_and_largest() {
        let mut big = msg("big", "inbox", "a@news.example.com", 800);
        big.attachments.push(Attachment {
            filename: "a.pdf".into(),
            content_type: "application/pdf".into(),
            size_bytes: 50_000,
            data: Vec::new(),
            mime_section: None,
            transfer_encoding: None,
        });
        big.flags.read = false;
        big.flags.flagged = true;
        let store = store(vec![
            big,
            msg("recent", "inbox", "b@news.example.com", 5),
            msg("ancient", "archive", "c@other.example.org", 2_000),
        ]);
        let report = storage_report(&store, NOW, 2);
        assert_eq!(report.messages_scanned, 3);
        assert_eq!(report.unread_count, 1);
        assert_eq!(report.flagged_count, 1);
        assert_eq!(report.with_attachments_count, 1);
        assert_eq!(report.largest.len(), 2);
        assert_eq!(report.largest[0].message_id, "big");
        assert_eq!(report.by_sender_domain[0].key, "news.example.com");
        let bucket = |label: &str| {
            report
                .age_buckets
                .iter()
                .find(|b| b.key == label)
                .unwrap()
                .count
        };
        assert_eq!(bucket("0-30 days"), 1);
        assert_eq!(bucket("1-3 years"), 1);
        assert_eq!(bucket("over 3 years"), 1);
        assert!(report.summary().contains("stored-size estimate"));
    }

    #[test]
    fn item_cap_and_include_kept() {
        let many_store = store(
            (0..10)
                .map(|i| msg(&format!("m{i}"), "inbox", "a@example.com", 400))
                .collect(),
        );
        let policy = RetentionPolicy::new("p", "P", RetentionAction::Review, 365);
        let mut cfg = config();
        cfg.max_items = 3;
        let plan = plan_retention(&many_store, &[policy], &cfg);
        assert_eq!(plan.items.len(), 3);
        assert_eq!(plan.report.items_truncated, 7);
        assert_eq!(plan.report.review_count, 10);

        let young_store = store(vec![msg("young", "inbox", "a@example.com", 1)]);
        let mut cfg = config();
        cfg.include_kept = true;
        let plan = plan_retention(&young_store, &[], &cfg);
        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.items[0].decision, RetentionDecision::Keep);
    }

    #[test]
    fn domain_matching_is_subdomain_aware_not_suffix() {
        assert!(domain_matches("mail.bank.example.com", "bank.example.com"));
        assert!(domain_matches("bank.example.com", "Bank.Example.COM"));
        assert!(!domain_matches("evilbank.example.com", "bank.example.com"));
        assert!(!domain_matches(
            "bank.example.com.evil.com",
            "bank.example.com"
        ));
        assert!(valid_domain("bank.example.com"));
        assert!(!valid_domain("bank"));
        assert!(!valid_domain("-bank.example.com"));
    }
}
