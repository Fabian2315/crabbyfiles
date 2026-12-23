//! Data-loss-prevention policy planning (Clipboard
//! Leap-11).
//!
//! Share-safety (`share`), the redaction vault (`vault`)
//! and the privacy audit (`analytics`) each answer "is
//! this one share safe?". None of them models a standing
//! *policy*: rules over destination, channel, entry kind
//! and size, evaluated the same way every time, with
//! linting for rules that can never fire or that
//! contradict each other, and simulation of a policy
//! change over the whole history before it is adopted.
//! That is what lives here.
//!
//! Decisions are `Allow`, `Warn` (proceed after explicit
//! confirmation), `RedactFirst` (only the redacted form
//! may leave) and `Block`. Rules match on metadata and
//! kind only; evaluation never needs to echo content,
//! and decisions carry reason codes, not text.
//!
//! Privacy: a sensitive entry (effective sensitivity,
//! re-detected) is `Block` at every destination through
//! every channel, ahead of all rules — a policy cannot
//! allowlist a secret out of the device, and the linter
//! flags rules that pretend otherwise. History-wide
//! simulation counts non-sensitive entries only and does
//! not report how many sensitive entries were blocked,
//! so a simulation cannot reveal their number. A
//! per-entry decision for a caller-supplied id reports
//! `Block`/`SensitiveContent` (the caller already holds
//! the id; the content is never included).
//!
//! Hostile-input bounds: rule count, name length and
//! matcher list lengths are capped; evaluation is
//! linear in rules; simulation is bounded by
//! [`MAX_DLP_ENTRIES`] and reports truncation.

use crate::model::{classify, Entry, EntryKind, History, MAX_ENTRY_BYTES};

/// Rules in one policy.
pub const MAX_DLP_RULES: usize = 256;
/// Bytes in a rule or policy name.
pub const MAX_DLP_NAME_BYTES: usize = 96;
/// Entries considered by one history simulation.
pub const MAX_DLP_ENTRIES: usize = 5_000;
/// Byte budget for entry text charged before the
/// sensitivity scan in one simulation (flag-set sensitive
/// entries are O(1) and charged nothing; over-cap entries
/// truncate from length alone).
pub const MAX_DLP_SCAN_BYTES: usize = 4 << 20;

/// Non-sensitive entries a simulation evaluates, under the
/// entry cap and scan byte budget. The bool reports
/// truncation (cap/budget/oversize), never silent.
fn dlp_candidates(history: &History) -> (Vec<&Entry>, bool) {
    let mut entries = Vec::new();
    let mut truncated = false;
    let mut charged = 0usize;
    for entry in &history.entries {
        if entry.sensitive {
            continue;
        }
        if entry.text.len() > MAX_ENTRY_BYTES
            || charged.saturating_add(entry.text.len()) > MAX_DLP_SCAN_BYTES
        {
            truncated = true;
            break;
        }
        charged = charged.saturating_add(entry.text.len());
        if entry.is_sensitive() {
            continue;
        }
        if entries.len() >= MAX_DLP_ENTRIES {
            truncated = true;
            break;
        }
        entries.push(entry);
    }
    (entries, truncated)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Destination {
    /// Another Crabby app / same trust boundary.
    InternalApp,
    /// A third-party app on this device.
    ExternalApp,
    /// USB / removable media.
    RemovableMedia,
    /// Cloud sync or cloud clipboard.
    CloudSync,
    /// Personal email / messaging account.
    PersonalAccount,
    /// Public web (pastebin, public repo, social).
    PublicWeb,
    /// An AI assistant / LLM endpoint.
    AiAssistant,
}

impl Destination {
    pub const ALL: [Destination; 7] = [
        Destination::InternalApp,
        Destination::ExternalApp,
        Destination::RemovableMedia,
        Destination::CloudSync,
        Destination::PersonalAccount,
        Destination::PublicWeb,
        Destination::AiAssistant,
    ];
    pub fn token(self) -> &'static str {
        match self {
            Destination::InternalApp => "internal-app",
            Destination::ExternalApp => "external-app",
            Destination::RemovableMedia => "removable-media",
            Destination::CloudSync => "cloud-sync",
            Destination::PersonalAccount => "personal-account",
            Destination::PublicWeb => "public-web",
            Destination::AiAssistant => "ai-assistant",
        }
    }
    pub fn from_token(token: &str) -> Option<Destination> {
        Destination::ALL
            .into_iter()
            .find(|d| d.token() == token.to_ascii_lowercase())
    }
    /// Coarse trust rank for lint heuristics: higher is
    /// less trusted. Planning heuristic, not a security
    /// claim about any real service.
    pub fn exposure_rank(self) -> u32 {
        match self {
            Destination::InternalApp => 0,
            Destination::ExternalApp => 1,
            Destination::RemovableMedia => 2,
            Destination::CloudSync => 3,
            Destination::PersonalAccount => 4,
            Destination::AiAssistant => 5,
            Destination::PublicWeb => 6,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Channel {
    Paste,
    DragDrop,
    Export,
    Sync,
    ShareSheet,
    AgentApi,
}

impl Channel {
    pub const ALL: [Channel; 6] = [
        Channel::Paste,
        Channel::DragDrop,
        Channel::Export,
        Channel::Sync,
        Channel::ShareSheet,
        Channel::AgentApi,
    ];
    pub fn token(self) -> &'static str {
        match self {
            Channel::Paste => "paste",
            Channel::DragDrop => "drag-drop",
            Channel::Export => "export",
            Channel::Sync => "sync",
            Channel::ShareSheet => "share-sheet",
            Channel::AgentApi => "agent-api",
        }
    }
    pub fn from_token(token: &str) -> Option<Channel> {
        Channel::ALL
            .into_iter()
            .find(|c| c.token() == token.to_ascii_lowercase())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DlpAction {
    Allow,
    Warn,
    RedactFirst,
    Block,
}

impl DlpAction {
    pub const ALL: [DlpAction; 4] = [
        DlpAction::Allow,
        DlpAction::Warn,
        DlpAction::RedactFirst,
        DlpAction::Block,
    ];
    pub fn token(self) -> &'static str {
        match self {
            DlpAction::Allow => "allow",
            DlpAction::Warn => "warn",
            DlpAction::RedactFirst => "redact-first",
            DlpAction::Block => "block",
        }
    }
    pub fn from_token(token: &str) -> Option<DlpAction> {
        DlpAction::ALL
            .into_iter()
            .find(|a| a.token() == token.to_ascii_lowercase())
    }
    /// The stricter of two actions (for combining a
    /// policy decision with a destination floor).
    pub fn stricter(self, other: DlpAction) -> DlpAction {
        self.max(other)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DlpReason {
    SensitiveContent,
    RuleMatched,
    DefaultAction,
    DestinationFloor,
    InvalidPolicy,
}

impl DlpReason {
    pub fn token(self) -> &'static str {
        match self {
            DlpReason::SensitiveContent => "sensitive-content",
            DlpReason::RuleMatched => "rule-matched",
            DlpReason::DefaultAction => "default-action",
            DlpReason::DestinationFloor => "destination-floor",
            DlpReason::InvalidPolicy => "invalid-policy",
        }
    }
}

/// One policy rule. Empty matcher lists match everything
/// on that axis. `min_bytes`/`max_bytes` bound the entry
/// text length (inclusive). `pinned_only` restricts the
/// rule to pinned entries; `unpinned_only` to unpinned.
#[derive(Clone, Debug, PartialEq)]
pub struct DlpRule {
    pub name: String,
    /// Higher wins; ties break by rule order (earlier
    /// first), which the linter flags as ambiguous.
    pub priority: i32,
    pub destinations: Vec<Destination>,
    pub channels: Vec<Channel>,
    pub kinds: Vec<EntryKind>,
    pub min_bytes: Option<usize>,
    pub max_bytes: Option<usize>,
    pub pinned_only: bool,
    pub unpinned_only: bool,
    pub action: DlpAction,
}

impl DlpRule {
    pub fn new(name: &str, priority: i32, action: DlpAction) -> DlpRule {
        DlpRule {
            name: name.to_string(),
            priority,
            destinations: Vec::new(),
            channels: Vec::new(),
            kinds: Vec::new(),
            min_bytes: None,
            max_bytes: None,
            pinned_only: false,
            unpinned_only: false,
            action,
        }
    }

    fn matches(
        &self,
        entry: &Entry,
        kind: EntryKind,
        destination: Destination,
        channel: Channel,
    ) -> bool {
        if !self.destinations.is_empty() && !self.destinations.contains(&destination) {
            return false;
        }
        if !self.channels.is_empty() && !self.channels.contains(&channel) {
            return false;
        }
        if !self.kinds.is_empty() && !self.kinds.contains(&kind) {
            return false;
        }
        let bytes = entry.text.len();
        if self.min_bytes.map(|m| bytes < m).unwrap_or(false) {
            return false;
        }
        if self.max_bytes.map(|m| bytes > m).unwrap_or(false) {
            return false;
        }
        if self.pinned_only && !entry.pinned {
            return false;
        }
        if self.unpinned_only && entry.pinned {
            return false;
        }
        true
    }

    /// True when this rule's matchers are a superset of
    /// `other`'s on every axis (so `other` can never
    /// fire if this rule is evaluated first).
    fn covers(&self, other: &DlpRule) -> bool {
        fn axis<T: PartialEq>(mine: &[T], theirs: &[T]) -> bool {
            mine.is_empty() || (!theirs.is_empty() && theirs.iter().all(|t| mine.contains(t)))
        }
        axis(&self.destinations, &other.destinations)
            && axis(&self.channels, &other.channels)
            && axis(&self.kinds, &other.kinds)
            && self.min_bytes.unwrap_or(0) <= other.min_bytes.unwrap_or(0)
            && self.max_bytes.unwrap_or(usize::MAX) >= other.max_bytes.unwrap_or(usize::MAX)
            && (!self.pinned_only || other.pinned_only)
            && (!self.unpinned_only || other.unpinned_only)
    }

    fn is_catch_all(&self) -> bool {
        self.destinations.is_empty()
            && self.channels.is_empty()
            && self.kinds.is_empty()
            && self.min_bytes.is_none()
            && self.max_bytes.is_none()
            && !self.pinned_only
            && !self.unpinned_only
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DlpPolicy {
    pub name: String,
    pub rules: Vec<DlpRule>,
    pub default_action: DlpAction,
    /// Per-destination minimum strictness applied after
    /// rules (e.g. nothing reaches the public web below
    /// `Warn`, whatever a rule says).
    pub destination_floors: Vec<(Destination, DlpAction)>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DlpDecision {
    pub action: DlpAction,
    pub reason: DlpReason,
    /// Matching rule name, when a rule decided.
    pub rule: Option<String>,
    pub destination: Destination,
    pub channel: Channel,
}

impl DlpPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.name.is_empty() || self.name.len() > MAX_DLP_NAME_BYTES {
            return Err(format!(
                "policy name length {} outside 1..={MAX_DLP_NAME_BYTES}",
                self.name.len()
            ));
        }
        if self.rules.len() > MAX_DLP_RULES {
            return Err(format!(
                "policy has {} rules, cap is {MAX_DLP_RULES}",
                self.rules.len()
            ));
        }
        for rule in &self.rules {
            if rule.name.is_empty() || rule.name.len() > MAX_DLP_NAME_BYTES {
                return Err(format!(
                    "rule name length {} outside 1..={MAX_DLP_NAME_BYTES}",
                    rule.name.len()
                ));
            }
            if rule.pinned_only && rule.unpinned_only {
                return Err(format!(
                    "rule {} is both pinned-only and unpinned-only",
                    rule.name
                ));
            }
            if let (Some(min), Some(max)) = (rule.min_bytes, rule.max_bytes) {
                if min > max {
                    return Err(format!("rule {} has min_bytes > max_bytes", rule.name));
                }
            }
            if rule.destinations.len() > Destination::ALL.len()
                || rule.channels.len() > Channel::ALL.len()
                || rule.kinds.len() > EntryKind::ALL.len()
            {
                return Err(format!("rule {} matcher list too long", rule.name));
            }
        }
        if self.destination_floors.len() > Destination::ALL.len() {
            return Err("too many destination floors".into());
        }
        Ok(())
    }

    fn floor_for(&self, destination: Destination) -> Option<DlpAction> {
        self.destination_floors
            .iter()
            .filter(|(d, _)| *d == destination)
            .map(|(_, a)| *a)
            .max()
    }

    /// Evaluate one entry. Sensitive content blocks
    /// ahead of every rule and floor. A hand-built policy
    /// that fails validation (over the rule cap,
    /// contradictory matchers, oversized names) also
    /// blocks: an invalid policy must never fail open to
    /// its default action.
    pub fn evaluate(
        &self,
        entry: &Entry,
        destination: Destination,
        channel: Channel,
    ) -> DlpDecision {
        if self.validate().is_err() {
            return DlpDecision {
                action: DlpAction::Block,
                reason: DlpReason::InvalidPolicy,
                rule: None,
                destination,
                channel,
            };
        }
        if entry.is_sensitive() {
            return DlpDecision {
                action: DlpAction::Block,
                reason: DlpReason::SensitiveContent,
                rule: None,
                destination,
                channel,
            };
        }
        // Highest priority first; stable for ties so rule
        // order breaks them deterministically.
        let mut order: Vec<usize> = (0..self.rules.len()).collect();
        order.sort_by(|a, b| {
            self.rules[*b]
                .priority
                .cmp(&self.rules[*a].priority)
                .then(a.cmp(b))
        });
        let mut decision = DlpDecision {
            action: self.default_action,
            reason: DlpReason::DefaultAction,
            rule: None,
            destination,
            channel,
        };
        // `kind` is a public field: reclassify from the
        // text so a forged kind cannot bypass kind rules.
        let kind = classify(&entry.text);
        for idx in order {
            let rule = &self.rules[idx];
            if rule.matches(entry, kind, destination, channel) {
                decision = DlpDecision {
                    action: rule.action,
                    reason: DlpReason::RuleMatched,
                    rule: Some(rule.name.clone()),
                    destination,
                    channel,
                };
                break;
            }
        }
        if let Some(floor) = self.floor_for(destination) {
            let raised = decision.action.stricter(floor);
            if raised != decision.action {
                decision.action = raised;
                decision.reason = DlpReason::DestinationFloor;
            }
        }
        decision
    }
}

// ---------------------------------------------------------------------
// Presets
// ---------------------------------------------------------------------

/// Balanced default: internal flows freely, exports and
/// public destinations warn or redact, code to public/AI
/// destinations redacts first.
pub fn balanced_policy() -> DlpPolicy {
    let mut code_public = DlpRule::new("code-to-public-redact", 50, DlpAction::RedactFirst);
    code_public.kinds = vec![EntryKind::Code];
    code_public.destinations = vec![Destination::PublicWeb, Destination::AiAssistant];
    let mut large_export = DlpRule::new("large-export-warn", 40, DlpAction::Warn);
    large_export.channels = vec![Channel::Export, Channel::Sync];
    large_export.min_bytes = Some(16 * 1024);
    let mut internal = DlpRule::new("internal-allow", 30, DlpAction::Allow);
    internal.destinations = vec![Destination::InternalApp];
    DlpPolicy {
        name: "balanced".into(),
        rules: vec![code_public, large_export, internal],
        default_action: DlpAction::Warn,
        destination_floors: vec![
            (Destination::PublicWeb, DlpAction::Warn),
            (Destination::AiAssistant, DlpAction::Warn),
        ],
    }
}

/// Strict: only internal destinations allow; everything
/// else redacts or blocks, exports block outright.
pub fn strict_policy() -> DlpPolicy {
    let mut internal = DlpRule::new("internal-allow", 50, DlpAction::Allow);
    internal.destinations = vec![Destination::InternalApp];
    let mut export_block = DlpRule::new("export-block", 60, DlpAction::Block);
    export_block.channels = vec![Channel::Export];
    export_block.destinations = Destination::ALL
        .iter()
        .copied()
        .filter(|d| *d != Destination::InternalApp)
        .collect();
    DlpPolicy {
        name: "strict".into(),
        rules: vec![export_block, internal],
        default_action: DlpAction::RedactFirst,
        destination_floors: vec![
            (Destination::PublicWeb, DlpAction::Block),
            (Destination::PersonalAccount, DlpAction::Block),
            (Destination::RemovableMedia, DlpAction::RedactFirst),
        ],
    }
}

/// Permissive: allow by default, warn only on public web.
/// The linter will (correctly) complain about this one.
pub fn permissive_policy() -> DlpPolicy {
    DlpPolicy {
        name: "permissive".into(),
        rules: Vec::new(),
        default_action: DlpAction::Allow,
        destination_floors: vec![(Destination::PublicWeb, DlpAction::Warn)],
    }
}

pub fn preset_policy(name: &str) -> Option<DlpPolicy> {
    match name.to_ascii_lowercase().as_str() {
        "balanced" => Some(balanced_policy()),
        "strict" => Some(strict_policy()),
        "permissive" => Some(permissive_policy()),
        _ => None,
    }
}

// ---------------------------------------------------------------------
// Linting
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LintKind {
    DuplicateRuleName,
    ShadowedRule,
    PriorityTie,
    CatchAllShadowsRest,
    AllowToExposedDestination,
    DefaultAllow,
    FloorBelowRuleAllow,
    EmptyPolicy,
    InvalidPolicy,
}

impl LintKind {
    pub fn token(self) -> &'static str {
        match self {
            LintKind::DuplicateRuleName => "duplicate-rule-name",
            LintKind::ShadowedRule => "shadowed-rule",
            LintKind::PriorityTie => "priority-tie",
            LintKind::CatchAllShadowsRest => "catch-all-shadows-rest",
            LintKind::AllowToExposedDestination => "allow-to-exposed-destination",
            LintKind::DefaultAllow => "default-allow",
            LintKind::FloorBelowRuleAllow => "floor-below-rule-allow",
            LintKind::EmptyPolicy => "empty-policy",
            LintKind::InvalidPolicy => "invalid-policy",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct LintFinding {
    pub kind: LintKind,
    /// Rule the finding is about, when specific.
    pub rule: Option<String>,
    pub detail: String,
}

/// Lint a policy for rules that cannot fire, ambiguous
/// ordering, and allow paths to exposed destinations.
/// Note the sensitive-content block is not lintable
/// away: no finding suggests a rule could permit it,
/// because evaluation blocks ahead of rules.
pub fn lint_policy(policy: &DlpPolicy) -> Vec<LintFinding> {
    // A hand-built policy past the rule cap would make
    // the pairwise shadow checks quadratic without bound;
    // report it invalid instead of linting it.
    if let Err(reason) = policy.validate() {
        return vec![LintFinding {
            kind: LintKind::InvalidPolicy,
            rule: None,
            detail: format!("policy is invalid: {reason}"),
        }];
    }
    let mut findings = Vec::new();
    if policy.rules.is_empty() {
        findings.push(LintFinding {
            kind: LintKind::EmptyPolicy,
            rule: None,
            detail: "policy has no rules; only the default action and floors apply".into(),
        });
    }
    if policy.default_action == DlpAction::Allow {
        findings.push(LintFinding {
            kind: LintKind::DefaultAllow,
            rule: None,
            detail: "default action allows anything no rule matches".into(),
        });
    }
    let mut name_counts: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for rule in &policy.rules {
        *name_counts.entry(rule.name.as_str()).or_insert(0) += 1;
    }
    // Evaluation order: priority desc, then declaration.
    let mut order: Vec<usize> = (0..policy.rules.len()).collect();
    order.sort_by(|a, b| {
        policy.rules[*b]
            .priority
            .cmp(&policy.rules[*a].priority)
            .then(a.cmp(b))
    });
    for (pos, idx) in order.iter().enumerate() {
        let rule = &policy.rules[*idx];
        if name_counts.get(rule.name.as_str()).copied().unwrap_or(0) > 1
            && order[..pos]
                .iter()
                .all(|earlier| policy.rules[*earlier].name != rule.name)
        {
            findings.push(LintFinding {
                kind: LintKind::DuplicateRuleName,
                rule: Some(rule.name.clone()),
                detail: format!("rule name {} is used more than once", rule.name),
            });
        }
        if pos + 1 < order.len() && rule.is_catch_all() {
            findings.push(LintFinding {
                kind: LintKind::CatchAllShadowsRest,
                rule: Some(rule.name.clone()),
                detail: format!(
                    "catch-all rule {} is evaluated before {} later rule(s)",
                    rule.name,
                    order.len() - pos - 1
                ),
            });
        }
        for earlier in &order[..pos] {
            let other = &policy.rules[*earlier];
            if other.covers(rule) && !other.is_catch_all() {
                findings.push(LintFinding {
                    kind: LintKind::ShadowedRule,
                    rule: Some(rule.name.clone()),
                    detail: format!(
                        "rule {} can never fire: {} covers it and is evaluated first",
                        rule.name, other.name
                    ),
                });
                break;
            }
            if other.priority == rule.priority && other.covers(rule) && rule.covers(other) {
                findings.push(LintFinding {
                    kind: LintKind::PriorityTie,
                    rule: Some(rule.name.clone()),
                    detail: format!(
                        "rules {} and {} tie on priority with identical matchers",
                        other.name, rule.name
                    ),
                });
                break;
            }
        }
        if rule.action == DlpAction::Allow {
            let exposed: Vec<Destination> = if rule.destinations.is_empty() {
                Destination::ALL.to_vec()
            } else {
                rule.destinations.clone()
            };
            // Every exposed destination is checked: a
            // floor on the first one must not mask a bare
            // allow to the rest.
            let mut seen_dests: Vec<Destination> = Vec::new();
            for dest in exposed
                .iter()
                .filter(|d| d.exposure_rank() >= Destination::PersonalAccount.exposure_rank())
            {
                if seen_dests.contains(dest) {
                    continue;
                }
                seen_dests.push(*dest);
                match policy.floor_for(*dest) {
                    // A floor at Warn or stricter neutralises
                    // the bare allow.
                    Some(floor) if floor >= DlpAction::Warn => {}
                    // A floor of Allow raises nothing.
                    Some(_) => findings.push(LintFinding {
                        kind: LintKind::FloorBelowRuleAllow,
                        rule: Some(rule.name.clone()),
                        detail: format!(
                            "rule {} allows content to {} and its destination floor is allow",
                            rule.name,
                            dest.token()
                        ),
                    }),
                    None => findings.push(LintFinding {
                        kind: LintKind::AllowToExposedDestination,
                        rule: Some(rule.name.clone()),
                        detail: format!(
                            "rule {} allows content to {} with no destination floor",
                            rule.name,
                            dest.token()
                        ),
                    }),
                }
            }
        }
    }
    findings
}

// ---------------------------------------------------------------------
// Simulation
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct DlpSimulation {
    pub destination: Destination,
    pub channel: Channel,
    /// Non-sensitive entries evaluated.
    pub evaluated: usize,
    pub truncated: bool,
    pub allow: usize,
    pub warn: usize,
    pub redact_first: usize,
    pub block: usize,
    /// Rule name -> times it decided, sorted by name.
    pub rule_hits: Vec<(String, usize)>,
}

pub fn simulate_policy(
    policy: &DlpPolicy,
    history: &History,
    destination: Destination,
    channel: Channel,
) -> DlpSimulation {
    let mut sim = DlpSimulation {
        destination,
        channel,
        evaluated: 0,
        truncated: false,
        allow: 0,
        warn: 0,
        redact_first: 0,
        block: 0,
        rule_hits: Vec::new(),
    };
    let mut hits: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let (candidates, truncated) = dlp_candidates(history);
    sim.truncated = truncated;
    for entry in candidates {
        sim.evaluated += 1;
        let decision = policy.evaluate(entry, destination, channel);
        match decision.action {
            DlpAction::Allow => sim.allow += 1,
            DlpAction::Warn => sim.warn += 1,
            DlpAction::RedactFirst => sim.redact_first += 1,
            DlpAction::Block => sim.block += 1,
        }
        if let Some(rule) = decision.rule {
            *hits.entry(rule).or_insert(0) += 1;
        }
    }
    sim.rule_hits = hits.into_iter().collect();
    sim.rule_hits.sort();
    sim
}

#[derive(Clone, Debug, PartialEq)]
pub struct PolicyComparison {
    pub destination: Destination,
    pub channel: Channel,
    pub evaluated: usize,
    /// Entries whose decision changes between policies.
    pub changed: usize,
    /// Of those, stricter under the second policy.
    pub tightened: usize,
    /// Of those, looser under the second policy.
    pub loosened: usize,
    pub before: DlpSimulation,
    pub after: DlpSimulation,
}

/// Compare two policies over the same history/destination
/// before adopting the second: how many decisions move,
/// and in which direction. Sensitive entries are
/// excluded (they block under both, always).
pub fn compare_policies(
    before: &DlpPolicy,
    after: &DlpPolicy,
    history: &History,
    destination: Destination,
    channel: Channel,
) -> PolicyComparison {
    let mut changed = 0usize;
    let mut tightened = 0usize;
    let mut loosened = 0usize;
    let mut evaluated = 0usize;
    for entry in dlp_candidates(history).0 {
        evaluated += 1;
        let a = before.evaluate(entry, destination, channel).action;
        let b = after.evaluate(entry, destination, channel).action;
        if a != b {
            changed += 1;
            if b > a {
                tightened += 1;
            } else {
                loosened += 1;
            }
        }
    }
    PolicyComparison {
        destination,
        channel,
        evaluated,
        changed,
        tightened,
        loosened,
        before: simulate_policy(before, history, destination, channel),
        after: simulate_policy(after, history, destination, channel),
    }
}

/// Decision matrix: one simulation per destination for a
/// fixed channel — the "where can this history go?"
/// overview. Ordered as [`Destination::ALL`].
pub fn destination_matrix(
    policy: &DlpPolicy,
    history: &History,
    channel: Channel,
) -> Vec<DlpSimulation> {
    Destination::ALL
        .iter()
        .map(|d| simulate_policy(policy, history, *d, channel))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{demo_history, Source};

    fn secret() -> String {
        ["sk", "-1234567890abcdef1234567890"].concat()
    }

    fn entry(text: &str) -> Entry {
        let mut h = History::new(10);
        h.add(text, Source::Manual, 1_000);
        h.entries.into_iter().next().unwrap()
    }

    #[test]
    fn sensitive_blocks_everywhere_under_every_preset() {
        let e = entry(&secret());
        assert!(e.is_sensitive());
        for policy in [balanced_policy(), strict_policy(), permissive_policy()] {
            for dest in Destination::ALL {
                for channel in Channel::ALL {
                    let d = policy.evaluate(&e, dest, channel);
                    assert_eq!(d.action, DlpAction::Block, "{} {dest:?}", policy.name);
                    assert_eq!(d.reason, DlpReason::SensitiveContent);
                }
            }
        }
        // Even a catch-all allow rule cannot permit it.
        let mut p = permissive_policy();
        p.rules
            .push(DlpRule::new("allow-all", 999, DlpAction::Allow));
        assert_eq!(
            p.evaluate(&e, Destination::InternalApp, Channel::Paste)
                .action,
            DlpAction::Block
        );
    }

    #[test]
    fn balanced_policy_decisions() {
        let p = balanced_policy();
        let code = entry("fn main() { println!(\"hi\"); }");
        assert_eq!(code.kind, EntryKind::Code);
        let d = p.evaluate(&code, Destination::PublicWeb, Channel::Paste);
        assert_eq!(d.action, DlpAction::RedactFirst);
        assert_eq!(d.rule.as_deref(), Some("code-to-public-redact"));
        let note = entry("meeting notes for friday");
        assert_eq!(
            p.evaluate(&note, Destination::InternalApp, Channel::Paste)
                .action,
            DlpAction::Allow
        );
        // Default warn, floor warn: public paste of a note.
        let d = p.evaluate(&note, Destination::PublicWeb, Channel::Paste);
        assert_eq!(d.action, DlpAction::Warn);
        // Large export warns even internally? Rule has no
        // destination restriction, priority 40 > internal 30.
        let big = entry(&"word ".repeat(5_000));
        let d = p.evaluate(&big, Destination::InternalApp, Channel::Export);
        assert_eq!(d.action, DlpAction::Warn);
        assert_eq!(d.rule.as_deref(), Some("large-export-warn"));
    }

    #[test]
    fn strict_policy_and_floors() {
        let p = strict_policy();
        let note = entry("ordinary note text");
        assert_eq!(
            p.evaluate(&note, Destination::InternalApp, Channel::Paste)
                .action,
            DlpAction::Allow
        );
        assert_eq!(
            p.evaluate(&note, Destination::ExternalApp, Channel::Export)
                .action,
            DlpAction::Block
        );
        // Floor raises default redact-first to block.
        let d = p.evaluate(&note, Destination::PublicWeb, Channel::Paste);
        assert_eq!(d.action, DlpAction::Block);
        assert_eq!(d.reason, DlpReason::DestinationFloor);
    }

    #[test]
    fn priority_and_order_tiebreak() {
        let mut p = permissive_policy();
        p.destination_floors.clear();
        let mut first = DlpRule::new("first", 10, DlpAction::Warn);
        first.kinds = vec![EntryKind::Text];
        let mut second = DlpRule::new("second", 10, DlpAction::Block);
        second.kinds = vec![EntryKind::Text];
        let mut higher = DlpRule::new("higher", 20, DlpAction::RedactFirst);
        higher.kinds = vec![EntryKind::Text];
        p.rules = vec![first, second, higher];
        let e = entry("plain words here");
        assert_eq!(
            p.evaluate(&e, Destination::InternalApp, Channel::Paste)
                .rule
                .as_deref(),
            Some("higher")
        );
        p.rules.retain(|r| r.name != "higher");
        assert_eq!(
            p.evaluate(&e, Destination::InternalApp, Channel::Paste)
                .rule
                .as_deref(),
            Some("first")
        );
    }

    #[test]
    fn lint_finds_shadow_tie_catchall_and_exposure() {
        let mut p = DlpPolicy {
            name: "messy".into(),
            rules: Vec::new(),
            default_action: DlpAction::Allow,
            destination_floors: Vec::new(),
        };
        let mut broad = DlpRule::new("broad-warn", 50, DlpAction::Warn);
        broad.kinds = vec![EntryKind::Text, EntryKind::Code];
        let mut narrow = DlpRule::new("narrow-block", 10, DlpAction::Block);
        narrow.kinds = vec![EntryKind::Text];
        let catch = DlpRule::new("catch-all", 5, DlpAction::Allow);
        let mut dup = DlpRule::new("broad-warn", 1, DlpAction::Warn);
        dup.kinds = vec![EntryKind::Url];
        p.rules = vec![broad, narrow, catch, dup];
        let findings = lint_policy(&p);
        let kinds: Vec<LintKind> = findings.iter().map(|f| f.kind).collect();
        assert!(kinds.contains(&LintKind::ShadowedRule), "{findings:?}");
        assert!(kinds.contains(&LintKind::CatchAllShadowsRest));
        assert!(kinds.contains(&LintKind::DuplicateRuleName));
        assert!(kinds.contains(&LintKind::DefaultAllow));
        assert!(kinds.contains(&LintKind::AllowToExposedDestination));
        // Balanced preset lints clean.
        assert!(lint_policy(&balanced_policy()).is_empty());
        // Permissive: empty + default-allow findings.
        let kinds: Vec<LintKind> = lint_policy(&permissive_policy())
            .iter()
            .map(|f| f.kind)
            .collect();
        assert!(kinds.contains(&LintKind::EmptyPolicy));
        assert!(kinds.contains(&LintKind::DefaultAllow));
    }

    #[test]
    fn simulation_excludes_sensitive_from_counts() {
        let now = 1_797_372_330;
        let mut h = demo_history(now);
        let plain = simulate_policy(
            &balanced_policy(),
            &h,
            Destination::PublicWeb,
            Channel::Paste,
        );
        h.add(&secret(), Source::Manual, now + 10);
        let with = simulate_policy(
            &balanced_policy(),
            &h,
            Destination::PublicWeb,
            Channel::Paste,
        );
        assert_eq!(plain.evaluated, with.evaluated);
        assert_eq!(plain.block, with.block);
        assert_eq!(
            plain.allow + plain.warn + plain.redact_first + plain.block,
            plain.evaluated
        );
    }

    #[test]
    fn compare_policies_direction() {
        let h = demo_history(1_797_372_330);
        let cmp = compare_policies(
            &permissive_policy(),
            &strict_policy(),
            &h,
            Destination::PublicWeb,
            Channel::Paste,
        );
        assert!(cmp.changed > 0);
        assert_eq!(cmp.loosened, 0);
        assert_eq!(cmp.tightened, cmp.changed);
        let reverse = compare_policies(
            &strict_policy(),
            &permissive_policy(),
            &h,
            Destination::PublicWeb,
            Channel::Paste,
        );
        assert_eq!(reverse.tightened, 0);
        assert_eq!(reverse.loosened, cmp.changed);
    }

    #[test]
    fn destination_matrix_shape() {
        let h = demo_history(1_797_372_330);
        let matrix = destination_matrix(&balanced_policy(), &h, Channel::Paste);
        assert_eq!(matrix.len(), Destination::ALL.len());
        // Internal is the most permissive row.
        assert!(matrix[0].allow >= matrix[5].allow);
        assert!(matrix.iter().all(|s| s.evaluated == matrix[0].evaluated));
    }

    #[test]
    fn validation_refuses_bad_policies() {
        let mut p = balanced_policy();
        p.rules[0].pinned_only = true;
        p.rules[0].unpinned_only = true;
        assert!(p.validate().is_err());
        let mut p = balanced_policy();
        p.rules[0].min_bytes = Some(100);
        p.rules[0].max_bytes = Some(10);
        assert!(p.validate().is_err());
        let mut p = balanced_policy();
        p.rules = (0..=MAX_DLP_RULES)
            .map(|i| DlpRule::new(&format!("r{i}"), 1, DlpAction::Warn))
            .collect();
        assert!(p.validate().is_err());
        assert!(balanced_policy().validate().is_ok());
        assert!(strict_policy().validate().is_ok());
    }

    #[test]
    fn tokens_round_trip() {
        for d in Destination::ALL {
            assert_eq!(Destination::from_token(d.token()), Some(d));
        }
        for c in Channel::ALL {
            assert_eq!(Channel::from_token(c.token()), Some(c));
        }
        for a in DlpAction::ALL {
            assert_eq!(DlpAction::from_token(a.token()), Some(a));
        }
        assert!(preset_policy("balanced").is_some());
        assert!(preset_policy("nope").is_none());
        assert_eq!(
            DlpAction::Allow.stricter(DlpAction::Block),
            DlpAction::Block
        );
    }
}
