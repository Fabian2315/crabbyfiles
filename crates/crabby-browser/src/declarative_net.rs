//! declarativeNetRequest (DNR) static-ruleset model: parse and
//! validate the JSON rule files an MV3 extension ships under
//! `declarative_net_request.rule_resources` (recorded by
//! [`crate::extensions`]), and evaluate rules against a request
//! context with Chrome's priority / action-precedence rules.
//!
//! Honest scope: this is the rules model only. The installed-
//! extension registry (`crate::extension_registry`) loads
//! static rulesets from packages, owns dynamic/session pools,
//! and evaluates across extensions, but nothing is wired into
//! the live network stack yet. Evaluation runs through a
//! compiled rule index ([`CompiledRuleIndex`]): rules are
//! bucketed by positive `requestDomains`, by a required literal
//! substring of their `urlFilter`/`regexFilter` (Aho-Corasick),
//! or into an always-checked bucket when neither discriminates,
//! so a 30,000-rule ruleset no longer costs 30,000 condition
//! checks per request. The index only ever *narrows* to a
//! candidate superset; every candidate still passes the full
//! [`RuleCondition::matches`] check, and the linear scan stays
//! as the reference semantics the index is differentially
//! tested against. Evaluating a ruleset blocks, redirects, and
//! rewrites nothing
//! by itself; it returns a [`Decision`] for a caller that does
//! not exist yet.
//!
//! Validation collects every diagnostic (path-annotated, e.g.
//! `$[3].condition.urlFilter`) instead of failing on the first
//! problem, over the same strict bounded JSON parser as the
//! manifest model (duplicate keys refused, first value wins).
//! Rules that fail validation are dropped from the built
//! ruleset and reported as errors; [`RulesetReport::is_valid`]
//! is the gate a loader must check, because Chrome refuses a
//! ruleset containing an invalid rule rather than silently
//! running the rest. Caps are labeled subset limits, not spec
//! behaviour, where they differ from Chrome.

use std::collections::HashMap;

use crate::extensions::{parse_json_capped, Diagnostic, Json, Severity};
use crate::public_suffix::same_site;
use crate::regex::Regex;
use crate::url::{parse_absolute, ParsedUrl};

/// Largest ruleset file accepted. Real ad-block rulesets run to
/// several MiB; 16 MiB is the labeled hostile-input cap.
pub const MAX_RULESET_BYTES: usize = 16 * 1024 * 1024;
/// Rules per ruleset: Chrome's guaranteed static-rule limit.
pub const MAX_RULES: usize = 30_000;
/// JSON node cap for a ruleset document (a 30,000-rule file
/// legitimately exceeds the manifest node cap).
pub const MAX_RULESET_JSON_NODES: usize = 2_000_000;
/// Cap on each condition list (domains, resource types, ...).
pub const MAX_LIST_ENTRIES: usize = 1_024;
/// Cap on header operations per direction in one rule.
pub const MAX_HEADER_OPS: usize = 64;
/// Cap on a `urlFilter` / `regexFilter` string, in chars.
pub const MAX_FILTER_CHARS: usize = 1_024;
/// Diagnostics kept before truncation is itself reported.
pub const MAX_DIAGNOSTICS: usize = 256;
/// Request URL text fed to filter matching, in chars. Longer
/// URLs are matched on this prefix only (labeled subset limit;
/// Chrome matches the whole URL).
pub const MAX_MATCH_URL_CHARS: usize = 8_192;
/// Shortest required-literal substring worth indexing. Shorter
/// literals occur in nearly every URL, so those rules stay in
/// the always-checked bucket instead of polluting the automaton
/// with a pattern that hits on every request.
pub const MIN_INDEX_LITERAL_CHARS: usize = 3;
/// Longest required-literal substring fed to the automaton. A
/// window of a longer literal run is still a required
/// substring, so capping the pattern loses no soundness and
/// bounds automaton size per rule.
pub const MAX_INDEX_LITERAL_CHARS: usize = 64;
/// Automaton node cap per compiled index (labeled subset
/// limit). Rules whose literal would grow the automaton past
/// this fall back to the always-checked bucket; correctness is
/// preserved, only narrowing is lost.
pub const MAX_INDEX_AUTOMATON_NODES: usize = 262_144;
/// Total `requestDomains` bucket entries per compiled index
/// (labeled subset limit). A rule whose domains would exceed
/// it falls back to the always-checked bucket whole -- never
/// partially bucketed, which would drop candidates.
pub const MAX_INDEX_DOMAIN_ENTRIES: usize = 262_144;

// ---------------------------------------------------------------- resource types

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResourceType {
    MainFrame,
    SubFrame,
    Stylesheet,
    Script,
    Image,
    Font,
    Object,
    XmlHttpRequest,
    Ping,
    CspReport,
    Media,
    WebSocket,
    WebTransport,
    WebBundle,
    Other,
}

impl ResourceType {
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "main_frame" => Self::MainFrame,
            "sub_frame" => Self::SubFrame,
            "stylesheet" => Self::Stylesheet,
            "script" => Self::Script,
            "image" => Self::Image,
            "font" => Self::Font,
            "object" => Self::Object,
            "xmlhttprequest" => Self::XmlHttpRequest,
            "ping" => Self::Ping,
            "csp_report" => Self::CspReport,
            "media" => Self::Media,
            "websocket" => Self::WebSocket,
            "webtransport" => Self::WebTransport,
            "webbundle" => Self::WebBundle,
            "other" => Self::Other,
            _ => return None,
        })
    }
    pub fn as_name(self) -> &'static str {
        match self {
            Self::MainFrame => "main_frame",
            Self::SubFrame => "sub_frame",
            Self::Stylesheet => "stylesheet",
            Self::Script => "script",
            Self::Image => "image",
            Self::Font => "font",
            Self::Object => "object",
            Self::XmlHttpRequest => "xmlhttprequest",
            Self::Ping => "ping",
            Self::CspReport => "csp_report",
            Self::Media => "media",
            Self::WebSocket => "websocket",
            Self::WebTransport => "webtransport",
            Self::WebBundle => "webbundle",
            Self::Other => "other",
        }
    }
    pub fn is_frame(self) -> bool {
        matches!(self, Self::MainFrame | Self::SubFrame)
    }
}

// ---------------------------------------------------------------- urlFilter

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FilterToken {
    Literal(char),
    /// `*`: any run of characters, including empty.
    AnySeq,
    /// `^`: one separator character (anything that is not a
    /// letter, digit, `_`, `-`, `.`, or `%`), or end of URL.
    Separator,
}

/// A parsed Chrome `urlFilter`. Grammar: `||` at the start is a
/// domain-name anchor (match begins at the start of the host or
/// after a `.` inside it), a single leading `|` anchors to the
/// start of the URL, a trailing `|` anchors to the end, `*` is
/// a wildcard, and `^` is a separator. Everything else is a
/// literal; there is no escaping, so a literal `*`, `^`, or `|`
/// cannot be expressed (Chrome has the same limit).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UrlFilter {
    pub raw: String,
    pub domain_anchor: bool,
    pub start_anchor: bool,
    pub end_anchor: bool,
    tokens: Vec<FilterToken>,
}

pub fn parse_url_filter(raw: &str) -> Result<UrlFilter, String> {
    if raw.is_empty() {
        return Err("urlFilter must not be empty".into());
    }
    if raw.chars().count() > MAX_FILTER_CHARS {
        return Err(format!(
            "urlFilter past the {MAX_FILTER_CHARS}-char subset cap"
        ));
    }
    if !raw.is_ascii() {
        return Err(
            "urlFilter must be ASCII; percent-encode non-ASCII (Chrome matches the encoded URL)"
                .into(),
        );
    }
    if raw.chars().any(|c| c.is_ascii_control()) {
        return Err("urlFilter contains a control character".into());
    }
    let mut rest = raw;
    let mut domain_anchor = false;
    let mut start_anchor = false;
    let mut end_anchor = false;
    if let Some(stripped) = rest.strip_prefix("||") {
        domain_anchor = true;
        rest = stripped;
    } else if let Some(stripped) = rest.strip_prefix('|') {
        start_anchor = true;
        rest = stripped;
    }
    if let Some(stripped) = rest.strip_suffix('|') {
        end_anchor = true;
        rest = stripped;
    }
    if rest.contains('|') {
        return Err(
            "'|' in urlFilter is only an anchor at the very start ('|', '||') or end".into(),
        );
    }
    if rest.is_empty() {
        return Err("urlFilter has anchors but no pattern".into());
    }
    let tokens = rest
        .chars()
        .map(|c| match c {
            '*' => FilterToken::AnySeq,
            '^' => FilterToken::Separator,
            other => FilterToken::Literal(other),
        })
        .collect();
    Ok(UrlFilter {
        raw: raw.to_string(),
        domain_anchor,
        start_anchor,
        end_anchor,
        tokens,
    })
}

fn is_separator(c: char) -> bool {
    !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '%'))
}

/// Wildcard match of `tokens` against the whole of `text`
/// (callers add implicit `*` tokens for unanchored sides).
/// Two-row DP: a hostile filter full of `*` stays quadratic in
/// the bounded inputs, never exponential backtracking. A
/// trailing `^` also matches end-of-text, per Chrome.
fn tokens_match(tokens: &[FilterToken], text: &[char]) -> bool {
    // prev[j] = tokens[..i] matches text[..j]
    let mut prev = vec![false; text.len() + 1];
    prev[0] = true;
    for (i, token) in tokens.iter().enumerate() {
        let mut cur = vec![false; text.len() + 1];
        match token {
            FilterToken::AnySeq => {
                let mut reachable = false;
                for j in 0..=text.len() {
                    reachable = reachable || prev[j];
                    cur[j] = reachable;
                }
            }
            FilterToken::Literal(want) => {
                for j in 1..=text.len() {
                    cur[j] = prev[j - 1] && text[j - 1] == *want;
                }
            }
            FilterToken::Separator => {
                for j in 1..=text.len() {
                    cur[j] = prev[j - 1] && is_separator(text[j - 1]);
                }
                // `^` at end-of-text matches the empty string,
                // but only when nothing but `*`/`^` follows it:
                // "example.com^" matches "https://example.com",
                // "example.com^/x" must not match it.
                if tokens[i + 1..]
                    .iter()
                    .all(|t| matches!(t, FilterToken::AnySeq | FilterToken::Separator))
                {
                    cur[text.len()] = cur[text.len()] || prev[text.len()];
                }
            }
        }
        prev = cur;
    }
    prev[text.len()]
}

impl UrlFilter {
    /// Does this filter match `url`? `case_sensitive` is the
    /// rule's `isUrlFilterCaseSensitive` (default false).
    pub fn matches(&self, url: &ParsedUrl, case_sensitive: bool) -> bool {
        let mut text: Vec<char> = url.display().chars().take(MAX_MATCH_URL_CHARS).collect();
        let mut tokens: Vec<FilterToken> = self.tokens.clone();
        if !case_sensitive {
            for c in &mut text {
                *c = c.to_ascii_lowercase();
            }
            for token in &mut tokens {
                if let FilterToken::Literal(c) = token {
                    *c = c.to_ascii_lowercase();
                }
            }
        }
        if !self.end_anchor {
            tokens.push(FilterToken::AnySeq);
        }
        if self.domain_anchor {
            // Candidate starts: beginning of the host, and just
            // after each '.' inside the host. The host span in
            // the display URL follows "scheme://"; ParsedUrl
            // carries no userinfo, so nothing precedes the host.
            let host_start = url.scheme.chars().count() + 3;
            let host_len = if url.host.contains(':') {
                url.host.chars().count() + 2 // IPv6 brackets
            } else {
                url.host.chars().count()
            };
            let host_end = (host_start + host_len).min(text.len());
            let mut starts = vec![host_start];
            for j in host_start..host_end {
                if text[j] == '.' {
                    starts.push(j + 1);
                }
            }
            return starts
                .into_iter()
                .filter(|s| *s <= text.len())
                .any(|s| tokens_match(&tokens, &text[s..]));
        }
        if !self.start_anchor {
            tokens.insert(0, FilterToken::AnySeq);
        }
        tokens_match(&tokens, &text)
    }
}

// ---------------------------------------------------------------- actions

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderOperation {
    Append,
    Set,
    Remove,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderOp {
    /// Lowercased header name.
    pub header: String,
    pub operation: HeaderOperation,
    /// Required for append/set, forbidden for remove.
    pub value: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueryTransform {
    /// `(key, value, replace_only)`.
    pub add_or_replace: Vec<(String, String, bool)>,
    pub remove: Vec<String>,
}

/// `action.redirect.transform`. `None` leaves the component
/// alone; an empty `query`/`fragment`/`port` clears it (Chrome's
/// rule). `port` is a string in the JSON, as in Chrome.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UrlTransform {
    pub scheme: Option<String>,
    pub host: Option<String>,
    pub port: Option<String>,
    pub path: Option<String>,
    pub query: Option<String>,
    pub query_transform: Option<QueryTransform>,
    pub fragment: Option<String>,
}

impl UrlTransform {
    pub fn apply(&self, url: &ParsedUrl) -> ParsedUrl {
        let mut out = url.clone();
        if let Some(scheme) = &self.scheme {
            out.scheme = scheme.clone();
        }
        if let Some(host) = &self.host {
            out.host = host.clone();
        }
        if let Some(port) = &self.port {
            out.port = if port.is_empty() {
                None
            } else {
                port.parse::<u16>().ok()
            };
        }
        if let Some(path) = &self.path {
            out.path = path.clone();
        }
        if let Some(query) = &self.query {
            out.query = if query.is_empty() {
                None
            } else {
                Some(query.clone())
            };
        }
        if let Some(qt) = &self.query_transform {
            out.query = Some(apply_query_transform(out.query.as_deref(), qt));
        }
        if let Some(fragment) = &self.fragment {
            out.fragment = if fragment.is_empty() {
                None
            } else {
                Some(fragment.clone())
            };
        }
        out
    }
}

fn apply_query_transform(existing: Option<&str>, qt: &QueryTransform) -> String {
    let mut pairs: Vec<(String, Option<String>)> = Vec::new();
    if let Some(query) = existing {
        for part in query.split('&').filter(|p| !p.is_empty()) {
            match part.split_once('=') {
                Some((k, v)) => pairs.push((k.to_string(), Some(v.to_string()))),
                None => pairs.push((part.to_string(), None)),
            }
        }
    }
    pairs.retain(|(k, _)| !qt.remove.iter().any(|r| r == k));
    for (key, value, replace_only) in &qt.add_or_replace {
        let mut replaced = false;
        for pair in &mut pairs {
            if pair.0 == *key {
                pair.1 = Some(value.clone());
                replaced = true;
            }
        }
        if !replaced && !replace_only {
            pairs.push((key.clone(), Some(value.clone())));
        }
    }
    pairs
        .iter()
        .map(|(k, v)| match v {
            Some(v) => format!("{k}={v}"),
            None => k.clone(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Redirect {
    Url(String),
    /// Path inside the extension package, starting with `/`.
    ExtensionPath(String),
    Transform(UrlTransform),
    /// Substitution over the `regexFilter` match: `\1`..`\9`
    /// insert capture groups, `\\` is a literal backslash.
    RegexSubstitution(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleAction {
    Block,
    Allow,
    /// Allow this frame request and every subresource request
    /// it makes. Only meaningful for frame resource types.
    AllowAllRequests,
    UpgradeScheme,
    Redirect(Redirect),
    ModifyHeaders {
        request: Vec<HeaderOp>,
        response: Vec<HeaderOp>,
    },
}

impl RuleAction {
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Allow => "allow",
            Self::AllowAllRequests => "allowAllRequests",
            Self::UpgradeScheme => "upgradeScheme",
            Self::Redirect(_) => "redirect",
            Self::ModifyHeaders { .. } => "modifyHeaders",
        }
    }
    /// Chrome's tie-break when priorities are equal:
    /// allow/allowAllRequests > block > upgradeScheme >
    /// redirect > modifyHeaders.
    pub(crate) fn precedence(&self) -> u8 {
        match self {
            Self::Allow | Self::AllowAllRequests => 4,
            Self::Block => 3,
            Self::UpgradeScheme => 2,
            Self::Redirect(_) => 1,
            Self::ModifyHeaders { .. } => 0,
        }
    }
    /// Redirect and modifyHeaders need host access to the
    /// request URL (`declarativeNetRequestWithHostAccess` or a
    /// matching host permission); block/allow/upgrade do not.
    pub fn needs_host_access(&self) -> bool {
        matches!(self, Self::Redirect(_) | Self::ModifyHeaders { .. })
    }
}

// ---------------------------------------------------------------- condition

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainType {
    FirstParty,
    ThirdParty,
}

#[derive(Clone, Debug, Default)]
pub struct RuleCondition {
    pub url_filter: Option<UrlFilter>,
    /// Compiled `regexFilter` plus its source. Chrome compiles
    /// with RE2; this uses the browser's own regex engine after
    /// refusing RE2-incompatible constructs (backreferences,
    /// lookaround), so a pattern accepted here is one RE2 would
    /// also accept in the common cases -- not a proof for every
    /// exotic pattern.
    pub regex_filter: Option<(String, Regex)>,
    pub case_sensitive: bool,
    /// `None` means Chrome's default: every resource type
    /// except `main_frame`.
    pub resource_types: Option<Vec<ResourceType>>,
    pub excluded_resource_types: Vec<ResourceType>,
    pub request_domains: Vec<String>,
    pub excluded_request_domains: Vec<String>,
    pub initiator_domains: Vec<String>,
    pub excluded_initiator_domains: Vec<String>,
    pub domain_type: Option<DomainType>,
    /// Uppercase HTTP methods.
    pub request_methods: Vec<String>,
    pub excluded_request_methods: Vec<String>,
    /// Tab ids; `-1` is Chrome's "no tab".
    pub tab_ids: Vec<i64>,
    pub excluded_tab_ids: Vec<i64>,
}

/// `host` equals `domain` or is a subdomain of it (dot
/// boundary: `notexample.com` does not match `example.com`).
fn domain_matches(host: &str, domain: &str) -> bool {
    let host = host.to_ascii_lowercase();
    host == domain
        || host
            .strip_suffix(domain)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn any_domain_matches(host: &str, domains: &[String]) -> bool {
    domains.iter().any(|d| domain_matches(host, d))
}

impl RuleCondition {
    pub fn matches(&self, request: &RequestContext) -> bool {
        // Cheap checks first; filter matching last.
        match &self.resource_types {
            Some(types) => {
                if !types.contains(&request.resource_type) {
                    return false;
                }
            }
            None => {
                if request.resource_type == ResourceType::MainFrame {
                    return false;
                }
            }
        }
        if self
            .excluded_resource_types
            .contains(&request.resource_type)
        {
            return false;
        }
        if !self.request_domains.is_empty()
            && !any_domain_matches(&request.url.host, &self.request_domains)
        {
            return false;
        }
        if any_domain_matches(&request.url.host, &self.excluded_request_domains) {
            return false;
        }
        if !self.initiator_domains.is_empty() {
            match &request.initiator_host {
                Some(host) if any_domain_matches(host, &self.initiator_domains) => {}
                // No initiator (browser-initiated) never matches
                // a positive initiator-domain list.
                _ => return false,
            }
        }
        if let Some(host) = &request.initiator_host {
            if any_domain_matches(host, &self.excluded_initiator_domains) {
                return false;
            }
        }
        if let Some(domain_type) = self.domain_type {
            // No initiator counts as first-party (the browser
            // itself initiated it), matching Chrome's treatment
            // of browser-initiated requests.
            let first_party = match &request.initiator_host {
                None => true,
                Some(host) => same_site(host, &request.url.host),
            };
            if (domain_type == DomainType::FirstParty) != first_party {
                return false;
            }
        }
        if !self.request_methods.is_empty()
            && !self
                .request_methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case(&request.method))
        {
            return false;
        }
        if self
            .excluded_request_methods
            .iter()
            .any(|m| m.eq_ignore_ascii_case(&request.method))
        {
            return false;
        }
        let tab_id = request.tab_id.unwrap_or(-1);
        if !self.tab_ids.is_empty() && !self.tab_ids.contains(&tab_id) {
            return false;
        }
        if self.excluded_tab_ids.contains(&tab_id) {
            return false;
        }
        if let Some(filter) = &self.url_filter {
            if !filter.matches(&request.url, self.case_sensitive) {
                return false;
            }
        }
        if let Some((_, regex)) = &self.regex_filter {
            let text: String = request
                .url
                .display()
                .chars()
                .take(MAX_MATCH_URL_CHARS)
                .collect();
            // A step-budget exhaustion is a non-match, never a
            // panic or an unbounded scan.
            if !regex.is_match(&text) {
                return false;
            }
        }
        true
    }
}

// ---------------------------------------------------------------- rules + evaluation

#[derive(Clone, Debug)]
pub struct Rule {
    pub id: u32,
    /// Chrome default 1; higher wins.
    pub priority: u32,
    pub action: RuleAction,
    pub condition: RuleCondition,
}

#[derive(Clone, Debug)]
pub struct RequestContext {
    pub url: ParsedUrl,
    /// Host of the initiating frame/document, `None` for
    /// browser-initiated requests (typed URL, bookmark).
    pub initiator_host: Option<String>,
    pub resource_type: ResourceType,
    pub method: String,
    pub tab_id: Option<i64>,
    /// An earlier `allowAllRequests` rule matched the frame
    /// this request belongs to. The caller owns that per-frame
    /// state; this model only consumes it.
    pub allow_all_requests_active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedirectTarget {
    Url(String),
    ExtensionPath(String),
    Transformed(ParsedUrl),
    RegexSubstituted(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    NoMatch,
    Block {
        rule_id: u32,
    },
    Allow {
        rule_id: u32,
    },
    /// Frame request allowed, and its subresources with it;
    /// the caller records per-frame state from this.
    AllowAllRequests {
        rule_id: u32,
    },
    UpgradeScheme {
        rule_id: u32,
    },
    Redirect {
        rule_id: u32,
        target: RedirectTarget,
    },
    /// Header operations merged from every matching
    /// modifyHeaders rule, highest priority first (Chrome
    /// combines header modifications across rules; a winning
    /// block/allow/redirect suppresses them entirely).
    ModifyHeaders {
        rule_ids: Vec<u32>,
        request: Vec<HeaderOp>,
        response: Vec<HeaderOp>,
    },
}

#[derive(Clone, Debug, Default)]
pub struct Ruleset {
    pub rules: Vec<Rule>,
}

impl Ruleset {
    /// Evaluate one request. Highest priority wins; ties break
    /// by Chrome's action precedence. `allowAllRequests` only
    /// takes effect on frame requests -- on a subresource it is
    /// inert and does not suppress other rules.
    pub fn evaluate(&self, request: &RequestContext) -> Decision {
        self.evaluate_among(request, self.rules.iter())
    }

    /// Compile a [`CompiledRuleIndex`] over this ruleset's
    /// rules. The index is a candidate filter only; keep it
    /// beside the ruleset and pass it to
    /// [`Self::evaluate_with_index`], which rebuilds it
    /// automatically if the rules changed since compilation.
    pub fn compile_index(&self) -> CompiledRuleIndex {
        CompiledRuleIndex::compile(&self.rules)
    }

    /// [`Self::evaluate`] through a compiled index: only
    /// candidate rules get a full condition check. The result
    /// is identical to the linear scan (the index returns a
    /// superset of the matching rules, in ruleset order); if
    /// the rules changed since `index` was compiled, the index
    /// is rebuilt first, so a stale index can never narrow
    /// away a rule that would have matched.
    pub fn evaluate_with_index(
        &self,
        request: &RequestContext,
        index: &mut CompiledRuleIndex,
    ) -> Decision {
        index.refresh(&self.rules);
        let candidates = index.candidate_indices(request);
        self.evaluate_among(
            request,
            candidates
                .iter()
                .filter_map(|&i| self.rules.get(i as usize)),
        )
    }

    fn evaluate_among<'a>(
        &self,
        request: &RequestContext,
        rules: impl Iterator<Item = &'a Rule>,
    ) -> Decision {
        if request.allow_all_requests_active && !request.resource_type.is_frame() {
            // Rule id 0: the allowing rule matched an earlier
            // frame request, not this one.
            return Decision::Allow { rule_id: 0 };
        }
        let mut matching: Vec<&Rule> = rules
            .filter(|rule| {
                !(matches!(rule.action, RuleAction::AllowAllRequests)
                    && !request.resource_type.is_frame())
                    && rule.condition.matches(request)
            })
            .collect();
        if matching.is_empty() {
            return Decision::NoMatch;
        }
        matching.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then(b.action.precedence().cmp(&a.action.precedence()))
                .then(a.id.cmp(&b.id))
        });
        let winner = matching[0];
        match &winner.action {
            RuleAction::Block => Decision::Block { rule_id: winner.id },
            RuleAction::Allow => Decision::Allow { rule_id: winner.id },
            RuleAction::AllowAllRequests => Decision::AllowAllRequests { rule_id: winner.id },
            RuleAction::UpgradeScheme => Decision::UpgradeScheme { rule_id: winner.id },
            RuleAction::Redirect(redirect) => Decision::Redirect {
                rule_id: winner.id,
                target: resolve_redirect(redirect, winner, request),
            },
            RuleAction::ModifyHeaders { .. } => {
                let mut rule_ids = Vec::new();
                let mut request_ops = Vec::new();
                let mut response_ops = Vec::new();
                for rule in &matching {
                    if let RuleAction::ModifyHeaders {
                        request: req,
                        response: resp,
                    } = &rule.action
                    {
                        rule_ids.push(rule.id);
                        request_ops.extend(req.iter().cloned());
                        response_ops.extend(resp.iter().cloned());
                    }
                }
                Decision::ModifyHeaders {
                    rule_ids,
                    request: request_ops,
                    response: response_ops,
                }
            }
        }
    }

    /// `(action type, count)` in a stable order, for consent /
    /// summary UI.
    pub fn action_counts(&self) -> Vec<(&'static str, usize)> {
        let mut counts: Vec<(&'static str, usize)> = Vec::new();
        for rule in &self.rules {
            let name = rule.action.type_name();
            match counts.iter_mut().find(|(n, _)| *n == name) {
                Some((_, count)) => *count += 1,
                None => counts.push((name, 1)),
            }
        }
        counts.sort_by(|a, b| a.0.cmp(b.0));
        counts
    }

    /// True when any rule redirects or rewrites headers, which
    /// needs host access beyond the plain
    /// `declarativeNetRequest` permission.
    pub fn needs_host_access(&self) -> bool {
        self.rules.iter().any(|r| r.action.needs_host_access())
    }
}

// ---------------------------------------------------------------- compiled index

/// Shape of a [`CompiledRuleIndex`], for health/summary UI and
/// for tests that pin the narrowing behaviour. Counts are of
/// rules, except `domain_buckets`/`domain_entries` (distinct
/// bucket keys / total bucket memberships) and
/// `automaton_nodes`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuleIndexStats {
    pub rules: usize,
    /// Rules checked on every request (no discriminating
    /// positive constraint, or an index cap was reached).
    pub always_checked: usize,
    /// Rules bucketed by positive `requestDomains`.
    pub domain_indexed: usize,
    /// Rules indexed by a required literal substring.
    pub literal_indexed: usize,
    pub domain_buckets: usize,
    pub domain_entries: usize,
    pub automaton_nodes: usize,
}

#[derive(Clone, Debug, Default)]
struct AutomatonNode {
    next: HashMap<char, u32>,
    fail: u32,
    /// Nearest fail-ancestor (or self) carrying outputs is
    /// reached by walking `out_link`; outputs are not merged
    /// into every node, so suffix-pattern families
    /// (`a`, `aa`, `aaa`, ...) stay linear in total size.
    out_link: Option<u32>,
    outputs: Vec<u32>,
}

/// A compiled candidate index over one rule pool.
///
/// Classification, first applicable wins:
///
/// 1. Positive `requestDomains`: bucketed under each domain.
///    A request looks up its host and every dot-boundary suffix
///    of it, which is exactly the set of domains
///    [`domain_matches`] can accept for that host.
/// 2. A required literal substring of the `urlFilter` (its
///    longest literal token run) or of the `regexFilter` (a
///    conservatively extracted literal run; see
///    [`regex_required_literal`]), indexed in an Aho-Corasick
///    automaton scanned once over the lowercased request URL.
///    Any match of the filter contains that substring (case
///    folding only widens the candidate set), so absence from
///    the scan proves the filter cannot match.
/// 3. Everything else -- no filter, a literal shorter than
///    [`MIN_INDEX_LITERAL_CHARS`], a regex with no provably
///    required literal, or a rule that would exceed an index
///    cap -- is always checked.
///
/// Soundness contract: [`Self::candidate_indices`] returns a
/// superset of the rules whose condition matches, in original
/// pool order. Callers must still run the full condition check
/// on every candidate; the index decides nothing by itself.
///
/// Staleness: the index fingerprints the candidate-relevant
/// fields of every rule at compile time (domain lists, filter
/// sources, case sensitivity). [`Self::refresh`] recompiles
/// when the fingerprint no longer matches, so mutating a
/// public rule pool behind the index's back costs a rebuild,
/// never a wrong candidate set.
#[derive(Clone, Debug, Default)]
pub struct CompiledRuleIndex {
    fingerprint: (u64, u64),
    rule_count: usize,
    always: Vec<u32>,
    domain_buckets: HashMap<String, Vec<u32>>,
    domain_indexed: usize,
    literal_indexed: usize,
    automaton: Vec<AutomatonNode>,
    /// Per-rule generation stamps for candidate dedup, sized
    /// to the pool at compile time.
    seen: Vec<u32>,
    generation: u32,
}

impl CompiledRuleIndex {
    /// Compile an index over `rules` (pool order is the order
    /// candidate indices are returned in).
    pub fn compile(rules: &[Rule]) -> Self {
        let mut index = Self {
            fingerprint: rules_fingerprint(rules),
            rule_count: rules.len(),
            always: Vec::new(),
            domain_buckets: HashMap::new(),
            domain_indexed: 0,
            literal_indexed: 0,
            automaton: vec![AutomatonNode::default()],
            seen: vec![0; rules.len()],
            generation: 0,
        };
        let mut domain_entries = 0usize;
        for (i, rule) in rules.iter().enumerate() {
            let i = i as u32;
            let condition = &rule.condition;
            if !condition.request_domains.is_empty()
                && condition.request_domains.iter().all(|d| !d.is_empty())
                && domain_entries + condition.request_domains.len() <= MAX_INDEX_DOMAIN_ENTRIES
            {
                domain_entries += condition.request_domains.len();
                for domain in &condition.request_domains {
                    // Stored domains are already lowercased by
                    // the parser; lowercasing again keeps a
                    // hand-built pool a superset (the full
                    // check still rejects what it must).
                    index
                        .domain_buckets
                        .entry(domain.to_ascii_lowercase())
                        .or_default()
                        .push(i);
                }
                index.domain_indexed += 1;
                continue;
            }
            if let Some(literal) = required_literal(condition) {
                if index.insert_literal(&literal, i) {
                    index.literal_indexed += 1;
                    continue;
                }
            }
            index.always.push(i);
        }
        index.build_failure_links();
        index
    }

    /// True when this index was compiled over exactly the
    /// candidate-relevant state of `rules`.
    pub fn is_current(&self, rules: &[Rule]) -> bool {
        self.rule_count == rules.len() && self.fingerprint == rules_fingerprint(rules)
    }

    /// Recompile in place when `rules` changed since this
    /// index was built. Returns whether a rebuild happened.
    pub fn refresh(&mut self, rules: &[Rule]) -> bool {
        if self.is_current(rules) {
            return false;
        }
        *self = Self::compile(rules);
        true
    }

    pub fn stats(&self) -> RuleIndexStats {
        RuleIndexStats {
            rules: self.rule_count,
            always_checked: self.always.len(),
            domain_indexed: self.domain_indexed,
            literal_indexed: self.literal_indexed,
            domain_buckets: self.domain_buckets.len(),
            domain_entries: self.domain_buckets.values().map(Vec::len).sum(),
            automaton_nodes: self.automaton.len(),
        }
    }

    /// Candidate rule indices for `request`: a superset of the
    /// matching rules, ascending (original pool order), each
    /// index once. Full condition checks remain the caller's
    /// job.
    pub fn candidate_indices(&mut self, request: &RequestContext) -> Vec<u32> {
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            // Stamp wraparound after 2^32 evaluations on one
            // index: reset rather than alias an old stamp.
            self.seen.iter_mut().for_each(|s| *s = 0);
            self.generation = 1;
        }
        let generation = self.generation;
        // Collect raw hits first (a rule can hit through
        // several buckets / automaton outputs), dedup by
        // generation stamp afterwards.
        let mut hits: Vec<u32> = self.always.clone();
        // Domain buckets: the host and each dot-boundary
        // suffix. A trailing dot is also tried trimmed,
        // because `domain_matches("example.com.", "example.com")`
        // accepts (the "." prefix ends with a dot).
        let host = request.url.host.to_ascii_lowercase();
        let mut keys: Vec<&str> = vec![host.as_str()];
        if let Some(trimmed) = host.strip_suffix('.') {
            if !trimmed.is_empty() {
                keys.push(trimmed);
            }
        }
        for (pos, _) in host.match_indices('.') {
            let suffix = &host[pos + 1..];
            if !suffix.is_empty() {
                keys.push(suffix);
                if let Some(trimmed) = suffix.strip_suffix('.') {
                    if !trimmed.is_empty() {
                        keys.push(trimmed);
                    }
                }
            }
        }
        for key in keys {
            if let Some(bucket) = self.domain_buckets.get(key) {
                hits.extend(bucket.iter().copied());
            }
        }
        // Literal automaton over the same truncated URL text
        // the filter matchers see, lowercased (patterns are
        // stored lowercased; case-sensitive rules simply get a
        // wider candidate set, verified exactly afterwards).
        if self.automaton.len() > 1 {
            // Full lowercase, not ASCII-only: the regex
            // engine's case-insensitive matching folds e.g.
            // the Kelvin sign to `k`, so an ASCII pattern must
            // be findable in the folded text. (urlFilter
            // matching folds ASCII only; folding wider here
            // only widens candidates.)
            let text: Vec<char> = request
                .url
                .display()
                .chars()
                .take(MAX_MATCH_URL_CHARS)
                .flat_map(|c| c.to_lowercase())
                .collect();
            let mut state = 0u32;
            for c in text {
                loop {
                    if let Some(&next) = self.automaton[state as usize].next.get(&c) {
                        state = next;
                        break;
                    }
                    if state == 0 {
                        break;
                    }
                    state = self.automaton[state as usize].fail;
                }
                let mut node = Some(state);
                while let Some(n) = node {
                    hits.extend(self.automaton[n as usize].outputs.iter().copied());
                    node = self.automaton[n as usize].out_link;
                }
            }
        }
        let mut out: Vec<u32> = Vec::with_capacity(hits.len());
        for i in hits {
            if let Some(stamp) = self.seen.get_mut(i as usize) {
                if *stamp != generation {
                    *stamp = generation;
                    out.push(i);
                }
            }
        }
        out.sort_unstable();
        out
    }

    /// Insert one required literal; false (leaving the
    /// automaton usable but the rule unindexed) when the node
    /// cap would be exceeded. A partially inserted pattern is
    /// harmless: its terminal node carries no output for this
    /// rule, so it can only waste nodes, never invent or drop
    /// a candidate.
    fn insert_literal(&mut self, literal: &[char], rule_index: u32) -> bool {
        let mut state = 0u32;
        for &c in literal {
            if let Some(&next) = self.automaton[state as usize].next.get(&c) {
                state = next;
                continue;
            }
            if self.automaton.len() >= MAX_INDEX_AUTOMATON_NODES {
                return false;
            }
            let next = self.automaton.len() as u32;
            self.automaton.push(AutomatonNode::default());
            self.automaton[state as usize].next.insert(c, next);
            state = next;
        }
        self.automaton[state as usize].outputs.push(rule_index);
        true
    }

    fn build_failure_links(&mut self) {
        // Breadth-first: a node's fail link and output link are
        // final before its children are processed.
        let mut queue: std::collections::VecDeque<u32> = std::collections::VecDeque::new();
        let root_children: Vec<u32> = self.automaton[0].next.values().copied().collect();
        for child in root_children {
            self.automaton[child as usize].fail = 0;
            self.automaton[child as usize].out_link = None;
            queue.push_back(child);
        }
        while let Some(state) = queue.pop_front() {
            let transitions: Vec<(char, u32)> = self.automaton[state as usize]
                .next
                .iter()
                .map(|(&c, &n)| (c, n))
                .collect();
            for (c, child) in transitions {
                let mut fail = self.automaton[state as usize].fail;
                loop {
                    if let Some(&next) = self.automaton[fail as usize].next.get(&c) {
                        if next != child {
                            fail = next;
                            break;
                        }
                    }
                    if fail == 0 {
                        break;
                    }
                    fail = self.automaton[fail as usize].fail;
                }
                self.automaton[child as usize].fail = fail;
                self.automaton[child as usize].out_link =
                    if !self.automaton[fail as usize].outputs.is_empty() {
                        Some(fail)
                    } else {
                        self.automaton[fail as usize].out_link
                    };
                queue.push_back(child);
            }
        }
    }
}

/// Two independent 64-bit hashes over the candidate-relevant
/// rule state, in pool order. Anything that can change which
/// bucket a rule lands in -- or whether a bucket hit is a true
/// candidate -- is covered; action/priority/other condition
/// fields are read live during verification and sorting, so
/// they need no fingerprint.
fn rules_fingerprint(rules: &[Rule]) -> (u64, u64) {
    fn mix(hash: &mut u64, bytes: &[u8]) {
        // FNV-1a.
        for &b in bytes {
            *hash ^= b as u64;
            *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        *hash ^= 0xff;
        *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    fn mix2(hash: &mut u64, bytes: &[u8]) {
        // Rotate-multiply (FxHash-style), independent of FNV.
        for &b in bytes {
            *hash = (hash.rotate_left(5) ^ b as u64).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
        *hash = (hash.rotate_left(5) ^ 0xff).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
    let mut h1 = 0xcbf2_9ce4_8422_2325u64;
    let mut h2 = 0x9e37_79b9_7f4a_7c15u64;
    mix(&mut h1, &rules.len().to_le_bytes());
    mix2(&mut h2, &rules.len().to_le_bytes());
    for rule in rules {
        let condition = &rule.condition;
        for domain in &condition.request_domains {
            mix(&mut h1, domain.as_bytes());
            mix2(&mut h2, domain.as_bytes());
        }
        mix(&mut h1, b"|");
        mix2(&mut h2, b"|");
        if let Some(filter) = &condition.url_filter {
            mix(&mut h1, filter.raw.as_bytes());
            mix2(&mut h2, filter.raw.as_bytes());
        }
        mix(&mut h1, b"|");
        mix2(&mut h2, b"|");
        if let Some((source, regex)) = &condition.regex_filter {
            mix(&mut h1, source.as_bytes());
            mix2(&mut h2, source.as_bytes());
            // The compiled pattern itself, in case the tuple's
            // Regex was swapped behind the index.
            mix(&mut h1, regex.source.as_bytes());
            mix2(&mut h2, regex.source.as_bytes());
            let ignore_case = [regex.flags.ignore_case as u8];
            mix(&mut h1, &ignore_case);
            mix2(&mut h2, &ignore_case);
        }
        let case = [condition.case_sensitive as u8];
        mix(&mut h1, &case);
        mix2(&mut h2, &case);
    }
    (h1, h2)
}

/// The required literal substring for a condition, lowercased
/// and windowed to [`MAX_INDEX_LITERAL_CHARS`], or `None` when
/// no run reaches [`MIN_INDEX_LITERAL_CHARS`].
fn required_literal(condition: &RuleCondition) -> Option<Vec<char>> {
    let run: Vec<char> = if let Some(filter) = &condition.url_filter {
        // Longest run of literal tokens; `*`/`^` break runs.
        // Every literal token must appear consecutively in a
        // matching URL, anchors or not.
        let mut best: Vec<char> = Vec::new();
        let mut current: Vec<char> = Vec::new();
        for token in &filter.tokens {
            match token {
                FilterToken::Literal(c) => current.push(c.to_ascii_lowercase()),
                _ => {
                    if current.len() > best.len() {
                        best = std::mem::take(&mut current);
                    } else {
                        current.clear();
                    }
                }
            }
        }
        if current.len() > best.len() {
            best = current;
        }
        best
    } else if let Some((source, _)) = &condition.regex_filter {
        regex_required_literal(source)?
    } else {
        return None;
    };
    // ASCII only: a non-ASCII literal can fold-match ASCII
    // text under the regex i-flag (and vice versa) in ways a
    // bytewise automaton scan would miss. Take the longest
    // ASCII sub-run; urlFilter literals are ASCII by grammar,
    // so this only ever trims regex literals.
    let run: Vec<char> = {
        let mut best: Vec<char> = Vec::new();
        let mut current: Vec<char> = Vec::new();
        for c in run {
            if c.is_ascii() {
                current.push(c);
            } else if current.len() > best.len() {
                best = std::mem::take(&mut current);
            } else {
                current.clear();
            }
        }
        if current.len() > best.len() {
            best = current;
        }
        best
    };
    if run.len() < MIN_INDEX_LITERAL_CHARS {
        return None;
    }
    // Any window of a required run is itself required; the
    // middle window avoids scheme/host prefixes shared by
    // every URL when the run is long.
    let start = (run.len() - MAX_INDEX_LITERAL_CHARS.min(run.len())) / 2;
    Some(run[start..start + MAX_INDEX_LITERAL_CHARS.min(run.len())].to_vec())
}

/// Conservatively extract a literal run that every match of
/// `pattern` must contain, or `None`.
///
/// Only depth-0 literal characters count: anything inside a
/// group or character class, after an escape class (`\d`,
/// `\w`, ...), or on either side of a top-level alternation
/// is not provably required. A literal made optional by a
/// following `?`, `*`, or `{0,...}` quantifier ends the run
/// before it; `+` and `{n,...}` with `n >= 1` keep one
/// occurrence required. Anchors, `.`, and group/class
/// boundaries break runs. When in doubt this returns a
/// shorter run or `None` -- never a literal a match could
/// lack, because that would drop candidates.
fn regex_required_literal(pattern: &str) -> Option<Vec<char>> {
    let chars: Vec<char> = pattern.chars().collect();
    // A top-level alternation means no single branch's literal
    // is required. (Alternation inside a group is handled by
    // the depth rule: group contents never count.)
    let mut depth = 0i32;
    let mut in_class = false;
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' => i += 1,
            '[' if !in_class => in_class = true,
            ']' if in_class => in_class = false,
            '(' if !in_class => depth += 1,
            ')' if !in_class => depth -= 1,
            '|' if !in_class && depth == 0 => return None,
            _ => {}
        }
        i += 1;
    }

    let mut best: Vec<char> = Vec::new();
    let mut current: Vec<char> = Vec::new();
    let flush = |current: &mut Vec<char>, best: &mut Vec<char>| {
        if current.len() > best.len() {
            *best = std::mem::take(current);
        } else {
            current.clear();
        }
    };
    let mut depth = 0i32;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if depth > 0 {
            // Skip group contents wholesale, honouring escapes
            // and classes so a `)` inside either is not read
            // as the group end.
            match c {
                '\\' => i += 1,
                '[' => {
                    i += 1;
                    if i < chars.len() && chars[i] == '^' {
                        i += 1;
                    }
                    if i < chars.len() && chars[i] == ']' {
                        i += 1;
                    }
                    while i < chars.len() && chars[i] != ']' {
                        if chars[i] == '\\' {
                            i += 1;
                        }
                        i += 1;
                    }
                }
                '(' => depth += 1,
                ')' => depth -= 1,
                _ => {}
            }
            i += 1;
            continue;
        }
        // The literal character this atom contributes, if any,
        // and how many pattern chars it spans.
        let (literal, span): (Option<char>, usize) = match c {
            '\\' => match chars.get(i + 1) {
                // Escaped punctuation is that literal character.
                Some(&next) if !next.is_ascii_alphanumeric() => (Some(next), 2),
                // \d \w \s \b \1 ... : not a fixed literal.
                _ => (None, 2),
            },
            '(' => {
                depth += 1;
                (None, 1)
            }
            '[' => {
                // Skip the whole class.
                let mut j = i + 1;
                if j < chars.len() && chars[j] == '^' {
                    j += 1;
                }
                if j < chars.len() && chars[j] == ']' {
                    j += 1;
                }
                while j < chars.len() && chars[j] != ']' {
                    if chars[j] == '\\' {
                        j += 1;
                    }
                    j += 1;
                }
                (None, (j + 1).saturating_sub(i).max(1))
            }
            '.' | '^' | '$' | ')' | '|' => (None, 1),
            // A quantifier with no preceding atom we counted
            // (invalid pattern, refused at parse): break the run.
            '*' | '+' | '?' => (None, 1),
            '{' => (None, 1),
            other => (Some(other), 1),
        };
        let after = i + span;
        match literal {
            Some(ch) => {
                // Optional quantifier on this literal: the
                // character itself is not required, and the
                // run cannot continue across it.
                let optional = match chars.get(after) {
                    Some('?') | Some('*') => true,
                    Some('{') => {
                        // {0,...} optional; {n,...} n>=1 keeps
                        // one occurrence. An unparseable brace
                        // is a literal in some engines -- treat
                        // as optional (conservative).
                        let mut j = after + 1;
                        let mut min: Option<u32> = None;
                        while j < chars.len() && chars[j].is_ascii_digit() {
                            min = Some(
                                min.unwrap_or(0)
                                    .saturating_mul(10)
                                    .saturating_add(chars[j] as u32 - '0' as u32),
                            );
                            j += 1;
                        }
                        min.is_none() || min == Some(0)
                    }
                    _ => false,
                };
                if optional {
                    flush(&mut current, &mut best);
                } else {
                    current.push(ch.to_ascii_lowercase());
                    // A repeat quantifier (`+`, `{n,...}` past
                    // one occurrence) breaks adjacency with
                    // what follows: `ab+c` matches "abbc",
                    // which does not contain "abc". End the
                    // run at the quantified character; the
                    // next literal starts a fresh run.
                    let repeats = match chars.get(after) {
                        Some('+') => true,
                        Some('{') => {
                            let mut j = after + 1;
                            while j < chars.len() && chars[j] != '}' {
                                j += 1;
                            }
                            let body: String =
                                chars[after + 1..j.min(chars.len())].iter().collect();
                            // Exact-one forms keep adjacency.
                            !matches!(body.as_str(), "1" | "1,1")
                        }
                        _ => false,
                    };
                    if repeats {
                        flush(&mut current, &mut best);
                    }
                }
            }
            None => flush(&mut current, &mut best),
        }
        i = after;
        // Consume a quantifier (and its lazy marker) so its
        // characters are never read as literals.
        if i < chars.len() && matches!(chars[i], '?' | '*' | '+') {
            i += 1;
            if i < chars.len() && chars[i] == '?' {
                i += 1;
            }
        } else if i < chars.len() && chars[i] == '{' {
            let mut j = i + 1;
            while j < chars.len() && chars[j] != '}' {
                j += 1;
            }
            if j < chars.len() {
                i = j + 1;
                if i < chars.len() && chars[i] == '?' {
                    i += 1;
                }
            }
        }
    }
    flush(&mut current, &mut best);
    if best.len() < MIN_INDEX_LITERAL_CHARS {
        None
    } else {
        Some(best)
    }
}

pub(crate) fn resolve_redirect(
    redirect: &Redirect,
    rule: &Rule,
    request: &RequestContext,
) -> RedirectTarget {
    match redirect {
        Redirect::Url(url) => RedirectTarget::Url(url.clone()),
        Redirect::ExtensionPath(path) => RedirectTarget::ExtensionPath(path.clone()),
        Redirect::Transform(transform) => {
            RedirectTarget::Transformed(transform.apply(&request.url))
        }
        Redirect::RegexSubstitution(substitution) => {
            let text: String = request
                .url
                .display()
                .chars()
                .take(MAX_MATCH_URL_CHARS)
                .collect();
            let substituted = match &rule.condition.regex_filter {
                Some((_, regex)) => match regex.find_from(&text, 0) {
                    Ok(Some(m)) => apply_substitution(substitution, &text, &m),
                    _ => substitution.clone(),
                },
                // Validation refuses regexSubstitution without a
                // regexFilter, so this is unreachable for a
                // parsed ruleset; stay total anyway.
                None => substitution.clone(),
            };
            RedirectTarget::RegexSubstituted(substituted)
        }
    }
}

fn apply_substitution(template: &str, text: &str, m: &crate::regex::Match) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut iter = template.chars().peekable();
    while let Some(c) = iter.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match iter.next() {
            Some('\\') => out.push('\\'),
            Some(d @ '1'..='9') => {
                let index = d as usize - '1' as usize;
                if let Some(Some((start, end))) = m.groups.get(index) {
                    out.extend(&chars[*start..*end]);
                }
            }
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

// ---------------------------------------------------------------- parsing

#[derive(Clone, Debug, Default)]
pub struct RulesetReport {
    pub ruleset: Ruleset,
    pub diagnostics: Vec<Diagnostic>,
}

impl RulesetReport {
    /// No errors (warnings may still be present). A loader must
    /// refuse a ruleset that is not valid: invalid rules were
    /// dropped from `ruleset`, and running the remainder would
    /// silently understate what the extension asked to block.
    pub fn is_valid(&self) -> bool {
        !self
            .diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error)
    }
    pub fn errors(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
    }
}

struct Diags(Vec<Diagnostic>);

impl Diags {
    fn error(&mut self, path: &str, message: impl Into<String>) {
        self.push(Severity::Error, path, message);
    }
    fn warning(&mut self, path: &str, message: impl Into<String>) {
        self.push(Severity::Warning, path, message);
    }
    fn push(&mut self, severity: Severity, path: &str, message: impl Into<String>) {
        if self.0.len() < MAX_DIAGNOSTICS {
            self.0.push(Diagnostic {
                severity,
                path: path.to_string(),
                message: message.into(),
            });
        } else if self.0.len() == MAX_DIAGNOSTICS {
            self.0.push(Diagnostic {
                severity: Severity::Warning,
                path: "$".into(),
                message: "further diagnostics truncated".into(),
            });
        }
    }
}

/// Headers Chrome allows `append` on for requests (subset
/// allowlist; response append additionally allows the CORS
/// response headers below).
const APPENDABLE_REQUEST_HEADERS: &[&str] = &[
    "accept",
    "accept-encoding",
    "accept-language",
    "access-control-request-headers",
    "cache-control",
    "connection",
    "content-language",
    "content-type",
    "cookie",
    "forwarded",
    "if-match",
    "if-none-match",
    "keep-alive",
    "range",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "user-agent",
    "via",
    "x-forwarded-for",
];
const APPENDABLE_RESPONSE_EXTRA: &[&str] = &[
    "access-control-allow-headers",
    "access-control-allow-methods",
    "access-control-allow-origin",
    "access-control-expose-headers",
    "access-control-max-age",
];

fn json_u32(value: &Json) -> Option<u32> {
    match value {
        // Plain integer notation only: "1e2" and "1.0" are not
        // rule ids Chrome would accept.
        Json::Num(raw) if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) => {
            raw.parse::<u32>().ok()
        }
        _ => None,
    }
}

fn json_i64(value: &Json) -> Option<i64> {
    match value {
        Json::Num(raw) => {
            let digits = raw.strip_prefix('-').unwrap_or(raw);
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                raw.parse::<i64>().ok()
            } else {
                None
            }
        }
        _ => None,
    }
}

fn unknown_keys(diags: &mut Diags, obj: &[(String, Json)], known: &[&str], path: &str, what: &str) {
    for (key, _) in obj {
        if !known.contains(&key.as_str()) {
            diags.warning(
                &format!("{path}.{key}"),
                format!("unknown {what} key \"{key}\" ignored (kept for forward compatibility)"),
            );
        }
    }
}

fn string_list(diags: &mut Diags, value: &Json, path: &str) -> Option<Vec<String>> {
    let items = value.as_arr()?;
    if items.len() > MAX_LIST_ENTRIES {
        diags.error(
            path,
            format!(
                "{} entries, past the cap of {MAX_LIST_ENTRIES}",
                items.len()
            ),
        );
        return None;
    }
    let mut out = Vec::new();
    for (i, item) in items.iter().enumerate() {
        match item.as_str() {
            Some(s) => out.push(s.to_string()),
            None => diags.error(
                &format!("{path}[{i}]"),
                format!("must be a string, got {}", item.kind()),
            ),
        }
    }
    Some(out)
}

fn valid_domain(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("domain must not be empty".into());
    }
    if !raw.is_ascii() {
        return Err("domain must be ASCII (punycode for internationalized names)".into());
    }
    let domain = raw.to_ascii_lowercase();
    if domain.starts_with('.') || domain.ends_with('.') {
        return Err("domain must not start or end with '.'".into());
    }
    if domain.contains(|c| matches!(c, '/' | ':' | '*' | ' ' | '_')) {
        return Err("domain must be a bare host name (no scheme, port, path, or wildcard)".into());
    }
    for label in domain.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!("invalid domain label \"{label}\""));
        }
    }
    if domain.len() > 253 {
        return Err("domain past 253 chars".into());
    }
    Ok(domain)
}

fn domain_list(diags: &mut Diags, value: &Json, path: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(items) = string_list(diags, value, path) {
        for (i, item) in items.iter().enumerate() {
            match valid_domain(item) {
                Ok(domain) => out.push(domain),
                Err(e) => diags.error(&format!("{path}[{i}]"), e),
            }
        }
    } else {
        diags.error(path, format!("must be an array, got {}", value.kind()));
    }
    out
}

fn resource_type_list(diags: &mut Diags, value: &Json, path: &str) -> Vec<ResourceType> {
    let mut out = Vec::new();
    if let Some(items) = string_list(diags, value, path) {
        for (i, item) in items.iter().enumerate() {
            match ResourceType::from_name(item) {
                Some(rt) => {
                    if !out.contains(&rt) {
                        out.push(rt);
                    }
                }
                None => diags.error(
                    &format!("{path}[{i}]"),
                    format!("unknown resource type \"{item}\""),
                ),
            }
        }
    } else {
        diags.error(path, format!("must be an array, got {}", value.kind()));
    }
    out
}

fn method_list(diags: &mut Diags, value: &Json, path: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(items) = string_list(diags, value, path) {
        for (i, item) in items.iter().enumerate() {
            let method = item.to_ascii_uppercase();
            if method.is_empty()
                || !method
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            {
                diags.error(
                    &format!("{path}[{i}]"),
                    format!("invalid HTTP method \"{item}\""),
                );
            } else if !out.contains(&method) {
                out.push(method);
            }
        }
    } else {
        diags.error(path, format!("must be an array, got {}", value.kind()));
    }
    out
}

fn tab_id_list(diags: &mut Diags, value: &Json, path: &str) -> Vec<i64> {
    let mut out = Vec::new();
    match value.as_arr() {
        Some(items) => {
            if items.len() > MAX_LIST_ENTRIES {
                diags.error(path, format!("past the cap of {MAX_LIST_ENTRIES} tab ids"));
                return out;
            }
            for (i, item) in items.iter().enumerate() {
                match json_i64(item) {
                    Some(id) if id >= -1 => out.push(id),
                    _ => diags.error(
                        &format!("{path}[{i}]"),
                        "tab id must be an integer >= -1 (-1 is \"no tab\")",
                    ),
                }
            }
        }
        None => diags.error(path, format!("must be an array, got {}", value.kind())),
    }
    out
}

/// RE2 (Chrome's regexFilter engine) has no backreferences or
/// lookaround; the browser's own engine supports both, so they
/// are refused by name instead of being silently accepted here
/// and rejected by Chrome.
fn re2_incompatible(pattern: &str) -> Option<&'static str> {
    let bytes = pattern.as_bytes();
    let mut i = 0;
    let mut in_class = false;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                if let Some(next) = bytes.get(i + 1) {
                    if !in_class && (b'1'..=b'9').contains(next) {
                        return Some("backreferences are not supported by RE2");
                    }
                    if !in_class && *next == b'k' {
                        return Some("named backreferences are not supported by RE2");
                    }
                }
                i += 2;
                continue;
            }
            b'[' => in_class = true,
            b']' => in_class = false,
            b'(' if !in_class => {
                let rest = &pattern[i..];
                if rest.starts_with("(?=") || rest.starts_with("(?!") {
                    return Some("lookahead is not supported by RE2");
                }
                if rest.starts_with("(?<=") || rest.starts_with("(?<!") {
                    return Some("lookbehind is not supported by RE2");
                }
                if rest.starts_with("(?>") {
                    return Some("atomic groups are not supported by RE2");
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn parse_condition(diags: &mut Diags, value: &Json, path: &str) -> Option<RuleCondition> {
    let obj = value.as_obj()?;
    unknown_keys(
        diags,
        obj,
        &[
            "urlFilter",
            "regexFilter",
            "isUrlFilterCaseSensitive",
            "resourceTypes",
            "excludedResourceTypes",
            "requestDomains",
            "excludedRequestDomains",
            "initiatorDomains",
            "excludedInitiatorDomains",
            "domains",
            "excludedDomains",
            "domainType",
            "requestMethods",
            "excludedRequestMethods",
            "tabIds",
            "excludedTabIds",
        ],
        path,
        "condition",
    );
    let mut condition = RuleCondition::default();
    let mut ok = true;
    if let Some(v) = value.get("isUrlFilterCaseSensitive") {
        match v.as_bool() {
            Some(b) => condition.case_sensitive = b,
            None => {
                diags.error(
                    &format!("{path}.isUrlFilterCaseSensitive"),
                    "must be a boolean",
                );
                ok = false;
            }
        }
    }
    if value.get("urlFilter").is_some() && value.get("regexFilter").is_some() {
        diags.error(
            path,
            "urlFilter and regexFilter are mutually exclusive in one condition",
        );
        ok = false;
    }
    if let Some(v) = value.get("urlFilter") {
        match v.as_str() {
            Some(raw) => match parse_url_filter(raw) {
                Ok(filter) => condition.url_filter = Some(filter),
                Err(e) => {
                    diags.error(&format!("{path}.urlFilter"), e);
                    ok = false;
                }
            },
            None => {
                diags.error(&format!("{path}.urlFilter"), "must be a string");
                ok = false;
            }
        }
    }
    if let Some(v) = value.get("regexFilter") {
        match v.as_str() {
            Some(raw) => {
                if raw.chars().count() > MAX_FILTER_CHARS {
                    diags.error(
                        &format!("{path}.regexFilter"),
                        format!("past the {MAX_FILTER_CHARS}-char subset cap"),
                    );
                    ok = false;
                } else if let Some(why) = re2_incompatible(raw) {
                    diags.error(&format!("{path}.regexFilter"), why);
                    ok = false;
                } else {
                    let flags = if condition.case_sensitive { "" } else { "i" };
                    match Regex::compile(raw, flags) {
                        Ok(regex) => condition.regex_filter = Some((raw.to_string(), regex)),
                        Err(e) => {
                            diags.error(
                                &format!("{path}.regexFilter"),
                                format!("does not compile: {e}"),
                            );
                            ok = false;
                        }
                    }
                }
            }
            None => {
                diags.error(&format!("{path}.regexFilter"), "must be a string");
                ok = false;
            }
        }
    }
    if condition.url_filter.is_none()
        && condition.regex_filter.is_none()
        && value.get("isUrlFilterCaseSensitive").is_some()
    {
        diags.warning(
            &format!("{path}.isUrlFilterCaseSensitive"),
            "case sensitivity has no filter to apply to",
        );
    }
    if let Some(v) = value.get("resourceTypes") {
        let types = resource_type_list(diags, v, &format!("{path}.resourceTypes"));
        if types.is_empty() {
            diags.error(
                &format!("{path}.resourceTypes"),
                "must not be empty (omit it for Chrome's default: all except main_frame)",
            );
            ok = false;
        }
        condition.resource_types = Some(types);
    }
    if let Some(v) = value.get("excludedResourceTypes") {
        condition.excluded_resource_types =
            resource_type_list(diags, v, &format!("{path}.excludedResourceTypes"));
    }
    if let Some(v) = value.get("requestDomains") {
        condition.request_domains = domain_list(diags, v, &format!("{path}.requestDomains"));
    }
    if let Some(v) = value.get("excludedRequestDomains") {
        condition.excluded_request_domains =
            domain_list(diags, v, &format!("{path}.excludedRequestDomains"));
    }
    // Legacy `domains`/`excludedDomains` are the pre-rename
    // initiator-domain lists; Chrome still accepts them.
    for (key, target) in [
        ("initiatorDomains", 0),
        ("domains", 0),
        ("excludedInitiatorDomains", 1),
        ("excludedDomains", 1),
    ] {
        if let Some(v) = value.get(key) {
            if key == "domains" || key == "excludedDomains" {
                diags.warning(
                    &format!("{path}.{key}"),
                    "legacy name; use initiatorDomains/excludedInitiatorDomains",
                );
            }
            let domains = domain_list(diags, v, &format!("{path}.{key}"));
            if target == 0 {
                condition.initiator_domains.extend(domains);
            } else {
                condition.excluded_initiator_domains.extend(domains);
            }
        }
    }
    if let Some(v) = value.get("domainType") {
        match v.as_str() {
            Some("firstParty") => condition.domain_type = Some(DomainType::FirstParty),
            Some("thirdParty") => condition.domain_type = Some(DomainType::ThirdParty),
            _ => {
                diags.error(
                    &format!("{path}.domainType"),
                    "must be \"firstParty\" or \"thirdParty\"",
                );
                ok = false;
            }
        }
    }
    if let Some(v) = value.get("requestMethods") {
        condition.request_methods = method_list(diags, v, &format!("{path}.requestMethods"));
    }
    if let Some(v) = value.get("excludedRequestMethods") {
        condition.excluded_request_methods =
            method_list(diags, v, &format!("{path}.excludedRequestMethods"));
    }
    if let Some(v) = value.get("tabIds") {
        condition.tab_ids = tab_id_list(diags, v, &format!("{path}.tabIds"));
    }
    if let Some(v) = value.get("excludedTabIds") {
        condition.excluded_tab_ids = tab_id_list(diags, v, &format!("{path}.excludedTabIds"));
    }
    if ok {
        Some(condition)
    } else {
        None
    }
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn parse_header_ops(
    diags: &mut Diags,
    value: &Json,
    path: &str,
    response: bool,
) -> Option<Vec<HeaderOp>> {
    let items = value.as_arr()?;
    if items.len() > MAX_HEADER_OPS {
        diags.error(
            path,
            format!("past the cap of {MAX_HEADER_OPS} header operations"),
        );
        return None;
    }
    let mut out = Vec::new();
    let mut ok = true;
    for (i, item) in items.iter().enumerate() {
        let item_path = format!("{path}[{i}]");
        let Some(obj) = item.as_obj() else {
            diags.error(&item_path, "header operation must be an object");
            ok = false;
            continue;
        };
        unknown_keys(
            diags,
            obj,
            &["header", "operation", "value"],
            &item_path,
            "header operation",
        );
        let header = match item.get("header").and_then(Json::as_str) {
            Some(name) if valid_header_name(name) => name.to_ascii_lowercase(),
            _ => {
                diags.error(
                    &format!("{item_path}.header"),
                    "must be a valid HTTP header name",
                );
                ok = false;
                continue;
            }
        };
        let operation = match item.get("operation").and_then(Json::as_str) {
            Some("append") => HeaderOperation::Append,
            Some("set") => HeaderOperation::Set,
            Some("remove") => HeaderOperation::Remove,
            _ => {
                diags.error(
                    &format!("{item_path}.operation"),
                    "must be \"append\", \"set\", or \"remove\"",
                );
                ok = false;
                continue;
            }
        };
        let value = item.get("value").and_then(Json::as_str).map(str::to_string);
        match operation {
            HeaderOperation::Remove => {
                if value.is_some() {
                    diags.error(
                        &format!("{item_path}.value"),
                        "\"remove\" must not carry a value",
                    );
                    ok = false;
                    continue;
                }
            }
            HeaderOperation::Append | HeaderOperation::Set => {
                let Some(v) = &value else {
                    diags.error(
                        &format!("{item_path}.value"),
                        "\"append\"/\"set\" require a value",
                    );
                    ok = false;
                    continue;
                };
                if v.chars().any(|c| c.is_ascii_control()) {
                    diags.error(
                        &format!("{item_path}.value"),
                        "header value contains a control character (header injection)",
                    );
                    ok = false;
                    continue;
                }
                if operation == HeaderOperation::Append
                    && !APPENDABLE_REQUEST_HEADERS.contains(&header.as_str())
                    && !(response && APPENDABLE_RESPONSE_EXTRA.contains(&header.as_str()))
                {
                    diags.error(
                        &format!("{item_path}.header"),
                        format!(
                            "\"append\" is only allowed for an allowlist of headers; \"{header}\" is not on it (use \"set\")"
                        ),
                    );
                    ok = false;
                    continue;
                }
            }
        }
        out.push(HeaderOp {
            header,
            operation,
            value,
        });
    }
    if ok {
        Some(out)
    } else {
        None
    }
}

fn parse_transform(diags: &mut Diags, value: &Json, path: &str) -> Option<UrlTransform> {
    let obj = value.as_obj()?;
    unknown_keys(
        diags,
        obj,
        &[
            "scheme",
            "host",
            "port",
            "path",
            "query",
            "queryTransform",
            "fragment",
        ],
        path,
        "transform",
    );
    let mut transform = UrlTransform::default();
    let mut ok = true;
    let text_field = |diags: &mut Diags, ok: &mut bool, key: &str| -> Option<String> {
        match value.get(key) {
            None => None,
            Some(v) => match v.as_str() {
                Some(s) => Some(s.to_string()),
                None => {
                    diags.error(&format!("{path}.{key}"), "must be a string");
                    *ok = false;
                    None
                }
            },
        }
    };
    transform.scheme = text_field(diags, &mut ok, "scheme");
    if let Some(scheme) = &transform.scheme {
        if !matches!(scheme.as_str(), "http" | "https" | "ws" | "wss" | "ftp") {
            diags.error(
                &format!("{path}.scheme"),
                format!(
                    "unsupported transform scheme \"{scheme}\" (subset: http/https/ws/wss/ftp)"
                ),
            );
            ok = false;
        }
    }
    transform.host = text_field(diags, &mut ok, "host");
    if let Some(host) = &transform.host {
        if let Err(e) = valid_domain(host) {
            diags.error(&format!("{path}.host"), e);
            ok = false;
        }
    }
    transform.port = text_field(diags, &mut ok, "port");
    if let Some(port) = &transform.port {
        if !port.is_empty()
            && !(port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u32>().is_ok_and(|p| p <= 65535))
        {
            diags.error(
                &format!("{path}.port"),
                "must be an empty string (clear) or a port number as a string",
            );
            ok = false;
        }
    }
    transform.path = text_field(diags, &mut ok, "path");
    if let Some(path_value) = &transform.path {
        if !path_value.starts_with('/') {
            diags.error(
                &format!("{path}.path"),
                "transform path must start with '/'",
            );
            ok = false;
        }
    }
    transform.query = text_field(diags, &mut ok, "query");
    transform.fragment = text_field(diags, &mut ok, "fragment");
    if transform.query.is_some() && value.get("queryTransform").is_some() {
        diags.error(
            path,
            "\"query\" and \"queryTransform\" are mutually exclusive",
        );
        ok = false;
    }
    if let Some(qt) = value.get("queryTransform") {
        let qt_path = format!("{path}.queryTransform");
        let mut parsed = QueryTransform::default();
        if let Some(obj) = qt.as_obj() {
            unknown_keys(
                diags,
                obj,
                &["addOrReplaceParams", "removeParams"],
                &qt_path,
                "queryTransform",
            );
        }
        if let Some(params) = qt.get("addOrReplaceParams") {
            match params.as_arr() {
                Some(items) if items.len() <= MAX_LIST_ENTRIES => {
                    for (i, item) in items.iter().enumerate() {
                        let key = item.get("key").and_then(Json::as_str);
                        let val = item.get("value").and_then(Json::as_str);
                        let replace_only = item
                            .get("replaceOnly")
                            .and_then(Json::as_bool)
                            .unwrap_or(false);
                        match (key, val) {
                            (Some(k), Some(v)) if !k.is_empty() => {
                                parsed.add_or_replace.push((
                                    k.to_string(),
                                    v.to_string(),
                                    replace_only,
                                ));
                            }
                            _ => {
                                diags.error(
                                    &format!("{qt_path}.addOrReplaceParams[{i}]"),
                                    "needs string \"key\" and \"value\"",
                                );
                                ok = false;
                            }
                        }
                    }
                }
                _ => {
                    diags.error(
                        &format!("{qt_path}.addOrReplaceParams"),
                        "must be an array within the list cap",
                    );
                    ok = false;
                }
            }
        }
        if let Some(params) = qt.get("removeParams") {
            match string_list(diags, params, &format!("{qt_path}.removeParams")) {
                Some(list) => parsed.remove = list,
                None => ok = false,
            }
        }
        transform.query_transform = Some(parsed);
    }
    if ok {
        Some(transform)
    } else {
        None
    }
}

fn parse_redirect(diags: &mut Diags, value: &Json, path: &str) -> Option<Redirect> {
    let obj = value.as_obj()?;
    unknown_keys(
        diags,
        obj,
        &["url", "extensionPath", "transform", "regexSubstitution"],
        path,
        "redirect",
    );
    let present: Vec<&str> = ["url", "extensionPath", "transform", "regexSubstitution"]
        .into_iter()
        .filter(|key| value.get(key).is_some())
        .collect();
    if present.len() != 1 {
        diags.error(
            path,
            "redirect needs exactly one of url/extensionPath/transform/regexSubstitution",
        );
        return None;
    }
    match present[0] {
        "url" => {
            let url = value.get("url").and_then(Json::as_str)?;
            match parse_absolute(url) {
                Some(parsed)
                    if matches!(
                        parsed.scheme.as_str(),
                        "http" | "https" | "ws" | "wss" | "ftp"
                    ) =>
                {
                    Some(Redirect::Url(url.to_string()))
                }
                _ => {
                    diags.error(
                        &format!("{path}.url"),
                        "must be an absolute http/https/ws/wss/ftp URL (script/data URLs refused)",
                    );
                    None
                }
            }
        }
        "extensionPath" => {
            let raw = value.get("extensionPath").and_then(Json::as_str)?;
            let escapes = raw
                .split('/')
                .any(|part| part == ".." || part.contains('\\'));
            if !raw.starts_with('/') || escapes || raw.chars().any(|c| c.is_ascii_control()) {
                diags.error(
                    &format!("{path}.extensionPath"),
                    "must start with '/' and stay inside the extension package",
                );
                None
            } else {
                Some(Redirect::ExtensionPath(raw.to_string()))
            }
        }
        "transform" => {
            parse_transform(diags, value.get("transform")?, &format!("{path}.transform"))
                .map(Redirect::Transform)
        }
        _ => {
            let raw = value.get("regexSubstitution").and_then(Json::as_str)?;
            // Validate group references are \1..\9 or \\ only.
            let mut chars = raw.chars();
            let mut valid = true;
            while let Some(c) = chars.next() {
                if c == '\\' {
                    match chars.next() {
                        Some('\\') | Some('1'..='9') => {}
                        _ => valid = false,
                    }
                }
            }
            if !valid {
                diags.error(
                    &format!("{path}.regexSubstitution"),
                    "only \\1..\\9 group references and \\\\ are allowed",
                );
                None
            } else {
                Some(Redirect::RegexSubstitution(raw.to_string()))
            }
        }
    }
}

fn parse_action(
    diags: &mut Diags,
    value: &Json,
    path: &str,
    condition: &RuleCondition,
) -> Option<RuleAction> {
    let obj = value.as_obj()?;
    unknown_keys(
        diags,
        obj,
        &["type", "redirect", "requestHeaders", "responseHeaders"],
        path,
        "action",
    );
    let kind = value.get("type").and_then(Json::as_str);
    match kind {
        Some("block") => Some(RuleAction::Block),
        Some("allow") => Some(RuleAction::Allow),
        Some("allowAllRequests") => {
            if let Some(types) = &condition.resource_types {
                if types.iter().any(|t| !t.is_frame()) {
                    diags.error(
                        path,
                        "allowAllRequests only applies to main_frame/sub_frame resource types",
                    );
                    return None;
                }
            }
            Some(RuleAction::AllowAllRequests)
        }
        Some("upgradeScheme") => Some(RuleAction::UpgradeScheme),
        Some("redirect") => {
            let redirect = value.get("redirect")?;
            let parsed = parse_redirect(diags, redirect, &format!("{path}.redirect"))?;
            if matches!(parsed, Redirect::RegexSubstitution(_)) && condition.regex_filter.is_none()
            {
                diags.error(path, "regexSubstitution requires a regexFilter condition");
                return None;
            }
            Some(RuleAction::Redirect(parsed))
        }
        Some("modifyHeaders") => {
            let request = match value.get("requestHeaders") {
                Some(v) => parse_header_ops(diags, v, &format!("{path}.requestHeaders"), false)?,
                None => Vec::new(),
            };
            let response = match value.get("responseHeaders") {
                Some(v) => parse_header_ops(diags, v, &format!("{path}.responseHeaders"), true)?,
                None => Vec::new(),
            };
            if request.is_empty() && response.is_empty() {
                diags.error(
                    path,
                    "modifyHeaders needs requestHeaders and/or responseHeaders",
                );
                return None;
            }
            Some(RuleAction::ModifyHeaders { request, response })
        }
        Some(other) => {
            diags.error(
                &format!("{path}.type"),
                format!("unknown action type \"{other}\""),
            );
            None
        }
        None => {
            diags.error(&format!("{path}.type"), "action type must be a string");
            None
        }
    }
}

/// Parse and validate one static ruleset file (a JSON array of
/// rules). Never panics on hostile input; every problem is a
/// diagnostic and the offending rule is dropped.
pub fn parse_ruleset(input: &str) -> RulesetReport {
    let mut diags = Diags(Vec::new());
    let mut report = RulesetReport::default();
    if input.len() > MAX_RULESET_BYTES {
        diags.error(
            "$",
            format!(
                "ruleset is {} bytes, past the {MAX_RULESET_BYTES}-byte cap",
                input.len()
            ),
        );
        report.diagnostics = diags.0;
        return report;
    }
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let (root, json_diags) = match parse_json_capped(input, MAX_RULESET_JSON_NODES) {
        Ok(pair) => pair,
        Err(e) => {
            diags.error("$", format!("invalid JSON: {e}"));
            report.diagnostics = diags.0;
            return report;
        }
    };
    for diag in json_diags {
        diags.push(diag.severity, &diag.path, diag.message);
    }
    let Some(items) = root.as_arr() else {
        diags.error(
            "$",
            format!("ruleset must be a JSON array of rules, got {}", root.kind()),
        );
        report.diagnostics = diags.0;
        return report;
    };
    if items.len() > MAX_RULES {
        diags.error(
            "$",
            format!(
                "{} rules, past Chrome's guaranteed static limit of {MAX_RULES}",
                items.len()
            ),
        );
    }
    let mut seen_ids: Vec<u32> = Vec::new();
    for (index, item) in items.iter().take(MAX_RULES).enumerate() {
        let path = format!("$[{index}]");
        let Some(obj) = item.as_obj() else {
            diags.error(
                &path,
                format!("rule must be an object, got {}", item.kind()),
            );
            continue;
        };
        unknown_keys(
            &mut diags,
            obj,
            &["id", "priority", "action", "condition"],
            &path,
            "rule",
        );
        let id = match item.get("id").and_then(json_u32) {
            Some(id) if id >= 1 => id,
            _ => {
                diags.error(&format!("{path}.id"), "rule id must be a positive integer");
                continue;
            }
        };
        if seen_ids.contains(&id) {
            diags.error(
                &format!("{path}.id"),
                format!("duplicate rule id {id} in this ruleset"),
            );
            continue;
        }
        seen_ids.push(id);
        let priority = match item.get("priority") {
            None => 1,
            Some(v) => match json_u32(v) {
                Some(p) if p >= 1 => p,
                _ => {
                    diags.error(
                        &format!("{path}.priority"),
                        "priority must be a positive integer",
                    );
                    continue;
                }
            },
        };
        let Some(condition_value) = item.get("condition") else {
            diags.error(
                &format!("{path}.condition"),
                "rule needs a condition object",
            );
            continue;
        };
        let Some(condition) =
            parse_condition(&mut diags, condition_value, &format!("{path}.condition"))
        else {
            if condition_value.as_obj().is_none() {
                diags.error(
                    &format!("{path}.condition"),
                    format!("must be an object, got {}", condition_value.kind()),
                );
            }
            continue;
        };
        let Some(action_value) = item.get("action") else {
            diags.error(&format!("{path}.action"), "rule needs an action object");
            continue;
        };
        let Some(action) = parse_action(
            &mut diags,
            action_value,
            &format!("{path}.action"),
            &condition,
        ) else {
            if action_value.as_obj().is_none() {
                diags.error(
                    &format!("{path}.action"),
                    format!("must be an object, got {}", action_value.kind()),
                );
            }
            continue;
        };
        report.ruleset.rules.push(Rule {
            id,
            priority,
            action,
            condition,
        });
    }
    report.diagnostics = diags.0;
    report
}

/// Parse a ruleset from raw bytes: UTF-8 is required.
pub fn parse_ruleset_bytes(bytes: &[u8]) -> RulesetReport {
    match std::str::from_utf8(bytes) {
        Ok(text) => parse_ruleset(text),
        Err(_) => {
            let mut report = RulesetReport::default();
            report.diagnostics.push(Diagnostic {
                severity: Severity::Error,
                path: "$".into(),
                message: "ruleset is not valid UTF-8".into(),
            });
            report
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(url: &str, resource_type: ResourceType) -> RequestContext {
        RequestContext {
            url: parse_absolute(url).expect("test url"),
            initiator_host: None,
            resource_type,
            method: "GET".into(),
            tab_id: Some(1),
            allow_all_requests_active: false,
        }
    }

    fn ruleset(json: &str) -> Ruleset {
        let report = parse_ruleset(json);
        assert!(report.is_valid(), "diagnostics: {:?}", report.diagnostics);
        report.ruleset
    }

    #[test]
    fn url_filter_anchors_and_separator() {
        let domain = parse_url_filter("||example.com^").unwrap();
        let url = |u: &str| parse_absolute(u).unwrap();
        assert!(domain.matches(&url("https://example.com/"), false));
        assert!(domain.matches(&url("https://www.example.com/ads"), false));
        assert!(domain.matches(&url("https://example.com"), false));
        assert!(!domain.matches(&url("https://notexample.com/"), false));
        assert!(!domain.matches(&url("https://example.com.evil.com/"), false));
        assert!(!domain.matches(&url("https://evil.com/example.com/"), false));

        let start = parse_url_filter("|https://example.com/").unwrap();
        assert!(start.matches(&url("https://example.com/x"), false));
        assert!(!start.matches(&url("http://example.com/x"), false));

        let end = parse_url_filter(".swf|").unwrap();
        assert!(end.matches(&url("https://a.com/b.swf"), false));
        assert!(!end.matches(&url("https://a.com/b.swf?x=1"), false));

        let sep = parse_url_filter("example.com^ads").unwrap();
        assert!(sep.matches(&url("https://example.com/ads"), false));
        assert!(!sep.matches(&url("https://example.com-ads"), false));
        assert!(!sep.matches(&url("https://example.com.ads"), false));

        // Case-insensitive by default, sensitive on request.
        let case = parse_url_filter("||EXAMPLE.com/Ads").unwrap();
        assert!(case.matches(&url("https://example.com/ads"), false));
        assert!(!case.matches(&url("https://example.com/ads"), true));
    }

    #[test]
    fn url_filter_rejects_bad_grammar() {
        for bad in ["", "||", "|", "a|b", "||a||b", "exämple.com", "a\tb"] {
            assert!(parse_url_filter(bad).is_err(), "{bad:?} should fail");
        }
    }

    #[test]
    fn default_resource_types_exclude_main_frame() {
        let set = ruleset(
            r#"[{"id":1,"action":{"type":"block"},"condition":{"urlFilter":"||ads.example^"}}]"#,
        );
        assert_eq!(
            set.evaluate(&request("https://ads.example/banner", ResourceType::Image)),
            Decision::Block { rule_id: 1 }
        );
        assert_eq!(
            set.evaluate(&request("https://ads.example/", ResourceType::MainFrame)),
            Decision::NoMatch
        );
    }

    #[test]
    fn priority_and_action_precedence() {
        // Same priority: allow beats block.
        let set = ruleset(
            r#"[
              {"id":1,"action":{"type":"block"},"condition":{"urlFilter":"||example.com^"}},
              {"id":2,"action":{"type":"allow"},"condition":{"urlFilter":"||example.com/ok"}}
            ]"#,
        );
        assert_eq!(
            set.evaluate(&request("https://example.com/ok", ResourceType::Script)),
            Decision::Allow { rule_id: 2 }
        );
        // Higher priority block beats lower priority allow.
        let set = ruleset(
            r#"[
              {"id":1,"priority":2,"action":{"type":"block"},"condition":{"urlFilter":"||example.com^"}},
              {"id":2,"action":{"type":"allow"},"condition":{"urlFilter":"||example.com/ok"}}
            ]"#,
        );
        assert_eq!(
            set.evaluate(&request("https://example.com/ok", ResourceType::Script)),
            Decision::Block { rule_id: 1 }
        );
        // block > upgradeScheme > redirect > modifyHeaders.
        let set = ruleset(
            r#"[
              {"id":1,"action":{"type":"upgradeScheme"},"condition":{"urlFilter":"||example.com^"}},
              {"id":2,"action":{"type":"redirect","redirect":{"url":"https://other.example/"}},"condition":{"urlFilter":"||example.com^"}}
            ]"#,
        );
        assert_eq!(
            set.evaluate(&request("http://example.com/", ResourceType::Script)),
            Decision::UpgradeScheme { rule_id: 1 }
        );
    }

    #[test]
    fn allow_all_requests_frame_only_and_state() {
        let set = ruleset(
            r#"[{"id":7,"action":{"type":"allowAllRequests"},
                 "condition":{"urlFilter":"||example.com^","resourceTypes":["main_frame"]}}]"#,
        );
        assert_eq!(
            set.evaluate(&request("https://example.com/", ResourceType::MainFrame)),
            Decision::AllowAllRequests { rule_id: 7 }
        );
        let mut sub = request("https://ads.example/x", ResourceType::Image);
        sub.allow_all_requests_active = true;
        assert_eq!(set.evaluate(&sub), Decision::Allow { rule_id: 0 });
        // allowAllRequests naming a subresource type is invalid.
        let report = parse_ruleset(
            r#"[{"id":1,"action":{"type":"allowAllRequests"},
                 "condition":{"resourceTypes":["image"]}}]"#,
        );
        assert!(!report.is_valid());
    }

    #[test]
    fn domain_and_initiator_conditions() {
        let set = ruleset(
            r#"[{"id":1,"action":{"type":"block"},
                 "condition":{"requestDomains":["tracker.example"],
                              "excludedInitiatorDomains":["example.com"],
                              "domainType":"thirdParty"}}]"#,
        );
        let mut req = request("https://cdn.tracker.example/pixel", ResourceType::Image);
        req.initiator_host = Some("news.site".into());
        assert_eq!(set.evaluate(&req), Decision::Block { rule_id: 1 });
        req.initiator_host = Some("www.example.com".into());
        assert_eq!(set.evaluate(&req), Decision::NoMatch);
        // First-party: initiator shares the registrable domain.
        req.initiator_host = Some("tracker.example".into());
        assert_eq!(set.evaluate(&req), Decision::NoMatch);
        // Dot boundary: lookalike domain does not match.
        let mut lookalike = request("https://nottracker.example/pixel", ResourceType::Image);
        lookalike.initiator_host = Some("news.site".into());
        assert_eq!(set.evaluate(&lookalike), Decision::NoMatch);
    }

    #[test]
    fn methods_tabs_and_resource_exclusions() {
        let set = ruleset(
            r#"[{"id":1,"action":{"type":"block"},
                 "condition":{"requestMethods":["post"],
                              "excludedResourceTypes":["ping"],
                              "tabIds":[3,-1]}}]"#,
        );
        let mut req = request("https://example.com/submit", ResourceType::XmlHttpRequest);
        req.method = "POST".into();
        req.tab_id = Some(3);
        assert_eq!(set.evaluate(&req), Decision::Block { rule_id: 1 });
        req.method = "GET".into();
        assert_eq!(set.evaluate(&req), Decision::NoMatch);
        req.method = "POST".into();
        req.tab_id = Some(4);
        assert_eq!(set.evaluate(&req), Decision::NoMatch);
        req.tab_id = None; // -1
        assert_eq!(set.evaluate(&req), Decision::Block { rule_id: 1 });
    }

    #[test]
    fn redirect_transform_and_regex_substitution() {
        let set = ruleset(
            r#"[{"id":1,"action":{"type":"redirect","redirect":{"transform":{
                    "scheme":"https","host":"cdn.example","port":"",
                    "queryTransform":{"removeParams":["utm_source"],
                                      "addOrReplaceParams":[{"key":"v","value":"2"}]},
                    "fragment":""}}},
                 "condition":{"urlFilter":"||example.com^"}}]"#,
        );
        let decision = set.evaluate(&request(
            "http://example.com:8080/a?utm_source=x&keep=1#frag",
            ResourceType::Image,
        ));
        match decision {
            Decision::Redirect {
                target: RedirectTarget::Transformed(url),
                ..
            } => {
                assert_eq!(url.display(), "https://cdn.example/a?keep=1&v=2");
            }
            other => panic!("expected transform redirect, got {other:?}"),
        }

        let set = ruleset(
            r#"[{"id":1,"action":{"type":"redirect","redirect":{
                    "regexSubstitution":"https://cdn.example/\\1"}},
                 "condition":{"regexFilter":"^https://example\\.com/(.*)$"}}]"#,
        );
        let decision = set.evaluate(&request(
            "https://example.com/img/logo.png",
            ResourceType::Image,
        ));
        assert_eq!(
            decision,
            Decision::Redirect {
                rule_id: 1,
                target: RedirectTarget::RegexSubstituted("https://cdn.example/img/logo.png".into()),
            }
        );
        assert!(set.needs_host_access());
    }

    #[test]
    fn modify_headers_merge_and_validation() {
        let set = ruleset(
            r#"[
              {"id":1,"priority":2,"action":{"type":"modifyHeaders",
                 "requestHeaders":[{"header":"X-Test","operation":"set","value":"a"}]},
               "condition":{"urlFilter":"||example.com^"}},
              {"id":2,"action":{"type":"modifyHeaders",
                 "responseHeaders":[{"header":"cache-control","operation":"append","value":"no-store"}]},
               "condition":{"urlFilter":"||example.com^"}}
            ]"#,
        );
        match set.evaluate(&request("https://example.com/", ResourceType::Script)) {
            Decision::ModifyHeaders {
                rule_ids,
                request,
                response,
            } => {
                assert_eq!(rule_ids, vec![1, 2]);
                assert_eq!(request[0].header, "x-test");
                assert_eq!(response[0].operation, HeaderOperation::Append);
            }
            other => panic!("expected modifyHeaders, got {other:?}"),
        }
        // Append off-allowlist, remove with value, CRLF value.
        for bad in [
            r#"[{"id":1,"action":{"type":"modifyHeaders","requestHeaders":[{"header":"x-custom","operation":"append","value":"a"}]},"condition":{}}]"#,
            r#"[{"id":1,"action":{"type":"modifyHeaders","requestHeaders":[{"header":"cookie","operation":"remove","value":"a"}]},"condition":{}}]"#,
            "[{\"id\":1,\"action\":{\"type\":\"modifyHeaders\",\"requestHeaders\":[{\"header\":\"x-a\",\"operation\":\"set\",\"value\":\"a\\r\\nInjected: 1\"}]},\"condition\":{}}]",
        ] {
            assert!(!parse_ruleset(bad).is_valid(), "{bad} should be invalid");
        }
    }

    #[test]
    fn validation_collects_errors_and_drops_bad_rules() {
        let report = parse_ruleset(
            r#"[
              {"id":1,"action":{"type":"block"},"condition":{"urlFilter":"||ok.example^"}},
              {"id":1,"action":{"type":"block"},"condition":{}},
              {"id":0,"action":{"type":"block"},"condition":{}},
              {"id":2,"priority":0,"action":{"type":"block"},"condition":{}},
              {"id":3,"action":{"type":"explode"},"condition":{}},
              {"id":4,"action":{"type":"block"},"condition":{"urlFilter":"a","regexFilter":"b"}},
              {"id":5,"action":{"type":"block"},"condition":{"resourceTypes":["banana"]}},
              {"id":6,"action":{"type":"redirect","redirect":{"url":"javascript:alert(1)"}},"condition":{}},
              {"id":7,"action":{"type":"redirect","redirect":{"extensionPath":"/../secret"}},"condition":{}}
            ]"#,
        );
        assert!(!report.is_valid());
        assert_eq!(report.ruleset.rules.len(), 1);
        assert_eq!(report.ruleset.rules[0].id, 1);
        assert!(report.errors().count() >= 8, "{:?}", report.diagnostics);
    }

    #[test]
    fn regex_filter_re2_restrictions() {
        for bad in [r"(a)\\1", "(?=a)b", "(?<=a)b", "(?>a)b"] {
            let json = format!(
                r#"[{{"id":1,"action":{{"type":"block"}},"condition":{{"regexFilter":"{bad}"}}}}]"#
            );
            assert!(!parse_ruleset(&json).is_valid(), "{bad} should be refused");
        }
        // A digit escape inside a character class, or after an
        // escaped backslash, is not a backreference.
        assert!(re2_incompatible(r"[\1]").is_none());
        assert!(re2_incompatible(r"\\1").is_none());
        assert!(re2_incompatible(r"(a)\1").is_some());
    }

    #[test]
    fn hostile_inputs_never_panic() {
        for input in [
            "",
            "not json",
            "{}",
            "[null, 42, \"x\", []]",
            "[{\"id\":1,\"id\":2,\"action\":{\"type\":\"block\"},\"condition\":{}}]",
            "[{\"id\":1e2,\"action\":{\"type\":\"block\"},\"condition\":{}}]",
            "[{\"id\":99999999999999999999,\"action\":{\"type\":\"block\"},\"condition\":{}}]",
        ] {
            let report = parse_ruleset(input);
            assert!(!report.is_valid(), "{input:?} should be invalid");
        }
        assert!(!parse_ruleset_bytes(&[0xff, 0xfe]).is_valid());
        // Star-heavy filter against a long URL stays bounded.
        let filter = parse_url_filter("*a*a*a*a*a*a*a*a*a*b").unwrap();
        let url = parse_absolute(&format!("https://example.com/{}", "a".repeat(4000))).unwrap();
        assert!(!filter.matches(&url, false));
    }

    #[test]
    fn summary_counts() {
        let set = ruleset(
            r#"[
              {"id":1,"action":{"type":"block"},"condition":{}},
              {"id":2,"action":{"type":"block"},"condition":{}},
              {"id":3,"action":{"type":"allow"},"condition":{}}
            ]"#,
        );
        assert_eq!(set.action_counts(), vec![("allow", 1), ("block", 2)]);
        assert!(!set.needs_host_access());
    }

    // ------------------------------------------------ compiled index

    fn indexed_decision(set: &Ruleset, req: &RequestContext) -> Decision {
        let mut index = set.compile_index();
        set.evaluate_with_index(req, &mut index)
    }

    #[test]
    fn index_matches_linear_on_hand_cases() {
        let set = ruleset(
            r#"[
              {"id":1,"action":{"type":"block"},"condition":{"urlFilter":"||ads.example.com^"}},
              {"id":2,"priority":2,"action":{"type":"allow"},"condition":{"urlFilter":"||ads.example.com/ok"}},
              {"id":3,"action":{"type":"block"},"condition":{"requestDomains":["tracker.example.net"]}},
              {"id":4,"action":{"type":"block"},"condition":{"regexFilter":"banner[0-9]+\\.js"}},
              {"id":5,"action":{"type":"upgradeScheme"},"condition":{"urlFilter":"*promo*"}},
              {"id":6,"action":{"type":"block"},"condition":{"resourceTypes":["image"]}},
              {"id":7,"action":{"type":"modifyHeaders","requestHeaders":[{"header":"x-a","operation":"set","value":"1"}]},"condition":{"urlFilter":"||cdn.example.com^"}},
              {"id":8,"priority":3,"action":{"type":"modifyHeaders","responseHeaders":[{"header":"x-b","operation":"set","value":"2"}]},"condition":{"requestDomains":["cdn.example.com"]}}
            ]"#,
        );
        for (url, kind) in [
            ("https://ads.example.com/banner.js", ResourceType::Script),
            ("https://ads.example.com/ok", ResourceType::Script),
            ("https://sub.tracker.example.net/pixel", ResourceType::Image),
            (
                "https://tracker.example.net.evil.com/pixel",
                ResourceType::Image,
            ),
            ("https://example.com/banner42.js", ResourceType::Script),
            ("https://example.com/PROMO/x", ResourceType::Script),
            ("https://example.com/photo.png", ResourceType::Image),
            ("https://cdn.example.com/lib.js", ResourceType::Script),
            ("https://unrelated.example.org/", ResourceType::Script),
            ("https://ads.example.com/", ResourceType::MainFrame),
        ] {
            let req = request(url, kind);
            assert_eq!(
                indexed_decision(&set, &req),
                set.evaluate(&req),
                "index diverged for {url}"
            );
        }
        // modifyHeaders merge order through the index: highest
        // priority first (rule 8 before rule 7).
        let req = request("https://cdn.example.com/lib.js", ResourceType::Script);
        match indexed_decision(&set, &req) {
            Decision::ModifyHeaders { rule_ids, .. } => assert_eq!(rule_ids, vec![8, 7]),
            other => panic!("expected modifyHeaders, got {other:?}"),
        }
        let stats = set.compile_index().stats();
        assert_eq!(stats.rules, 8);
        assert_eq!(stats.domain_indexed, 2);
        assert_eq!(stats.always_checked, 1, "only the resourceTypes rule");
        assert_eq!(stats.literal_indexed, 5);
    }

    #[test]
    fn index_domain_buckets_cover_suffix_and_trailing_dot() {
        let set = ruleset(
            r#"[
              {"id":1,"action":{"type":"block"},"condition":{"requestDomains":["example.com"]}},
              {"id":2,"action":{"type":"block"},"condition":{"requestDomains":["0.0.1"]}},
              {"id":3,"action":{"type":"block"},"condition":{"requestDomains":["EXAMPLE.org"]}}
            ]"#,
        );
        let mut index = set.compile_index();
        // Candidate superset: suffix, trailing dot, IPv4 suffix
        // (domain_matches accepts all three shapes).
        for url in [
            "https://example.com/a.js",
            "https://deep.sub.example.com/a.js",
            "https://example.com./a.js",
            "http://127.0.0.1/a.js",
        ] {
            let req = request(url, ResourceType::Script);
            let candidates = index.candidate_indices(&req);
            assert_eq!(
                set.evaluate_with_index(&req, &mut index),
                set.evaluate(&req),
                "{url}"
            );
            assert!(!candidates.is_empty(), "{url} narrowed to nothing");
        }
        // A lookalike host is not even a candidate.
        let req = request("https://notexample.com/a.js", ResourceType::Script);
        assert!(index.candidate_indices(&req).is_empty());
        assert_eq!(set.evaluate_with_index(&req, &mut index), Decision::NoMatch);
    }

    #[test]
    fn index_literal_automaton_suffix_and_overlap() {
        // Patterns that are suffixes of each other must all
        // report through output links, exactly once each.
        let set = ruleset(
            r#"[
              {"id":1,"action":{"type":"block"},"condition":{"urlFilter":"*ample.com/ads*"}},
              {"id":2,"action":{"type":"block"},"condition":{"urlFilter":"*example.com/ads*"}},
              {"id":3,"action":{"type":"block"},"condition":{"urlFilter":"*xample.com/ads*"}},
              {"id":4,"action":{"type":"block"},"condition":{"urlFilter":"*com/ads/banner*"}},
              {"id":5,"action":{"type":"block"},"condition":{"urlFilter":"*ads*ads*ads*"}}
            ]"#,
        );
        let mut index = set.compile_index();
        let req = request(
            "https://example.com/ads/banner.js?ads=ads",
            ResourceType::Script,
        );
        let candidates = index.candidate_indices(&req);
        assert_eq!(candidates, vec![0, 1, 2, 3, 4]);
        assert_eq!(
            set.evaluate_with_index(&req, &mut index),
            set.evaluate(&req)
        );
        // Repeated occurrences do not duplicate candidates.
        let req = request("https://example.com/ads/ads/ads", ResourceType::Script);
        let candidates = index.candidate_indices(&req);
        let mut deduped = candidates.clone();
        deduped.dedup();
        assert_eq!(candidates, deduped);
    }

    #[test]
    fn index_case_sensitive_rules_still_candidates() {
        let set = ruleset(
            r#"[{"id":1,"action":{"type":"block"},"condition":{"urlFilter":"||Example.com/Ads","isUrlFilterCaseSensitive":true}}]"#,
        );
        let mut index = set.compile_index();
        // Lowercased automaton hit is a candidate; exact check
        // then rejects the wrong case and accepts the right one.
        let wrong = request("https://example.com/ads", ResourceType::Script);
        assert_eq!(index.candidate_indices(&wrong), vec![0]);
        assert_eq!(
            set.evaluate_with_index(&wrong, &mut index),
            Decision::NoMatch
        );
        let right = request("https://Example.com/Ads", ResourceType::Script);
        assert_eq!(
            set.evaluate_with_index(&right, &mut index),
            set.evaluate(&right)
        );
    }

    #[test]
    fn regex_required_literal_is_conservative() {
        let lit = |p: &str| regex_required_literal(p).map(|v| v.into_iter().collect::<String>());
        assert_eq!(lit(r"banner[0-9]+\.js").as_deref(), Some("banner"));
        assert_eq!(
            lit(r"^https://ads\.example\.com/").as_deref(),
            Some("https://ads.example.com/")
        );
        // Alternation at top level: nothing is required.
        assert_eq!(lit(r"ads|tracker"), None);
        // Group contents never count; the tail does.
        assert_eq!(
            lit(r"(ads|tracker)/pixel\.gif").as_deref(),
            Some("/pixel.gif")
        );
        // Optional literal breaks adjacency and is not required.
        assert_eq!(lit(r"ab?cdef").as_deref(), Some("cdef"));
        assert_eq!(lit(r"ab*cdef").as_deref(), Some("cdef"));
        assert_eq!(lit(r"ab{0,3}cdef").as_deref(), Some("cdef"));
        // Repeat quantifiers end the run: ab+c must not claim
        // "abc" (it matches "abbc").
        assert_eq!(lit(r"xab+ycdef").as_deref(), Some("ycdef"));
        assert_eq!(lit(r"xab{2}ycdef").as_deref(), Some("ycdef"));
        assert_eq!(lit(r"xab{1}ycdef").as_deref(), Some("xabycdef"));
        // Classes and escape classes break runs.
        assert_eq!(lit(r"\d{3}tracker").as_deref(), Some("tracker"));
        assert_eq!(lit(r"[a-z]+tracker").as_deref(), Some("tracker"));
        assert_eq!(lit(r"a.c"), None);
        assert_eq!(lit(r".*"), None);
        // A `)` inside a class does not end a group early.
        assert_eq!(lit(r"([)]|x)tracker").as_deref(), Some("tracker"));
    }

    #[test]
    fn index_refreshes_after_pool_mutation() {
        let mut set = ruleset(
            r#"[{"id":1,"action":{"type":"block"},"condition":{"urlFilter":"||ads.example.com^"}}]"#,
        );
        let mut index = set.compile_index();
        let req = request("https://tracker.example.net/x.js", ResourceType::Script);
        assert_eq!(set.evaluate_with_index(&req, &mut index), Decision::NoMatch);
        // Mutate the public pool behind the index: a new rule,
        // then a changed filter on the existing rule. Both must
        // be seen (fingerprint rebuild), never narrowed away.
        set.rules.push(Rule {
            id: 2,
            priority: 1,
            action: RuleAction::Block,
            condition: RuleCondition {
                url_filter: Some(parse_url_filter("||tracker.example.net^").unwrap()),
                ..RuleCondition::default()
            },
        });
        assert_eq!(
            set.evaluate_with_index(&req, &mut index),
            Decision::Block { rule_id: 2 }
        );
        set.rules[1].condition.url_filter = Some(parse_url_filter("||other.example.net^").unwrap());
        assert_eq!(set.evaluate_with_index(&req, &mut index), Decision::NoMatch);
        set.rules[1].condition.request_domains = vec!["tracker.example.net".into()];
        set.rules[1].condition.url_filter = None;
        assert_eq!(
            set.evaluate_with_index(&req, &mut index),
            Decision::Block { rule_id: 2 }
        );
        assert!(index.is_current(&set.rules));
    }

    #[test]
    fn index_narrows_a_large_ruleset() {
        // 30,000 rules (Chrome's static cap) in each indexed
        // shape, built programmatically (the JSON parser has
        // its own tests): one request must narrow to a handful
        // of candidates instead of 30,000 condition checks.
        let set = Ruleset {
            rules: (0..30_000u32)
                .map(|i| Rule {
                    id: i + 1,
                    priority: 1,
                    action: RuleAction::Block,
                    condition: RuleCondition {
                        request_domains: vec![format!("ads{i}.example.com")],
                        ..RuleCondition::default()
                    },
                })
                .collect(),
        };
        let mut index = set.compile_index();
        let stats = index.stats();
        assert_eq!(stats.rules, 30_000);
        assert_eq!(stats.always_checked, 0);
        assert_eq!(stats.domain_indexed, 30_000);
        let req = request(
            "https://ads12345.example.com/banner.js",
            ResourceType::Script,
        );
        assert_eq!(index.candidate_indices(&req), vec![12345]);
        assert_eq!(
            set.evaluate_with_index(&req, &mut index),
            Decision::Block { rule_id: 12346 }
        );
        let miss = request("https://clean.example.org/banner.js", ResourceType::Script);
        assert!(index.candidate_indices(&miss).is_empty());
        assert_eq!(
            set.evaluate_with_index(&miss, &mut index),
            Decision::NoMatch
        );

        // Literal-automaton shape, shared-prefix patterns.
        let set = Ruleset {
            rules: (0..30_000u32)
                .map(|i| Rule {
                    id: i + 1,
                    priority: 1,
                    action: RuleAction::Block,
                    condition: RuleCondition {
                        url_filter: Some(
                            parse_url_filter(&format!("||example.com/ads{i}^")).unwrap(),
                        ),
                        ..RuleCondition::default()
                    },
                })
                .collect(),
        };
        let mut index = set.compile_index();
        let stats = index.stats();
        assert_eq!(stats.always_checked, 0);
        assert_eq!(stats.literal_indexed, 30_000);
        let req = request(
            "https://example.com/ads12345/banner.js",
            ResourceType::Script,
        );
        let candidates = index.candidate_indices(&req);
        // Prefix patterns (ads1, ads12, ...) are substrings too.
        assert!(
            candidates.len() <= 8,
            "expected narrow candidates, got {}",
            candidates.len()
        );
        // Only the exact pattern matches (`^` refuses the
        // digit after a prefix pattern).
        assert_eq!(
            set.evaluate_with_index(&req, &mut index),
            Decision::Block { rule_id: 12346 }
        );
    }

    #[test]
    fn index_caps_fall_back_to_always_checked() {
        // Domain-entry cap: one rule with more domains than the
        // cap allows in total is always-checked whole, and
        // still matches.
        let domains: Vec<String> = (0..=MAX_INDEX_DOMAIN_ENTRIES)
            .map(|i| format!("d{i}.example.com"))
            .collect();
        let set = Ruleset {
            rules: vec![Rule {
                id: 1,
                priority: 1,
                action: RuleAction::Block,
                condition: RuleCondition {
                    request_domains: domains,
                    ..RuleCondition::default()
                },
            }],
        };
        let mut index = set.compile_index();
        assert_eq!(index.stats().always_checked, 1);
        assert_eq!(index.stats().domain_indexed, 0);
        let req = request("https://d7.example.com/x.js", ResourceType::Script);
        assert_eq!(
            set.evaluate_with_index(&req, &mut index),
            Decision::Block { rule_id: 1 }
        );
    }

    /// Deterministic LCG for the differential sweep (no
    /// external RNG; seeds fixed so failures reproduce).
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0 >> 33
        }
        fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
            &items[(self.next() as usize) % items.len()]
        }
    }

    #[test]
    fn index_differential_seeded_sweep() {
        let hosts = [
            "ads.example.com",
            "tracker.example.net",
            "cdn.example.com",
            "example.com",
            "sub.ads.example.com",
            "clean.example.org",
            "EXAMPLE.com",
        ];
        let paths = ["/banner.js", "/ok", "/pixel.gif", "/ads/x", "/lib.js", "/"];
        let filters = [
            "||ads.example.com^",
            "||example.com/ads",
            "*banner*",
            "*pixel.gif|",
            "|https://cdn.example.com/",
            "tracker^",
            "*a*",
            "||EXAMPLE.com/OK",
        ];
        let regexes = [
            r"banner[0-9]*\.js",
            r"(ads|tracker)/",
            r"pixel\.gif$",
            r".*",
            r"lib\.js",
        ];
        let mut rng = Lcg(0x5eed_2026_1222);
        for round in 0..40 {
            let mut json = String::from("[");
            let rule_count = 1 + (rng.next() as usize % 24);
            for i in 0..rule_count {
                if i > 0 {
                    json.push(',');
                }
                let action = rng.pick(&["block", "allow", "upgradeScheme"]);
                let priority = 1 + (rng.next() % 3);
                let condition = match rng.next() % 5 {
                    0 => format!(r#"{{"urlFilter":"{}"}}"#, rng.pick(&filters)),
                    1 => format!(
                        r#"{{"requestDomains":["{}"]}}"#,
                        rng.pick(&hosts).to_ascii_lowercase()
                    ),
                    2 => format!(
                        r#"{{"regexFilter":"{}"}}"#,
                        rng.pick(&regexes).replace('\\', "\\\\")
                    ),
                    3 => format!(
                        r#"{{"urlFilter":"{}","resourceTypes":["script","image"],"requestMethods":["GET"]}}"#,
                        rng.pick(&filters)
                    ),
                    _ => "{}".to_string(),
                };
                json.push_str(&format!(
                    r#"{{"id":{},"priority":{priority},"action":{{"type":"{action}"}},"condition":{condition}}}"#,
                    i + 1
                ));
            }
            json.push(']');
            let set = ruleset(&json);
            let mut index = set.compile_index();
            for _ in 0..60 {
                let url = format!("https://{}{}", rng.pick(&hosts), rng.pick(&paths));
                let kind = *rng.pick(&[
                    ResourceType::Script,
                    ResourceType::Image,
                    ResourceType::MainFrame,
                    ResourceType::XmlHttpRequest,
                ]);
                let mut req = request(&url, kind);
                if rng.next() % 4 == 0 {
                    req.initiator_host = Some(rng.pick(&hosts).to_string());
                }
                if rng.next() % 5 == 0 {
                    req.method = "POST".into();
                }
                let linear = set.evaluate(&req);
                let indexed = set.evaluate_with_index(&req, &mut index);
                assert_eq!(
                    indexed, linear,
                    "round {round} diverged for {url} {kind:?}\nrules: {json}"
                );
                // Candidate superset: every linearly matching
                // rule index must be present.
                let candidates = index.candidate_indices(&req);
                for (i, rule) in set.rules.iter().enumerate() {
                    if rule.condition.matches(&req) {
                        assert!(
                            candidates.contains(&(i as u32)),
                            "round {round}: matching rule {i} missing from candidates for {url}"
                        );
                    }
                }
            }
        }
    }
}
