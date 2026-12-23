//! `chrome.cookies` backing model over the real
//! [`crate::netstate::CookieJar`]: the normal and incognito
//! cookie stores an extension may read and write through
//! `cookies.get` / `getAll` / `set` / `remove` /
//! `getAllCookieStores`, with `cookies.onChanged` change
//! planning.
//!
//! Semantics modeled on Chrome's cookies API:
//! - Two stores: normal (`"0"`) and incognito (`"1"`), each a
//!   real jar, so Domain/Path/Secure/HttpOnly/SameSite, CHIPS
//!   partitioning, prefix rules, public-suffix refusal, caps
//!   and eviction are the jar's own invariants, never a second
//!   cookie implementation. The shell adopts the jars
//!   ([`ExtensionCookies::adopt_normal`] /
//!   [`ExtensionCookies::take_jars`]) so extension writes and
//!   web `Set-Cookie` land in one store.
//! - Host-access gating per granted match pattern: a call
//!   naming a URL needs a granted pattern matching that URL,
//!   and a cookie is only visible when a granted pattern also
//!   covers the cookie's own domain/path (a pattern for
//!   `sub.example.com` does not expose `example.com` domain
//!   cookies). Unfiltered `getAll` silently scopes to granted
//!   domains. Incognito access additionally requires the
//!   extension to be incognito-allowed (the dispatch layer
//!   derives that from the manifest; the user toggle is not
//!   modeled).
//! - `get` returns the longest-path, earliest-created match;
//!   `getAll` filters by url/name/domain (domain or its
//!   subdomains)/path (exact)/secure/session/store and CHIPS
//!   `partitionKey` (absent = any partition, `{}` =
//!   unpartitioned only, `topLevelSite`/`hasCrossSiteAncestor`
//!   filter exactly). `sameSite` shapes as Chrome's
//!   `unspecified` (Lax-by-default) / `no_restriction` /
//!   `lax` / `strict`; domain cookies report a leading-dot
//!   domain, host-only cookies do not; session cookies carry
//!   no `expirationDate`.
//! - Mutations return the `onChanged` records they caused,
//!   with Chrome's causes: `explicit` (set/remove),
//!   `overwrite` (the replaced cookie), `expired_overwrite`
//!   (set with a past expiration over a live cookie),
//!   `expired` (purge), and `evicted` (jar caps). The dispatch
//!   layer gates deliveries per listener extension.
//! - A tab-to-store registry backs `getAllCookieStores`
//!   (`tabIds` per store); the incognito store is listed only
//!   while an incognito session is open. Ending the session
//!   destroys the incognito jar. Persistence is bounded and
//!   re-validated on load and only ever contains the normal
//!   store's persistent cookies: incognito and session
//!   cookies are never written.
//!
//! Honest scope: this is the decision/model layer. The API
//! host owns the store and exposes its jars for the shell to
//! adopt; live fetch / `document.cookie` synchronization,
//! web `Set-Cookie` firing `onChanged` (the shell can plan
//! those through the same change records), and executing
//! extension code remain owed. Empty cookie names are refused
//! by name (the jar's token invariant), where Chrome would
//! store a nameless cookie.

use std::collections::BTreeMap;

use crate::extensions::MatchPattern;
use crate::netstate::{site_of, Cookie, CookieContext, CookieJar, SameSite, MAX_COOKIE_BYTES};
use crate::public_suffix::is_public_suffix;
use crate::url::{parse_absolute, ParsedUrl};

/// Store id of the normal (regular profile) cookie store.
pub const NORMAL_STORE_ID: &str = "0";
/// Store id of the incognito cookie store.
pub const INCOGNITO_STORE_ID: &str = "1";
/// Tabs tracked in the tab-to-store registry (labeled cap).
pub const MAX_COOKIE_TABS: usize = 4_096;
/// Persisted normal-store state size cap.
pub const MAX_COOKIE_STATE_BYTES: usize = 4 * 1024 * 1024;
/// Longest accepted cookie path / domain / name input.
const MAX_FIELD_CHARS: usize = 4_096;

// ---------------------------------------------------------------- types

/// Which cookie store a call addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CookieStoreId {
    Normal,
    Incognito,
}

impl CookieStoreId {
    pub fn label(self) -> &'static str {
        match self {
            CookieStoreId::Normal => NORMAL_STORE_ID,
            CookieStoreId::Incognito => INCOGNITO_STORE_ID,
        }
    }
    pub fn parse(raw: &str) -> Result<CookieStoreId, String> {
        match raw {
            NORMAL_STORE_ID => Ok(CookieStoreId::Normal),
            INCOGNITO_STORE_ID => Ok(CookieStoreId::Incognito),
            other => Err(format!("no cookie store with id \"{other}\"")),
        }
    }
}

/// Chrome's `sameSite` enum on the cookie object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtSameSite {
    /// No explicit SameSite attribute (Lax-by-default).
    Unspecified,
    NoRestriction,
    Lax,
    Strict,
}

impl ExtSameSite {
    pub fn label(self) -> &'static str {
        match self {
            ExtSameSite::Unspecified => "unspecified",
            ExtSameSite::NoRestriction => "no_restriction",
            ExtSameSite::Lax => "lax",
            ExtSameSite::Strict => "strict",
        }
    }
    pub fn parse(raw: &str) -> Result<ExtSameSite, String> {
        match raw {
            "unspecified" => Ok(ExtSameSite::Unspecified),
            "no_restriction" => Ok(ExtSameSite::NoRestriction),
            "lax" => Ok(ExtSameSite::Lax),
            "strict" => Ok(ExtSameSite::Strict),
            other => Err(format!("unknown sameSite \"{other}\"")),
        }
    }
}

/// CHIPS partition key as Chrome shapes it. `top_level_site`
/// is the schemeful top-level site (`https://example.com`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartitionKey {
    pub top_level_site: String,
    pub has_cross_site_ancestor: bool,
}

/// `partitionKey` filter on get/getAll/remove details.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PartitionFilter {
    /// Absent: cookies from every partition.
    Any,
    /// `{}`: unpartitioned cookies only.
    Unpartitioned,
    /// Exact fields; either may be unspecified.
    Key {
        top_level_site: Option<String>,
        has_cross_site_ancestor: Option<bool>,
    },
}

impl Default for PartitionFilter {
    fn default() -> Self {
        PartitionFilter::Any
    }
}

/// One cookie as the extension API reports it.
#[derive(Clone, Debug, PartialEq)]
pub struct ExtCookie {
    pub name: String,
    pub value: String,
    /// Leading dot for domain cookies, bare host for host-only.
    pub domain: String,
    pub host_only: bool,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    pub session: bool,
    /// Seconds since the epoch; `None` for session cookies.
    pub expiration_date: Option<f64>,
    pub store_id: String,
    pub same_site: ExtSameSite,
    pub partition_key: Option<PartitionKey>,
}

impl ExtCookie {
    fn from_jar(cookie: &Cookie, store: CookieStoreId) -> ExtCookie {
        ExtCookie {
            name: cookie.name.clone(),
            value: cookie.value.clone(),
            domain: if cookie.host_only {
                cookie.domain.clone()
            } else {
                format!(".{}", cookie.domain)
            },
            host_only: cookie.host_only,
            path: cookie.path.clone(),
            secure: cookie.secure,
            http_only: cookie.http_only,
            session: cookie.expires_at.is_none(),
            expiration_date: cookie.expires_at.map(|e| e as f64),
            store_id: store.label().to_string(),
            same_site: match (cookie.same_site, cookie.same_site_explicit) {
                (SameSite::Strict, _) => ExtSameSite::Strict,
                (SameSite::None, _) => ExtSameSite::NoRestriction,
                (SameSite::Lax, true) => ExtSameSite::Lax,
                (SameSite::Lax, false) => ExtSameSite::Unspecified,
            },
            partition_key: cookie.partition_key.as_ref().map(|key| PartitionKey {
                top_level_site: key.clone(),
                has_cross_site_ancestor: partition_cross_site(key, &cookie.domain),
            }),
        }
    }
    /// Stored domain without the reporting leading dot.
    pub fn bare_domain(&self) -> &str {
        self.domain.strip_prefix('.').unwrap_or(&self.domain)
    }
}

/// Chrome's `onChanged` cause enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeCause {
    Evicted,
    Expired,
    Explicit,
    ExpiredOverwrite,
    Overwrite,
}

impl ChangeCause {
    pub fn label(self) -> &'static str {
        match self {
            ChangeCause::Evicted => "evicted",
            ChangeCause::Expired => "expired",
            ChangeCause::Explicit => "explicit",
            ChangeCause::ExpiredOverwrite => "expired_overwrite",
            ChangeCause::Overwrite => "overwrite",
        }
    }
}

/// One planned `cookies.onChanged` record.
#[derive(Clone, Debug, PartialEq)]
pub struct CookieChange {
    pub removed: bool,
    pub cookie: ExtCookie,
    pub cause: ChangeCause,
}

/// One row of `getAllCookieStores`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CookieStoreInfo {
    pub id: String,
    pub tab_ids: Vec<i64>,
}

/// Who is asking: granted host patterns plus incognito
/// allowance, derived by the dispatch layer from the registry.
#[derive(Clone, Copy)]
pub struct CookieCaller<'a> {
    pub granted_host_patterns: &'a [MatchPattern],
    pub incognito_allowed: bool,
}

// ---------------------------------------------------------------- details

#[derive(Clone, Debug, Default, PartialEq)]
pub struct GetDetails {
    pub url: String,
    pub name: String,
    pub store_id: Option<String>,
    pub partition: PartitionFilter,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct GetAllDetails {
    pub url: Option<String>,
    pub name: Option<String>,
    pub domain: Option<String>,
    pub path: Option<String>,
    pub secure: Option<bool>,
    pub session: Option<bool>,
    pub store_id: Option<String>,
    pub partition: PartitionFilter,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SetDetails {
    pub url: String,
    pub name: Option<String>,
    pub value: Option<String>,
    pub domain: Option<String>,
    pub path: Option<String>,
    pub secure: bool,
    pub http_only: bool,
    pub expiration_date: Option<f64>,
    pub store_id: Option<String>,
    pub same_site: Option<ExtSameSite>,
    /// `None`/`Some(None)` set an unpartitioned cookie;
    /// `Some(Some(key))` sets a CHIPS partitioned cookie.
    pub partition_key: Option<Option<PartitionKeyInput>>,
}

/// `partitionKey` as supplied to `set` (topLevelSite required,
/// ancestor flag validated against the cookie when present).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartitionKeyInput {
    pub top_level_site: String,
    pub has_cross_site_ancestor: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct RemoveDetails {
    pub url: String,
    pub name: String,
    pub store_id: Option<String>,
    pub partition: PartitionFilter,
}

/// Result of `set`: the stored cookie (`None` when an expired
/// expiration deleted instead) plus the change records.
#[derive(Clone, Debug, PartialEq)]
pub struct SetOutcome {
    pub cookie: Option<ExtCookie>,
    pub changes: Vec<CookieChange>,
}

/// Result of `remove`: Chrome's details echo (`None` when no
/// cookie matched) plus the change records.
#[derive(Clone, Debug, PartialEq)]
pub struct RemoveOutcome {
    pub details: Option<(String, String, String)>,
    pub changes: Vec<CookieChange>,
}

// ---------------------------------------------------------------- helpers

fn partition_cross_site(partition_key: &str, cookie_domain: &str) -> bool {
    let site = partition_key
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(partition_key);
    site_of(site) != site_of(cookie_domain)
}

fn parse_cookie_url(raw: &str, what: &str) -> Result<ParsedUrl, String> {
    if raw.chars().count() > MAX_FIELD_CHARS {
        return Err(format!("{what} url is past the length cap"));
    }
    let parsed =
        parse_absolute(raw).ok_or_else(|| format!("{what} url \"{raw}\" is not a valid URL"))?;
    if !matches!(parsed.scheme.as_str(), "http" | "https") || parsed.host.is_empty() {
        return Err(format!(
            "{what} url must be an http(s) URL with a host, got \"{raw}\""
        ));
    }
    Ok(parsed)
}

fn is_trustworthy(parsed: &ParsedUrl) -> bool {
    parsed.scheme == "https"
        || parsed.host == "localhost"
        || parsed.host == "127.0.0.1"
        || parsed.host == "::1"
}

fn domain_matches(host: &str, domain: &str) -> bool {
    host == domain || host.ends_with(&format!(".{domain}"))
}

fn path_matches(request_path: &str, cookie_path: &str) -> bool {
    if request_path == cookie_path {
        return true;
    }
    if let Some(rest) = request_path.strip_prefix(cookie_path) {
        return cookie_path.ends_with('/') || rest.starts_with('/');
    }
    false
}

fn default_path(request_path: &str) -> String {
    if !request_path.starts_with('/') {
        return "/".into();
    }
    match request_path.rfind('/') {
        Some(0) | None => "/".into(),
        Some(i) => request_path[..i].to_string(),
    }
}

/// Normalize a `topLevelSite` input (`https://example.com`,
/// optionally with a bare `/` path) to the jar's schemeful
/// partition key. Returns (key, scheme, host).
fn normalize_top_level_site(raw: &str) -> Result<(String, String, String), String> {
    let parsed = parse_cookie_url(raw, "partitionKey.topLevelSite")?;
    if !(parsed.path.is_empty() || parsed.path == "/")
        || parsed.query.is_some()
        || parsed.fragment.is_some()
    {
        return Err(format!(
            "partitionKey.topLevelSite \"{raw}\" must be a bare site origin"
        ));
    }
    Ok((
        crate::netstate::schemeful_site(&parsed.scheme, &parsed.host),
        parsed.scheme,
        parsed.host,
    ))
}

fn valid_cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= MAX_FIELD_CHARS
        && !name.chars().any(|c| {
            !c.is_ascii()
                || c.is_control()
                || c.is_whitespace()
                || matches!(
                    c,
                    '(' | ')'
                        | '<'
                        | '>'
                        | '@'
                        | ','
                        | ';'
                        | ':'
                        | '\\'
                        | '"'
                        | '/'
                        | '['
                        | ']'
                        | '?'
                        | '='
                        | '{'
                        | '}'
                )
        })
}

fn normalize_domain(raw: &str) -> Result<String, String> {
    let domain = raw
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if domain.is_empty()
        || domain.chars().count() > 253
        || domain.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '/' | ':' | '@' | '#' | '?' | '*')
        })
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
    {
        return Err(format!("domain \"{raw}\" is not a valid cookie domain"));
    }
    Ok(domain)
}

// ---------------------------------------------------------------- store

/// The two cookie stores plus the tab-to-store registry.
pub struct ExtensionCookies {
    normal: CookieJar,
    incognito: CookieJar,
    tabs: BTreeMap<i64, CookieStoreId>,
    incognito_open: bool,
}

impl Default for ExtensionCookies {
    fn default() -> Self {
        ExtensionCookies::new()
    }
}

impl ExtensionCookies {
    pub fn new() -> ExtensionCookies {
        ExtensionCookies {
            normal: CookieJar::new(),
            incognito: CookieJar::new(),
            tabs: BTreeMap::new(),
            incognito_open: false,
        }
    }

    /// Adopt the shell's live jars (normal profile jar and the
    /// incognito jar, empty when no incognito session runs).
    pub fn with_jars(normal: CookieJar, incognito: CookieJar) -> ExtensionCookies {
        let incognito_open = !incognito.is_empty();
        ExtensionCookies {
            normal,
            incognito,
            tabs: BTreeMap::new(),
            incognito_open,
        }
    }
    pub fn adopt_normal(&mut self, jar: CookieJar) {
        self.normal = jar;
    }
    pub fn adopt_incognito(&mut self, jar: CookieJar) {
        self.incognito_open = self.incognito_open || !jar.is_empty();
        self.incognito = jar;
    }
    pub fn normal_jar(&self) -> &CookieJar {
        &self.normal
    }
    pub fn incognito_jar(&self) -> &CookieJar {
        &self.incognito
    }
    pub fn normal_jar_mut(&mut self) -> &mut CookieJar {
        &mut self.normal
    }
    pub fn incognito_jar_mut(&mut self) -> &mut CookieJar {
        &mut self.incognito
    }
    /// Hand both jars back to the shell (shutdown / adoption).
    pub fn take_jars(self) -> (CookieJar, CookieJar) {
        (self.normal, self.incognito)
    }

    fn jar(&self, store: CookieStoreId) -> &CookieJar {
        match store {
            CookieStoreId::Normal => &self.normal,
            CookieStoreId::Incognito => &self.incognito,
        }
    }
    fn jar_mut(&mut self, store: CookieStoreId) -> &mut CookieJar {
        match store {
            CookieStoreId::Normal => &mut self.normal,
            CookieStoreId::Incognito => &mut self.incognito,
        }
    }

    // -- tab registry

    pub fn register_tab(&mut self, tab_id: i64, incognito: bool) -> Result<(), String> {
        if tab_id < 0 {
            return Err(format!("tab id {tab_id} is not a real tab"));
        }
        if !self.tabs.contains_key(&tab_id) && self.tabs.len() >= MAX_COOKIE_TABS {
            return Err(format!("tab registry cap exceeded ({MAX_COOKIE_TABS})"));
        }
        let store = if incognito {
            self.incognito_open = true;
            CookieStoreId::Incognito
        } else {
            CookieStoreId::Normal
        };
        self.tabs.insert(tab_id, store);
        Ok(())
    }
    pub fn unregister_tab(&mut self, tab_id: i64) -> bool {
        self.tabs.remove(&tab_id).is_some()
    }
    pub fn store_for_tab(&self, tab_id: i64) -> Option<CookieStoreId> {
        self.tabs.get(&tab_id).copied()
    }
    pub fn tab_count(&self) -> usize {
        self.tabs.len()
    }

    /// Incognito session ended: destroy its jar and tabs,
    /// returning the removal records (cause `explicit`).
    pub fn end_incognito_session(&mut self) -> Vec<CookieChange> {
        let changes = self
            .incognito
            .snapshot()
            .iter()
            .map(|c| CookieChange {
                removed: true,
                cookie: ExtCookie::from_jar(c, CookieStoreId::Incognito),
                cause: ChangeCause::Explicit,
            })
            .collect();
        self.incognito.clear();
        self.tabs.retain(|_, s| *s != CookieStoreId::Incognito);
        self.incognito_open = false;
        changes
    }

    /// Browser restart: incognito state and the tab registry
    /// die; the normal jar is the shell's to persist/restore.
    pub fn browser_restart(&mut self) {
        self.incognito.clear();
        self.tabs.clear();
        self.incognito_open = false;
    }

    // -- gating

    fn resolve_store(
        &self,
        caller: &CookieCaller,
        store_id: Option<&str>,
    ) -> Result<CookieStoreId, String> {
        let store = match store_id {
            None => CookieStoreId::Normal,
            Some(raw) => CookieStoreId::parse(raw)?,
        };
        if store == CookieStoreId::Incognito && !caller.incognito_allowed {
            return Err(
                "this extension is not allowed in incognito, so the incognito cookie store is unavailable"
                    .into(),
            );
        }
        Ok(store)
    }

    fn require_url_access(caller: &CookieCaller, parsed: &ParsedUrl) -> Result<(), String> {
        if caller
            .granted_host_patterns
            .iter()
            .any(|p| p.matches(parsed))
        {
            Ok(())
        } else {
            Err(format!(
                "no granted host permission covers {}",
                parsed.origin()
            ))
        }
    }

    /// A cookie is visible only when a granted pattern covers
    /// the cookie's own domain/path (https probe, plus http
    /// for non-secure cookies).
    fn cookie_visible(caller: &CookieCaller, domain: &str, path: &str, secure: bool) -> bool {
        let schemes: &[&str] = if secure {
            &["https"]
        } else {
            &["https", "http"]
        };
        schemes.iter().any(|scheme| {
            let probe = ParsedUrl {
                scheme: scheme.to_string(),
                host: domain.to_string(),
                port: None,
                path: path.to_string(),
                query: None,
                fragment: None,
            };
            caller
                .granted_host_patterns
                .iter()
                .any(|p| p.matches(&probe))
        })
    }

    /// May this caller receive an `onChanged` record? Same
    /// host-access and incognito gating as reads.
    pub fn change_visible(caller: &CookieCaller, change: &CookieChange) -> bool {
        if change.cookie.store_id == INCOGNITO_STORE_ID && !caller.incognito_allowed {
            return false;
        }
        Self::cookie_visible(
            caller,
            change.cookie.bare_domain(),
            &change.cookie.path,
            change.cookie.secure,
        )
    }

    fn partition_matches(filter: &PartitionFilter, cookie: &Cookie) -> Result<bool, String> {
        match filter {
            PartitionFilter::Any => Ok(true),
            PartitionFilter::Unpartitioned => Ok(cookie.partition_key.is_none()),
            PartitionFilter::Key {
                top_level_site,
                has_cross_site_ancestor,
            } => {
                let Some(key) = &cookie.partition_key else {
                    return Ok(false);
                };
                if let Some(raw) = top_level_site {
                    let (normalized, _, _) = normalize_top_level_site(raw)?;
                    if *key != normalized {
                        return Ok(false);
                    }
                }
                if let Some(want) = has_cross_site_ancestor {
                    if partition_cross_site(key, &cookie.domain) != *want {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
        }
    }

    fn url_candidates<'a>(cookies: &'a [Cookie], parsed: &ParsedUrl, now: i64) -> Vec<&'a Cookie> {
        cookies
            .iter()
            .filter(|c| {
                c.expires_at.map(|e| e > now).unwrap_or(true)
                    && if c.host_only {
                        parsed.host == c.domain
                    } else {
                        domain_matches(&parsed.host, &c.domain)
                    }
                    && path_matches(&parsed.path, &c.path)
                    && (!c.secure || is_trustworthy(parsed))
            })
            .collect()
    }

    // -- reads

    pub fn get(
        &self,
        caller: &CookieCaller,
        details: &GetDetails,
        now: i64,
    ) -> Result<Option<ExtCookie>, String> {
        let store = self.resolve_store(caller, details.store_id.as_deref())?;
        let parsed = parse_cookie_url(&details.url, "cookies.get")?;
        Self::require_url_access(caller, &parsed)?;
        let cookies = self.jar(store).snapshot();
        let mut candidates = Vec::new();
        for cookie in Self::url_candidates(&cookies, &parsed, now) {
            if cookie.name == details.name
                && Self::partition_matches(&details.partition, cookie)?
                && Self::cookie_visible(caller, &cookie.domain, &cookie.path, cookie.secure)
            {
                candidates.push(cookie);
            }
        }
        candidates.sort_by(|a, b| b.path.len().cmp(&a.path.len()).then(a.seq.cmp(&b.seq)));
        Ok(candidates.first().map(|c| ExtCookie::from_jar(c, store)))
    }

    pub fn get_all(
        &self,
        caller: &CookieCaller,
        details: &GetAllDetails,
        now: i64,
    ) -> Result<Vec<ExtCookie>, String> {
        let store = self.resolve_store(caller, details.store_id.as_deref())?;
        let url = match &details.url {
            Some(raw) => {
                let parsed = parse_cookie_url(raw, "cookies.getAll")?;
                Self::require_url_access(caller, &parsed)?;
                Some(parsed)
            }
            None => None,
        };
        let domain_filter = match &details.domain {
            Some(raw) => {
                let domain = normalize_domain(raw)?;
                if !Self::cookie_visible(caller, &domain, "/", false) {
                    return Err(format!("no granted host permission covers domain {domain}"));
                }
                Some(domain)
            }
            None => None,
        };
        if let Some(path) = &details.path {
            if !path.starts_with('/') || path.chars().any(|c| c.is_control()) {
                return Err(format!("path filter \"{path}\" is not an absolute path"));
            }
        }
        let cookies = self.jar(store).snapshot();
        let mut out: Vec<&Cookie> = Vec::new();
        for cookie in &cookies {
            if cookie.expires_at.map(|e| e <= now).unwrap_or(false) {
                continue;
            }
            if let Some(parsed) = &url {
                let applies = if cookie.host_only {
                    parsed.host == cookie.domain
                } else {
                    domain_matches(&parsed.host, &cookie.domain)
                } && path_matches(&parsed.path, &cookie.path)
                    && (!cookie.secure || is_trustworthy(parsed));
                if !applies {
                    continue;
                }
            }
            if let Some(name) = &details.name {
                if &cookie.name != name {
                    continue;
                }
            }
            if let Some(domain) = &domain_filter {
                if !domain_matches(&cookie.domain, domain) {
                    continue;
                }
            }
            if let Some(path) = &details.path {
                if &cookie.path != path {
                    continue;
                }
            }
            if let Some(secure) = details.secure {
                if cookie.secure != secure {
                    continue;
                }
            }
            if let Some(session) = details.session {
                if cookie.expires_at.is_none() != session {
                    continue;
                }
            }
            if !Self::partition_matches(&details.partition, cookie)? {
                continue;
            }
            if !Self::cookie_visible(caller, &cookie.domain, &cookie.path, cookie.secure) {
                continue;
            }
            out.push(cookie);
        }
        out.sort_by(|a, b| {
            a.domain
                .cmp(&b.domain)
                .then(a.path.cmp(&b.path))
                .then(a.name.cmp(&b.name))
                .then(a.partition_key.cmp(&b.partition_key))
                .then(a.seq.cmp(&b.seq))
        });
        Ok(out.iter().map(|c| ExtCookie::from_jar(c, store)).collect())
    }

    pub fn get_all_cookie_stores(&self, caller: &CookieCaller) -> Vec<CookieStoreInfo> {
        let mut stores = vec![CookieStoreInfo {
            id: NORMAL_STORE_ID.to_string(),
            tab_ids: self
                .tabs
                .iter()
                .filter(|(_, s)| **s == CookieStoreId::Normal)
                .map(|(id, _)| *id)
                .collect(),
        }];
        if caller.incognito_allowed && self.incognito_open {
            stores.push(CookieStoreInfo {
                id: INCOGNITO_STORE_ID.to_string(),
                tab_ids: self
                    .tabs
                    .iter()
                    .filter(|(_, s)| **s == CookieStoreId::Incognito)
                    .map(|(id, _)| *id)
                    .collect(),
            });
        }
        stores
    }

    // -- mutations

    /// Purge expired cookies from both stores, returning the
    /// `expired` change records (the shell's timer hook).
    pub fn purge_expired(&mut self, now: i64) -> Vec<CookieChange> {
        let mut changes = Vec::new();
        for store in [CookieStoreId::Normal, CookieStoreId::Incognito] {
            let expired: Vec<Cookie> = self
                .jar(store)
                .snapshot()
                .into_iter()
                .filter(|c| c.expires_at.map(|e| e <= now).unwrap_or(false))
                .collect();
            if !expired.is_empty() {
                self.jar_mut(store).purge_expired(now);
                changes.extend(expired.iter().map(|c| CookieChange {
                    removed: true,
                    cookie: ExtCookie::from_jar(c, store),
                    cause: ChangeCause::Expired,
                }));
            }
        }
        changes
    }

    pub fn set(
        &mut self,
        caller: &CookieCaller,
        details: &SetDetails,
        now: i64,
    ) -> Result<SetOutcome, String> {
        let store = self.resolve_store(caller, details.store_id.as_deref())?;
        let parsed = parse_cookie_url(&details.url, "cookies.set")?;
        Self::require_url_access(caller, &parsed)?;
        let name = details.name.clone().unwrap_or_default();
        if !valid_cookie_name(&name) {
            return Err(format!(
                "cookie name \"{name}\" is empty or not an HTTP token (nameless cookies are refused in Crabby)"
            ));
        }
        let value = details.value.clone().unwrap_or_default();
        if value
            .chars()
            .any(|c| c.is_control() || c == ';' || c == '"')
            || value.trim() != value
            || name.len() + value.len() > MAX_COOKIE_BYTES
        {
            return Err(
                "cookie value carries control/semicolon/quote bytes, edge whitespace, or exceeds the size cap"
                    .into(),
            );
        }
        let (domain, host_only) = match &details.domain {
            Some(raw) => {
                let domain = normalize_domain(raw)?;
                if !domain_matches(&parsed.host, &domain) {
                    return Err(format!(
                        "domain {domain} does not match the url host {}",
                        parsed.host
                    ));
                }
                if is_public_suffix(&domain) {
                    return Err(format!(
                        "domain {domain} is a public suffix; cookies cannot be set for it"
                    ));
                }
                (domain, false)
            }
            None => (parsed.host.clone(), true),
        };
        let path = match &details.path {
            Some(raw) => {
                if !raw.starts_with('/')
                    || raw.chars().count() > MAX_FIELD_CHARS
                    || raw.chars().any(|c| c.is_control() || c.is_whitespace())
                {
                    return Err(format!("path \"{raw}\" is not an absolute cookie path"));
                }
                raw.clone()
            }
            None => default_path(&parsed.path),
        };
        if !Self::cookie_visible(caller, &domain, &path, details.secure) {
            return Err(format!(
                "no granted host permission covers cookie domain {domain}"
            ));
        }
        let same_site = details.same_site.unwrap_or(ExtSameSite::Unspecified);
        if same_site == ExtSameSite::NoRestriction && !details.secure {
            return Err("sameSite \"no_restriction\" requires secure: true".into());
        }
        if details.secure && !is_trustworthy(&parsed) {
            return Err(
                "secure cookies may only be set from a trustworthy (https/localhost) url".into(),
            );
        }
        let lower_name = name.to_ascii_lowercase();
        if lower_name.starts_with("__secure-") && !details.secure {
            return Err("__Secure- cookies require secure: true".into());
        }
        if lower_name.starts_with("__host-") && (!details.secure || !host_only || path != "/") {
            return Err("__Host- cookies require secure: true, no domain, and path \"/\"".into());
        }
        // CHIPS partition.
        let partition = match &details.partition_key {
            Some(Some(input)) => {
                if !details.secure {
                    return Err("partitioned cookies require secure: true".into());
                }
                let (key, scheme, host) = normalize_top_level_site(&input.top_level_site)?;
                if let Some(want) = input.has_cross_site_ancestor {
                    if partition_cross_site(&key, &domain) != want {
                        return Err(
                            "partitionKey.hasCrossSiteAncestor does not match the cookie domain and topLevelSite"
                                .into(),
                        );
                    }
                }
                Some((key, scheme, host))
            }
            _ => None,
        };
        let partition_key = partition.as_ref().map(|(key, _, _)| key.clone());
        let expiration = match details.expiration_date {
            Some(date) => {
                if !date.is_finite() || date < 0.0 {
                    return Err("expirationDate must be a finite, non-negative number".into());
                }
                Some(date.floor() as i64)
            }
            None => None,
        };

        if store == CookieStoreId::Incognito {
            self.incognito_open = true;
        }
        // Expired neighbours purge first; the target identity
        // is handled explicitly for expired_overwrite.
        let mut changes =
            self.purge_store_except(store, now, &name, &domain, &path, partition_key.as_deref());
        let before = self.jar(store).snapshot();
        let existing = before
            .iter()
            .find(|c| {
                c.name == name
                    && c.domain == domain
                    && c.path == path
                    && c.partition_key == partition_key
            })
            .cloned();

        if let Some(exp) = expiration {
            if exp <= now {
                if let Some(old) = existing {
                    self.jar_mut(store).remove_identity(
                        &name,
                        &domain,
                        &path,
                        partition_key.as_deref(),
                    );
                    let cause = if old.expires_at.map(|e| e <= now).unwrap_or(false) {
                        ChangeCause::Expired
                    } else {
                        ChangeCause::ExpiredOverwrite
                    };
                    changes.push(CookieChange {
                        removed: true,
                        cookie: ExtCookie::from_jar(&old, store),
                        cause,
                    });
                }
                return Ok(SetOutcome {
                    cookie: None,
                    changes,
                });
            }
        }

        // Store through the jar's own Set-Cookie path so every
        // jar invariant (caps, secure-overwrite protection,
        // lifetime clamp) applies unchanged.
        let mut header = format!("{name}={}", quote_value(&value));
        if !host_only {
            header.push_str(&format!("; Domain={domain}"));
        }
        header.push_str(&format!("; Path={path}"));
        if details.secure {
            header.push_str("; Secure");
        }
        if details.http_only {
            header.push_str("; HttpOnly");
        }
        match same_site {
            ExtSameSite::Strict => header.push_str("; SameSite=Strict"),
            ExtSameSite::Lax => header.push_str("; SameSite=Lax"),
            ExtSameSite::NoRestriction => header.push_str("; SameSite=None"),
            ExtSameSite::Unspecified => {}
        }
        if partition.is_some() {
            header.push_str("; Partitioned");
        }
        if let Some(exp) = expiration {
            header.push_str(&format!("; Max-Age={}", exp - now));
        }
        let ctx = CookieContext {
            top_level_host: partition.as_ref().map(|(_, _, host)| host.clone()),
            top_level_scheme: partition.as_ref().map(|(_, scheme, _)| scheme.clone()),
            top_level_navigation: false,
            method_is_safe: true,
            block_third_party: false,
        };
        if !self
            .jar_mut(store)
            .store_from_header(&details.url, &header, &ctx, now)
        {
            return Err(
                "the cookie store refused the set (secure-cookie overwrite protection or a jar invariant)"
                    .into(),
            );
        }
        let after = self.jar(store).snapshot();
        let stored = after.iter().find(|c| {
            c.name == name
                && c.domain == domain
                && c.path == path
                && c.partition_key == partition_key
        });
        let Some(stored) = stored else {
            return Err("the cookie store refused the set (cookie did not land)".into());
        };
        if let Some(old) = existing {
            if old.expires_at.map(|e| e > now).unwrap_or(true) {
                changes.push(CookieChange {
                    removed: true,
                    cookie: ExtCookie::from_jar(&old, store),
                    cause: ChangeCause::Overwrite,
                });
            }
        }
        changes.push(CookieChange {
            removed: false,
            cookie: ExtCookie::from_jar(stored, store),
            cause: ChangeCause::Explicit,
        });
        // Jar caps may have evicted other cookies.
        for old in &before {
            let identity = (
                old.name.clone(),
                old.domain.clone(),
                old.path.clone(),
                old.partition_key.clone(),
            );
            if identity
                == (
                    name.clone(),
                    domain.clone(),
                    path.clone(),
                    partition_key.clone(),
                )
            {
                continue;
            }
            if !after.iter().any(|c| {
                c.name == old.name
                    && c.domain == old.domain
                    && c.path == old.path
                    && c.partition_key == old.partition_key
            }) {
                changes.push(CookieChange {
                    removed: true,
                    cookie: ExtCookie::from_jar(old, store),
                    cause: ChangeCause::Evicted,
                });
            }
        }
        Ok(SetOutcome {
            cookie: Some(ExtCookie::from_jar(stored, store)),
            changes,
        })
    }

    fn purge_store_except(
        &mut self,
        store: CookieStoreId,
        now: i64,
        name: &str,
        domain: &str,
        path: &str,
        partition_key: Option<&str>,
    ) -> Vec<CookieChange> {
        let expired: Vec<Cookie> = self
            .jar(store)
            .snapshot()
            .into_iter()
            .filter(|c| {
                c.expires_at.map(|e| e <= now).unwrap_or(false)
                    && !(c.name == name
                        && c.domain == domain
                        && c.path == path
                        && c.partition_key.as_deref() == partition_key)
            })
            .collect();
        let mut changes = Vec::new();
        for cookie in &expired {
            if self
                .jar_mut(store)
                .remove_identity(
                    &cookie.name,
                    &cookie.domain,
                    &cookie.path,
                    cookie.partition_key.as_deref(),
                )
                .is_some()
            {
                changes.push(CookieChange {
                    removed: true,
                    cookie: ExtCookie::from_jar(cookie, store),
                    cause: ChangeCause::Expired,
                });
            }
        }
        changes
    }

    pub fn remove(
        &mut self,
        caller: &CookieCaller,
        details: &RemoveDetails,
        now: i64,
    ) -> Result<RemoveOutcome, String> {
        let store = self.resolve_store(caller, details.store_id.as_deref())?;
        let parsed = parse_cookie_url(&details.url, "cookies.remove")?;
        Self::require_url_access(caller, &parsed)?;
        let cookies = self.jar(store).snapshot();
        let mut candidates = Vec::new();
        for cookie in Self::url_candidates(&cookies, &parsed, now) {
            if cookie.name == details.name && Self::partition_matches(&details.partition, cookie)? {
                candidates.push(cookie.clone());
            }
        }
        candidates.sort_by(|a, b| b.path.len().cmp(&a.path.len()).then(a.seq.cmp(&b.seq)));
        let Some(target) = candidates.into_iter().next() else {
            return Ok(RemoveOutcome {
                details: None,
                changes: Vec::new(),
            });
        };
        if !Self::cookie_visible(caller, &target.domain, &target.path, target.secure) {
            return Err(format!(
                "no granted host permission covers cookie domain {}",
                target.domain
            ));
        }
        let mut changes = self.purge_store_except(
            store,
            now,
            &target.name,
            &target.domain,
            &target.path,
            target.partition_key.as_deref(),
        );
        let removed = self.jar_mut(store).remove_identity(
            &target.name,
            &target.domain,
            &target.path,
            target.partition_key.as_deref(),
        );
        match removed {
            Some(cookie) => {
                changes.push(CookieChange {
                    removed: true,
                    cookie: ExtCookie::from_jar(&cookie, store),
                    cause: ChangeCause::Explicit,
                });
                Ok(RemoveOutcome {
                    details: Some((
                        details.url.clone(),
                        details.name.clone(),
                        store.label().to_string(),
                    )),
                    changes,
                })
            }
            None => Ok(RemoveOutcome {
                details: None,
                changes,
            }),
        }
    }

    // -- persistence (normal store only, ever)

    pub fn serialize(&self, now: i64) -> String {
        format!(
            "# crabby-extension-cookies v1\n{}",
            self.normal.serialize(now)
        )
    }

    pub fn deserialize(text: &str, now: i64) -> Result<ExtensionCookies, String> {
        if text.len() > MAX_COOKIE_STATE_BYTES {
            return Err("persisted cookie state is past the size cap".into());
        }
        let body = text
            .strip_prefix("# crabby-extension-cookies v1\n")
            .ok_or_else(|| "persisted cookie state has an unknown header".to_string())?;
        if body.lines().count() > crate::netstate::MAX_COOKIES + 1 {
            return Err("persisted cookie state carries too many cookies".into());
        }
        // The jar loader re-validates every line against the
        // wire invariants; incognito/session state is not in
        // the format at all.
        Ok(ExtensionCookies {
            normal: CookieJar::deserialize(body, now),
            incognito: CookieJar::new(),
            tabs: BTreeMap::new(),
            incognito_open: false,
        })
    }
}

fn quote_value(value: &str) -> String {
    if value.contains(' ') || value.contains(',') {
        format!("\"{value}\"")
    } else {
        value.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extensions::parse_match_pattern;

    const NOW: i64 = 1_700_000_000;

    fn patterns(raw: &[&str]) -> Vec<MatchPattern> {
        raw.iter()
            .map(|r| parse_match_pattern(r).unwrap())
            .collect()
    }
    fn caller<'a>(p: &'a [MatchPattern]) -> CookieCaller<'a> {
        CookieCaller {
            granted_host_patterns: p,
            incognito_allowed: true,
        }
    }
    fn set(url: &str, name: &str, value: &str) -> SetDetails {
        SetDetails {
            url: url.into(),
            name: Some(name.into()),
            value: Some(value.into()),
            ..SetDetails::default()
        }
    }

    #[test]
    fn set_get_round_trip_host_only_and_domain() {
        let p = patterns(&["https://*.example.com/*"]);
        let c = caller(&p);
        let mut store = ExtensionCookies::new();
        let out = store
            .set(&c, &set("https://sub.example.com/a/b", "sid", "v1"), NOW)
            .unwrap();
        let cookie = out.cookie.unwrap();
        assert_eq!(cookie.domain, "sub.example.com");
        assert!(cookie.host_only);
        assert_eq!(cookie.path, "/a");
        assert!(cookie.session);
        assert_eq!(cookie.expiration_date, None);
        assert_eq!(cookie.same_site, ExtSameSite::Unspecified);
        assert_eq!(cookie.store_id, "0");
        assert_eq!(out.changes.len(), 1);
        assert_eq!(out.changes[0].cause, ChangeCause::Explicit);
        assert!(!out.changes[0].removed);

        let mut d = set("https://sub.example.com/", "wide", "v2");
        d.domain = Some(".example.com".into());
        d.path = Some("/".into());
        d.secure = true;
        d.http_only = true;
        d.expiration_date = Some((NOW + 3600) as f64);
        d.same_site = Some(ExtSameSite::Strict);
        let wide = store.set(&c, &d, NOW).unwrap().cookie.unwrap();
        assert_eq!(wide.domain, ".example.com");
        assert!(!wide.host_only);
        assert!(!wide.session);
        assert_eq!(wide.expiration_date, Some((NOW + 3600) as f64));
        assert_eq!(wide.same_site, ExtSameSite::Strict);

        // get: longest path wins, host-only stays on its host.
        let got = store
            .get(
                &c,
                &GetDetails {
                    url: "https://sub.example.com/a/x".into(),
                    name: "sid".into(),
                    ..Default::default()
                },
                NOW,
            )
            .unwrap()
            .unwrap();
        assert_eq!(got.value, "v1");
        assert!(store
            .get(
                &c,
                &GetDetails {
                    url: "https://example.com/a/x".into(),
                    name: "sid".into(),
                    ..Default::default()
                },
                NOW
            )
            .unwrap()
            .is_none());
        let got_wide = store
            .get(
                &c,
                &GetDetails {
                    url: "https://other.example.com/".into(),
                    name: "wide".into(),
                    ..Default::default()
                },
                NOW,
            )
            .unwrap()
            .unwrap();
        assert_eq!(got_wide.value, "v2");
    }

    #[test]
    fn host_access_gates_everything() {
        let p = patterns(&["https://sub.example.com/*"]);
        let c = caller(&p);
        let mut store = ExtensionCookies::new();
        // No pattern for example.com itself.
        assert!(store
            .set(&c, &set("https://example.com/", "a", "1"), NOW)
            .is_err());
        // Domain cookie broader than the grant is refused.
        let mut d = set("https://sub.example.com/", "a", "1");
        d.domain = Some("example.com".into());
        let err = store.set(&c, &d, NOW).unwrap_err();
        assert!(err.contains("host permission"), "{err}");
        // Seed a domain cookie directly in the jar; the narrow
        // grant must not see it through get/getAll/onChanged.
        store.normal_jar_mut().store_from_header(
            "https://example.com/",
            "wide=1; Domain=example.com; Path=/",
            &CookieContext::default(),
            NOW,
        );
        store
            .set(&c, &set("https://sub.example.com/", "own", "2"), NOW)
            .unwrap();
        assert!(store
            .get(
                &c,
                &GetDetails {
                    url: "https://sub.example.com/".into(),
                    name: "wide".into(),
                    ..Default::default()
                },
                NOW
            )
            .unwrap()
            .is_none());
        let all = store.get_all(&c, &GetAllDetails::default(), NOW).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].name, "own");
        assert!(store
            .get_all(
                &c,
                &GetAllDetails {
                    domain: Some("example.com".into()),
                    ..Default::default()
                },
                NOW
            )
            .is_err());
        let change = CookieChange {
            removed: false,
            cookie: all[0].clone(),
            cause: ChangeCause::Explicit,
        };
        assert!(ExtensionCookies::change_visible(&c, &change));
        let mut wide_change = change.clone();
        wide_change.cookie.domain = ".example.com".into();
        wide_change.cookie.host_only = false;
        assert!(!ExtensionCookies::change_visible(&c, &wide_change));
    }

    #[test]
    fn get_all_filters() {
        let p = patterns(&["*://*.example.com/*", "https://other.test/*"]);
        let c = caller(&p);
        let mut store = ExtensionCookies::new();
        let mut a = set("https://sub.example.com/foo/", "a", "1");
        a.secure = true;
        a.expiration_date = Some((NOW + 100) as f64);
        store.set(&c, &a, NOW).unwrap();
        let mut b = set("https://sub.example.com/bar/", "b", "2");
        b.path = Some("/bar".into());
        store.set(&c, &b, NOW).unwrap();
        let mut d = set("https://example.com/", "a", "3");
        d.domain = Some("example.com".into());
        store.set(&c, &d, NOW).unwrap();
        store
            .set(&c, &set("https://other.test/", "a", "4"), NOW)
            .unwrap();

        let by_name = store
            .get_all(
                &c,
                &GetAllDetails {
                    name: Some("a".into()),
                    ..Default::default()
                },
                NOW,
            )
            .unwrap();
        assert_eq!(by_name.len(), 3);
        let by_domain = store
            .get_all(
                &c,
                &GetAllDetails {
                    domain: Some("example.com".into()),
                    ..Default::default()
                },
                NOW,
            )
            .unwrap();
        assert_eq!(by_domain.len(), 3);
        let by_path = store
            .get_all(
                &c,
                &GetAllDetails {
                    path: Some("/foo".into()),
                    ..Default::default()
                },
                NOW,
            )
            .unwrap();
        assert_eq!(by_path.len(), 1);
        let secure = store
            .get_all(
                &c,
                &GetAllDetails {
                    secure: Some(true),
                    ..Default::default()
                },
                NOW,
            )
            .unwrap();
        assert_eq!(secure.len(), 1);
        let session = store
            .get_all(
                &c,
                &GetAllDetails {
                    session: Some(true),
                    ..Default::default()
                },
                NOW,
            )
            .unwrap();
        assert_eq!(session.len(), 3);
        let by_url = store
            .get_all(
                &c,
                &GetAllDetails {
                    url: Some("https://sub.example.com/foo/x".into()),
                    ..Default::default()
                },
                NOW,
            )
            .unwrap();
        // a (path /foo) + domain a (path /); b is /bar-scoped out.
        assert_eq!(by_url.len(), 2);
        assert!(store
            .get_all(
                &c,
                &GetAllDetails {
                    url: Some("https://nope.test/".into()),
                    ..Default::default()
                },
                NOW
            )
            .is_err());
        assert!(store
            .get_all(
                &c,
                &GetAllDetails {
                    path: Some("relative".into()),
                    ..Default::default()
                },
                NOW
            )
            .is_err());
    }

    #[test]
    fn overwrite_expired_and_remove_causes() {
        let p = patterns(&["https://example.com/*"]);
        let c = caller(&p);
        let mut store = ExtensionCookies::new();
        store
            .set(&c, &set("https://example.com/", "a", "1"), NOW)
            .unwrap();
        let out = store
            .set(&c, &set("https://example.com/", "a", "2"), NOW)
            .unwrap();
        assert_eq!(out.changes.len(), 2);
        assert_eq!(out.changes[0].cause, ChangeCause::Overwrite);
        assert!(out.changes[0].removed);
        assert_eq!(out.changes[0].cookie.value, "1");
        assert_eq!(out.changes[1].cause, ChangeCause::Explicit);
        // Expired set over the live cookie: expired_overwrite.
        let mut d = set("https://example.com/", "a", "3");
        d.expiration_date = Some((NOW - 10) as f64);
        let out = store.set(&c, &d, NOW).unwrap();
        assert!(out.cookie.is_none());
        assert_eq!(out.changes.len(), 1);
        assert_eq!(out.changes[0].cause, ChangeCause::ExpiredOverwrite);
        // Expired set with nothing there: silent no-op.
        let out = store.set(&c, &d, NOW).unwrap();
        assert!(out.cookie.is_none() && out.changes.is_empty());
        // Remove echoes details once, then null.
        store
            .set(&c, &set("https://example.com/", "b", "1"), NOW)
            .unwrap();
        let rm = store
            .remove(
                &c,
                &RemoveDetails {
                    url: "https://example.com/".into(),
                    name: "b".into(),
                    ..Default::default()
                },
                NOW,
            )
            .unwrap();
        assert_eq!(
            rm.details,
            Some(("https://example.com/".into(), "b".into(), "0".into()))
        );
        assert_eq!(rm.changes[0].cause, ChangeCause::Explicit);
        let rm = store
            .remove(
                &c,
                &RemoveDetails {
                    url: "https://example.com/".into(),
                    name: "b".into(),
                    ..Default::default()
                },
                NOW,
            )
            .unwrap();
        assert!(rm.details.is_none());
    }

    #[test]
    fn expiry_purge_and_eviction_causes() {
        let p = patterns(&["https://example.com/*"]);
        let c = caller(&p);
        let mut store = ExtensionCookies::new();
        let mut d = set("https://example.com/", "short", "1");
        d.expiration_date = Some((NOW + 10) as f64);
        store.set(&c, &d, NOW).unwrap();
        store
            .set(&c, &set("https://example.com/", "keep", "2"), NOW)
            .unwrap();
        let changes = store.purge_expired(NOW + 20);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].cause, ChangeCause::Expired);
        assert_eq!(changes[0].cookie.name, "short");
        // Per-domain cap eviction surfaces as evicted records.
        let mut last = None;
        for i in 0..(crate::netstate::MAX_COOKIES_PER_DOMAIN + 5) {
            last = Some(
                store
                    .set(&c, &set("https://example.com/", &format!("c{i}"), "x"), NOW)
                    .unwrap(),
            );
        }
        let last = last.unwrap();
        assert!(last
            .changes
            .iter()
            .any(|ch| ch.cause == ChangeCause::Evicted && ch.removed));
        assert!(store.normal_jar().len() <= crate::netstate::MAX_COOKIES_PER_DOMAIN);
    }

    #[test]
    fn incognito_store_isolation_and_stores_listing() {
        let p = patterns(&["https://example.com/*"]);
        let c = caller(&p);
        let mut store = ExtensionCookies::new();
        store
            .set(&c, &set("https://example.com/", "a", "normal"), NOW)
            .unwrap();
        // Incognito store not listed until a session opens.
        assert_eq!(store.get_all_cookie_stores(&c).len(), 1);
        store.register_tab(7, false).unwrap();
        store.register_tab(9, true).unwrap();
        let stores = store.get_all_cookie_stores(&c);
        assert_eq!(stores.len(), 2);
        assert_eq!(stores[0].tab_ids, vec![7]);
        assert_eq!(stores[1].id, "1");
        assert_eq!(stores[1].tab_ids, vec![9]);
        assert_eq!(store.store_for_tab(9), Some(CookieStoreId::Incognito));

        let mut d = set("https://example.com/", "a", "secret");
        d.store_id = Some("1".into());
        store.set(&c, &d, NOW).unwrap();
        let normal = store
            .get(
                &c,
                &GetDetails {
                    url: "https://example.com/".into(),
                    name: "a".into(),
                    ..Default::default()
                },
                NOW,
            )
            .unwrap()
            .unwrap();
        assert_eq!(normal.value, "normal");
        let incog = store
            .get(
                &c,
                &GetDetails {
                    url: "https://example.com/".into(),
                    name: "a".into(),
                    store_id: Some("1".into()),
                    ..Default::default()
                },
                NOW,
            )
            .unwrap()
            .unwrap();
        assert_eq!(incog.value, "secret");
        assert_eq!(incog.store_id, "1");
        // Not incognito-allowed: store refused and unlisted.
        let denied = CookieCaller {
            granted_host_patterns: &p,
            incognito_allowed: false,
        };
        assert!(store
            .get(
                &denied,
                &GetDetails {
                    url: "https://example.com/".into(),
                    name: "a".into(),
                    store_id: Some("1".into()),
                    ..Default::default()
                },
                NOW
            )
            .is_err());
        assert_eq!(store.get_all_cookie_stores(&denied).len(), 1);
        assert!(store
            .set(
                &c,
                &SetDetails {
                    store_id: Some("9".into()),
                    ..set("https://example.com/", "x", "y")
                },
                NOW
            )
            .is_err());
        // Ending the session destroys the incognito jar.
        let changes = store.end_incognito_session();
        assert_eq!(changes.len(), 1);
        assert!(store.incognito_jar().is_empty());
        assert_eq!(store.get_all_cookie_stores(&c).len(), 1);
        assert!(store.register_tab(-1, false).is_err());
    }

    #[test]
    fn same_site_and_prefix_rules() {
        let p = patterns(&["*://example.com/*"]);
        let c = caller(&p);
        let mut store = ExtensionCookies::new();
        let mut d = set("https://example.com/", "a", "1");
        d.same_site = Some(ExtSameSite::NoRestriction);
        assert!(store.set(&c, &d, NOW).is_err());
        d.secure = true;
        let cookie = store.set(&c, &d, NOW).unwrap().cookie.unwrap();
        assert_eq!(cookie.same_site, ExtSameSite::NoRestriction);
        let mut d = set("https://example.com/", "b", "1");
        d.same_site = Some(ExtSameSite::Lax);
        assert_eq!(
            store.set(&c, &d, NOW).unwrap().cookie.unwrap().same_site,
            ExtSameSite::Lax
        );
        // Secure from http, __Host- violations, public suffix.
        let mut d = set("http://example.com/", "s", "1");
        d.secure = true;
        assert!(store.set(&c, &d, NOW).is_err());
        assert!(store
            .set(&c, &set("https://example.com/", "__Host-a", "1"), NOW)
            .is_err());
        let mut d = set("https://example.com/", "__Host-a", "1");
        d.secure = true;
        d.path = Some("/".into());
        assert!(store.set(&c, &d, NOW).is_ok());
        let p2 = patterns(&["https://*.github.io/*"]);
        let c2 = caller(&p2);
        let mut d = set("https://user.github.io/", "a", "1");
        d.domain = Some("github.io".into());
        assert!(store.set(&c2, &d, NOW).is_err());
        // Domain that does not match the url host.
        let mut d = set("https://example.com/", "a", "1");
        d.domain = Some("other.com".into());
        assert!(store.set(&c, &d, NOW).is_err());
    }

    #[test]
    fn partitioned_cookies() {
        let p = patterns(&["https://*.example.com/*", "https://embed.test/*"]);
        let c = caller(&p);
        let mut store = ExtensionCookies::new();
        let mut d = set("https://embed.test/", "chip", "1");
        d.secure = true;
        d.partition_key = Some(Some(PartitionKeyInput {
            top_level_site: "https://news.example.com".into(),
            has_cross_site_ancestor: Some(true),
        }));
        let cookie = store.set(&c, &d, NOW).unwrap().cookie.unwrap();
        let key = cookie.partition_key.clone().unwrap();
        assert_eq!(key.top_level_site, "https://example.com");
        assert!(key.has_cross_site_ancestor);
        // Unpartitioned sibling coexists.
        let mut d2 = set("https://embed.test/", "chip", "2");
        d2.secure = true;
        store.set(&c, &d2, NOW).unwrap();
        let all = store
            .get_all(
                &c,
                &GetAllDetails {
                    name: Some("chip".into()),
                    ..Default::default()
                },
                NOW,
            )
            .unwrap();
        assert_eq!(all.len(), 2);
        let unpart = store
            .get_all(
                &c,
                &GetAllDetails {
                    name: Some("chip".into()),
                    partition: PartitionFilter::Unpartitioned,
                    ..Default::default()
                },
                NOW,
            )
            .unwrap();
        assert_eq!(unpart.len(), 1);
        assert_eq!(unpart[0].value, "2");
        let keyed = store
            .get_all(
                &c,
                &GetAllDetails {
                    name: Some("chip".into()),
                    partition: PartitionFilter::Key {
                        top_level_site: Some("https://example.com".into()),
                        has_cross_site_ancestor: Some(true),
                    },
                    ..Default::default()
                },
                NOW,
            )
            .unwrap();
        assert_eq!(keyed.len(), 1);
        assert_eq!(keyed[0].value, "1");
        // Partitioned without Secure, bad topLevelSite, wrong
        // ancestor flag all refuse.
        let mut bad = set("https://embed.test/", "x", "1");
        bad.partition_key = Some(Some(PartitionKeyInput {
            top_level_site: "https://example.com".into(),
            has_cross_site_ancestor: None,
        }));
        assert!(store.set(&c, &bad, NOW).is_err());
        bad.secure = true;
        bad.partition_key = Some(Some(PartitionKeyInput {
            top_level_site: "https://example.com/path".into(),
            has_cross_site_ancestor: None,
        }));
        assert!(store.set(&c, &bad, NOW).is_err());
        bad.partition_key = Some(Some(PartitionKeyInput {
            top_level_site: "https://example.com".into(),
            has_cross_site_ancestor: Some(false),
        }));
        assert!(store.set(&c, &bad, NOW).is_err());
        // Remove only the partitioned one.
        let rm = store
            .remove(
                &c,
                &RemoveDetails {
                    url: "https://embed.test/".into(),
                    name: "chip".into(),
                    partition: PartitionFilter::Key {
                        top_level_site: Some("https://example.com".into()),
                        has_cross_site_ancestor: None,
                    },
                    ..Default::default()
                },
                NOW,
            )
            .unwrap();
        assert!(rm.details.is_some());
        let left = store
            .get_all(
                &c,
                &GetAllDetails {
                    name: Some("chip".into()),
                    ..Default::default()
                },
                NOW,
            )
            .unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].value, "2");
    }

    #[test]
    fn hostile_inputs_refuse() {
        let p = patterns(&["https://example.com/*"]);
        let c = caller(&p);
        let mut store = ExtensionCookies::new();
        for name in ["", "a b", "a;b", "a=b", "a\nb", "é"] {
            assert!(
                store
                    .set(&c, &set("https://example.com/", name, "1"), NOW)
                    .is_err(),
                "{name:?}"
            );
        }
        for value in ["a;b", "a\nb", "\"quoted\"", " lead", "trail "] {
            assert!(
                store
                    .set(&c, &set("https://example.com/", "a", value), NOW)
                    .is_err(),
                "{value:?}"
            );
        }
        assert!(store
            .set(
                &c,
                &set("https://example.com/", "a", &"x".repeat(5000)),
                NOW
            )
            .is_err());
        assert!(store
            .set(&c, &set("file:///etc/passwd", "a", "1"), NOW)
            .is_err());
        assert!(store.set(&c, &set("not a url", "a", "1"), NOW).is_err());
        let mut d = set("https://example.com/", "a", "1");
        d.expiration_date = Some(f64::NAN);
        assert!(store.set(&c, &d, NOW).is_err());
        d.expiration_date = Some(-5.0);
        assert!(store.set(&c, &d, NOW).is_err());
        d.expiration_date = None;
        d.path = Some("relative".into());
        assert!(store.set(&c, &d, NOW).is_err());
        d.path = None;
        d.domain = Some("*.example.com".into());
        assert!(store.set(&c, &d, NOW).is_err());
        // Values with spaces round-trip through jar quoting.
        let cookie = store
            .set(&c, &set("https://example.com/", "sp", "a b c"), NOW)
            .unwrap()
            .cookie
            .unwrap();
        assert_eq!(cookie.value, "a b c");
    }

    #[test]
    fn persistence_normal_only_revalidated() {
        let p = patterns(&["https://example.com/*"]);
        let c = caller(&p);
        let mut store = ExtensionCookies::new();
        let mut d = set("https://example.com/", "persist", "keepme");
        d.expiration_date = Some((NOW + 3600) as f64);
        store.set(&c, &d, NOW).unwrap();
        store
            .set(
                &c,
                &set("https://example.com/", "sess", "sessionsecret"),
                NOW,
            )
            .unwrap();
        let mut d = set("https://example.com/", "incog", "incognitosecret");
        d.store_id = Some("1".into());
        d.expiration_date = Some((NOW + 3600) as f64);
        store.set(&c, &d, NOW).unwrap();
        let text = store.serialize(NOW);
        assert!(text.contains("keepme"));
        assert!(!text.contains("sessionsecret"));
        assert!(!text.contains("incognitosecret"));
        let restored = ExtensionCookies::deserialize(&text, NOW).unwrap();
        assert_eq!(restored.normal_jar().len(), 1);
        assert!(restored.incognito_jar().is_empty());
        // Tampered / oversized / wrong-header state refuses or
        // re-validates line by line.
        assert!(ExtensionCookies::deserialize("garbage", NOW).is_err());
        assert!(
            ExtensionCookies::deserialize(&"x".repeat(MAX_COOKIE_STATE_BYTES + 1), NOW).is_err()
        );
        let tampered = format!(
            "{text}evil\tv\tco.uk\t0\t/\t0\t0\tlax\t{}\t-\t0\t1\n",
            NOW + 3600
        );
        let restored = ExtensionCookies::deserialize(&tampered, NOW).unwrap();
        assert_eq!(restored.normal_jar().len(), 1);
    }

    #[test]
    fn seeded_hostile_sweep_invariants() {
        // Deterministic LCG sweep: random sets/gets/removes
        // across granted and ungranted hosts, both stores.
        // Invariants: nothing ungranted is ever returned,
        // incognito never leaks into persistence, no panics.
        let p = patterns(&["https://*.example.com/*"]);
        let c = caller(&p);
        let mut store = ExtensionCookies::new();
        let hosts = [
            "example.com",
            "sub.example.com",
            "evil.test",
            "example.com.evil.test",
        ];
        let mut state: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u32
        };
        for step in 0..2_000u32 {
            let host = hosts[(next() % hosts.len() as u32) as usize];
            let name = format!("n{}", next() % 8);
            let url = format!("https://{host}/p{}", next() % 3);
            match next() % 4 {
                0 => {
                    let mut d = set(&url, &name, &format!("v{step}"));
                    if next() % 2 == 0 {
                        d.store_id = Some("1".into());
                    }
                    if next() % 3 == 0 {
                        d.domain = Some("example.com".into());
                    }
                    if next() % 4 == 0 {
                        d.expiration_date = Some((NOW + (next() % 200) as i64 - 50) as f64);
                    }
                    let _ = store.set(&c, &d, NOW);
                }
                1 => {
                    if let Ok(Some(cookie)) = store.get(
                        &c,
                        &GetDetails {
                            url: url.clone(),
                            name: name.clone(),
                            ..Default::default()
                        },
                        NOW,
                    ) {
                        assert!(cookie.bare_domain().ends_with("example.com"), "{cookie:?}");
                    }
                }
                2 => {
                    let all = store.get_all(&c, &GetAllDetails::default(), NOW).unwrap();
                    for cookie in &all {
                        assert!(cookie.bare_domain().ends_with("example.com"), "{cookie:?}");
                        assert_eq!(cookie.store_id, "0");
                    }
                }
                _ => {
                    let _ = store.remove(
                        &c,
                        &RemoveDetails {
                            url,
                            name,
                            ..Default::default()
                        },
                        NOW,
                    );
                }
            }
        }
        let text = store.serialize(NOW);
        for cookie in store.incognito_jar().snapshot() {
            assert!(
                !text.contains(&cookie.value)
                    || store
                        .normal_jar()
                        .snapshot()
                        .iter()
                        .any(|n| n.value == cookie.value)
            );
        }
        let restored = ExtensionCookies::deserialize(&text, NOW).unwrap();
        assert!(restored.incognito_jar().is_empty());
    }
}
