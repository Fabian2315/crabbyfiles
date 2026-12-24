//! Real cookie jar and HTTP cache for the engine (pure Rust, no
//! new dependencies). This replaces the old modeled counters:
//! `Set-Cookie` response headers are stored, matching cookies are
//! sent back, `document.cookie` reads/writes the same jar, and
//! cacheable GET responses are reused or revalidated with
//! ETag / Last-Modified instead of always refetching.
//!
//! Honest limits, labeled rather than hidden:
//! * Same-site computation uses the curated Public Suffix List
//!   subset in [`crate::public_suffix`]: `a.example.co.uk` and
//!   `b.example.co.uk` are the same site, `Domain=co.uk` (or any
//!   listed public suffix, incl. private ones like `github.io`)
//!   is rejected, and tenant subdomains of private suffixes are
//!   separate sites. Unlisted multi-label registries fall back
//!   to the last-two-labels rule (see that module's limits).
//! * Multi-variant `Vary` secondary keys are real (RFC 9111
//!   4.1): several stored responses per URI, selected by the
//!   stored selecting request-header values, capped at
//!   [`MAX_VARIANTS_PER_URL`] variants / [`MAX_VARY_FIELDS`]
//!   fields (labeled subset caps). `Vary: *` is never stored,
//!   and neither is a response varying on `Cookie` /
//!   `Authorization` (selecting values would persist
//!   credentials); an unstoreable `Vary` also purges the URI's
//!   existing variants, fail-closed. Served entries carry a
//!   synthesized `Age` (resident time + corrected initial age),
//!   never the stored value replayed as-is.
//! * Responses to authorized requests are stored/reused only
//!   under the RFC 9111 section 3.5 exceptions (`public`,
//!   `s-maxage`, or `must-revalidate` in the response).
//! * `stale-while-revalidate` / `stale-if-error` (RFC 5861),
//!   request `Cache-Control` (RFC 9111 5.2.1, plus legacy
//!   `Pragma: no-cache`), and fetch() cache modes are modeled
//!   in [`HttpCache::decide`]. Because fetch is synchronous,
//!   stale-while-revalidate serves the stale entry and then
//!   revalidates before returning (the caller still gets the
//!   stale body; the next request gets the refreshed entry),
//!   rather than on a background thread. `must-revalidate`
//!   and response `no-cache` forbid serving stale at all.
//! * SameSite is schemeful (2026-12-22): the site is
//!   (scheme, registrable domain), so an http top-level and an
//!   https subresource on one registrable domain are cross-site
//!   (Strict withheld, third-party block applies), as are an
//!   https page and an http subresource. A caller that does not
//!   supply the top-level scheme falls back to the host-only
//!   comparison (the engine always supplies it). The
//!   Lax-Allow-Unsafe grace window is modeled: a Lax-by-default
//!   cookie (no explicit `SameSite` attribute) set within
//!   [`LAX_ALLOW_UNSAFE_SECS`] is sent on a cross-site top-level
//!   unsafe-method navigation (the form-POST login flow);
//!   explicit `SameSite=Lax` never gets the grace. A top-level
//!   navigation target is first-party for the third-party
//!   block (its cookies are sent/stored per SameSite against
//!   the initiator), matching real browsers.
//! * Cache/cookie persistence is opt-in via a directory the shell
//!   supplies ([`NetState::open`]); the default process state is
//!   in-memory only, so nothing is written to disk silently.
//! * CHIPS partitioned cookies are real: `Partitioned` requires
//!   `Secure` from a trustworthy origin, the cookie is keyed by
//!   the schemeful top-level site, is stored/sent in third-party contexts
//!   despite the third-party block (that is the point of CHIPS),
//!   and is only ever sent back under the same top-level site.
//!   Cookie prefixes beyond `__Secure-`/`__Host-` enforcement
//!   are not modeled.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::public_suffix::{is_public_suffix, site_of_host};
use crate::transport_security::HstsStore;
use crate::url::{parse_absolute, ParsedUrl};

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ------------------------------------------------------------------ dates

/// Days since 1970-01-01 for a civil date (Howard Hinnant's
/// algorithm), so HTTP-date parsing needs no date crate.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];

/// Parse an HTTP date (IMF-fixdate, plus the obsolete RFC 850 and
/// asctime shapes servers still emit for `Expires`). Returns unix
/// seconds (UTC). Two-digit years follow RFC 6265's window.
pub fn parse_http_date(s: &str) -> Option<i64> {
    let s = s.trim();
    // RFC 850 uses dashes (Sunday, 06-Nov-94 ...); IMF-fixdate and
    // asctime use spaces. The dash form is the only one with a
    // two-digit year before the time, so parse it positionally.
    let tokens: Vec<&str> = s
        .split(|c: char| c == ' ' || c == ',' || c == '-' || c == ':')
        .filter(|t| !t.is_empty())
        .collect();
    let month_of = |tok: &str| {
        MONTHS
            .iter()
            .position(|name| name.eq_ignore_ascii_case(tok))
            .map(|m| m as i64 + 1)
    };
    let num = |tok: &str| -> Option<i64> {
        if tok.bytes().all(|b| b.is_ascii_digit()) {
            tok.parse().ok()
        } else {
            None
        }
    };
    let (day, month, year, time): (i64, i64, i64, Vec<i64>) = if s.contains('-') {
        // weekday day month yy hh mm ss GMT
        let mut it = tokens
            .iter()
            .filter(|t| month_of(t).is_some() || num(t).is_some());
        let day = num(it.next()?)?;
        let month = month_of(it.next()?)?;
        let yy = num(it.next()?)?;
        let year = if yy > 99 {
            yy
        } else if yy >= 70 {
            1900 + yy
        } else {
            2000 + yy
        };
        let time: Vec<i64> = it.filter_map(|t| num(t)).collect();
        (day, month, year, time)
    } else {
        let mut day = None;
        let mut month = None;
        let mut year = None;
        let mut time: Vec<i64> = Vec::new();
        let mut prev_was_month = false;
        for tok in &tokens {
            if let Some(m) = month_of(tok) {
                month = Some(m);
                prev_was_month = true;
                continue;
            }
            if let Some(n) = num(tok) {
                if tok.len() == 4 {
                    year = Some(n);
                } else if prev_was_month && day.is_some() && year.is_none() && tok.len() == 2 {
                    // IMF-fixdate with a two-digit year
                    // (`06 Nov 94 08:49:37`): RFC 6265's date
                    // parser accepts it with the 70/69 window.
                    // Position (right after the month, before
                    // any time field) is what disambiguates it
                    // from the hour.
                    year = Some(if n >= 70 { 1900 + n } else { 2000 + n });
                } else if day.is_none() {
                    day = Some(n);
                } else if time.len() < 3 {
                    time.push(n);
                } else if year.is_none() && tok.len() == 2 {
                    // asctime with a two-digit year last
                    // (`Sun Nov  6 08:49:37 94`).
                    year = Some(if n >= 70 { 1900 + n } else { 2000 + n });
                }
            }
            // Weekday names and GMT are ignored.
            prev_was_month = false;
        }
        (day?, month?, year?, time)
    };
    // Reject impossible calendar dates instead of rolling them
    // over (31 Feb is not 3 Mar): an invalid `Expires` must be
    // ignored by the caller, not silently become a later date.
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if !(1..=days_in_month).contains(&day) {
        return None;
    }
    if year < 1970 {
        // Expires before the epoch means "delete".
        return Some(-1);
    }
    if year > 9999 {
        return None;
    }
    let (h, mi, sec) = (
        *time.first().unwrap_or(&0),
        *time.get(1).unwrap_or(&0),
        *time.get(2).unwrap_or(&0),
    );
    if h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86400 + h * 3600 + mi * 60 + sec.min(59))
}

/// Format unix seconds as IMF-fixdate (for `If-Modified-Since`
/// round-trips and tests).
pub fn format_http_date(unix: i64) -> String {
    let days = unix.div_euclid(86400);
    let secs = unix.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        WEEKDAYS[days.rem_euclid(7) as usize],
        d,
        MONTHS[(m - 1) as usize],
        y,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

// ------------------------------------------------------------------ cookies

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SameSite {
    Strict,
    Lax,
    None,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub host_only: bool,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: SameSite,
    /// CHIPS partition key: the top-level site this cookie is
    /// partitioned under. `None` = unpartitioned.
    pub partition_key: Option<String>,
    /// Unix seconds; `None` = session cookie.
    pub expires_at: Option<i64>,
    /// Insertion order, for RFC 6265 send-ordering.
    pub seq: u64,
    /// Unix seconds when this cookie was last set/refreshed by
    /// its origin. Drives the Lax-Allow-Unsafe grace window.
    /// `0` = unknown (restored from a pre-v3 profile file),
    /// which never earns the grace.
    pub set_at: i64,
    /// Whether the origin sent an explicit `SameSite`
    /// attribute. Lax-by-default cookies (`false`) are the
    /// only ones eligible for the Lax-Allow-Unsafe grace.
    pub same_site_explicit: bool,
}

/// Lax-Allow-Unsafe grace window (Chrome: two minutes). A
/// Lax-by-default cookie younger than this is still sent on a
/// cross-site top-level unsafe-method navigation.
pub const LAX_ALLOW_UNSAFE_SECS: i64 = 120;

pub const MAX_COOKIES: usize = 3000;
pub const MAX_COOKIES_PER_DOMAIN: usize = 180;
pub const MAX_COOKIE_BYTES: usize = 4096;
/// Browsers cap persistent cookie lifetime (Chrome: 400 days).
pub const MAX_COOKIE_LIFETIME_SECS: i64 = 400 * 86400;

/// Context a cookie decision is made in.
#[derive(Clone, Debug)]
pub struct CookieContext {
    /// Host of the top-level document, when known. For a
    /// top-level navigation this is the *initiator* document's
    /// host (link click / form submitter), so SameSite compares
    /// against it; `None` means no initiator is known (typed
    /// navigation, the request itself is the top level).
    pub top_level_host: Option<String>,
    /// Scheme of that top-level/initiator document, for
    /// schemeful same-site. `None` = unknown; the comparison
    /// then falls back to registrable-domain only.
    pub top_level_scheme: Option<String>,
    pub top_level_navigation: bool,
    /// Safe method (GET/HEAD/OPTIONS/TRACE). Lax cookies ride
    /// cross-site top-level navigations only on safe methods;
    /// unsafe methods need the Lax-Allow-Unsafe grace.
    pub method_is_safe: bool,
    /// Privacy setting: refuse third-party cookies entirely.
    /// A top-level navigation target is first-party and is
    /// never refused by this block (SameSite still applies).
    pub block_third_party: bool,
}

impl Default for CookieContext {
    fn default() -> Self {
        CookieContext {
            top_level_host: None,
            top_level_scheme: None,
            top_level_navigation: true,
            method_is_safe: true,
            block_third_party: true,
        }
    }
}

/// Registrable domain (eTLD+1) via the curated Public Suffix
/// List subset in [`crate::public_suffix`]; IPs, localhost and
/// single labels are their own site.
pub fn site_of(host: &str) -> String {
    site_of_host(host)
}

/// Schemeful site: `(scheme, registrable domain)` serialized
/// as `scheme://domain`. This is the SameSite comparison unit
/// and the CHIPS partition key: `http://example.com` and
/// `https://example.com` are different sites.
pub fn schemeful_site(scheme: &str, host: &str) -> String {
    format!("{}://{}", scheme.to_ascii_lowercase(), site_of(host))
}

fn is_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u8>().is_ok())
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

/// RFC 6265 default-path: the request path's directory.
fn default_path(request_path: &str) -> String {
    if !request_path.starts_with('/') {
        return "/".into();
    }
    match request_path.rfind('/') {
        Some(0) | None => "/".into(),
        Some(i) => request_path[..i].to_string(),
    }
}

fn is_trustworthy(parsed: &ParsedUrl) -> bool {
    parsed.scheme == "https"
        || parsed.host == "localhost"
        || parsed.host == "127.0.0.1"
        || parsed.host == "::1"
}

#[derive(Clone, Debug, Default)]
pub struct CookieJar {
    cookies: Vec<Cookie>,
    next_seq: u64,
}

/// Per-cookie applicability shared by the normal and the
/// partitioned-only send paths. `same_site_request` is false on
/// the partitioned path: CHIPS cookies are third-party by
/// design, so SameSite does not gate them (the partition does).
fn cookie_applies(
    c: &Cookie,
    parsed: &ParsedUrl,
    ctx: &CookieContext,
    now: i64,
    for_script: bool,
    same_site_request: bool,
) -> bool {
    if c.expires_at.map(|e| e <= now).unwrap_or(false) {
        return false;
    }
    if for_script && c.http_only {
        return false;
    }
    if c.secure && !is_trustworthy(parsed) {
        return false;
    }
    let domain_ok = if c.host_only {
        parsed.host == c.domain
    } else {
        domain_matches(&parsed.host, &c.domain)
    };
    if !domain_ok || !path_matches(&parsed.path, &c.path) {
        return false;
    }
    if c.partition_key.is_some() {
        return true;
    }
    match c.same_site {
        SameSite::Strict => same_site_request,
        SameSite::Lax => {
            same_site_request
                || (ctx.top_level_navigation && ctx.method_is_safe)
                // Lax-Allow-Unsafe: only Lax-by-default cookies,
                // only freshly set, only top-level navigation.
                // A future set_at (crafted profile / clock skew)
                // earns nothing.
                || (ctx.top_level_navigation
                    && !ctx.method_is_safe
                    && !c.same_site_explicit
                    && c.set_at > 0
                    && now >= c.set_at
                    && now - c.set_at <= LAX_ALLOW_UNSAFE_SECS)
        }
        SameSite::None => true,
    }
}

impl CookieJar {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.cookies.len()
    }
    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty()
    }
    pub fn clear(&mut self) -> usize {
        let n = self.cookies.len();
        self.cookies.clear();
        n
    }
    pub fn purge_expired(&mut self, now: i64) {
        self.cookies
            .retain(|c| c.expires_at.map(|e| e > now).unwrap_or(true));
    }

    /// Owned snapshot of every cookie in insertion order.
    /// The extension-cookies model reads through this instead
    /// of reaching into jar internals; the snapshot is a copy,
    /// so callers cannot mutate jar state through it.
    pub fn snapshot(&self) -> Vec<Cookie> {
        self.cookies.clone()
    }

    /// Remove the cookie with exactly this replacement
    /// identity `(name, domain, path, partition_key)`,
    /// returning it when present. `domain` is the stored
    /// domain (no leading dot), matching [`Cookie::domain`].
    pub fn remove_identity(
        &mut self,
        name: &str,
        domain: &str,
        path: &str,
        partition_key: Option<&str>,
    ) -> Option<Cookie> {
        let index = self.cookies.iter().position(|c| {
            c.name == name
                && c.domain == domain
                && c.path == path
                && c.partition_key.as_deref() == partition_key
        })?;
        Some(self.cookies.remove(index))
    }

    /// Schemeful cross-site: different registrable domain, or
    /// same domain under a different scheme than the top-level
    /// document. Unknown top-level scheme falls back to the
    /// domain-only comparison.
    fn is_cross_site(&self, parsed: &ParsedUrl, ctx: &CookieContext) -> bool {
        match &ctx.top_level_host {
            Some(top) => {
                site_of(top) != site_of(&parsed.host)
                    || ctx
                        .top_level_scheme
                        .as_deref()
                        .is_some_and(|scheme| !scheme.eq_ignore_ascii_case(&parsed.scheme))
            }
            None => false,
        }
    }

    /// Third-party for the privacy block: cross-site *and* not
    /// a top-level navigation. The navigation target becomes
    /// the new top level, so its cookies are first-party --
    /// sent and stored under SameSite rules against the
    /// initiator, never refused wholesale by the block.
    fn is_third_party(&self, parsed: &ParsedUrl, ctx: &CookieContext) -> bool {
        !ctx.top_level_navigation && self.is_cross_site(parsed, ctx)
    }

    /// Store one `Set-Cookie` header value received from `url`.
    /// Returns true when a cookie was stored or deleted.
    pub fn store_from_header(
        &mut self,
        url: &str,
        header: &str,
        ctx: &CookieContext,
        now: i64,
    ) -> bool {
        self.store_inner(url, header, ctx, now, false)
    }

    /// `document.cookie = "..."` write: same parsing, but a script
    /// may not create HttpOnly cookies and cannot overwrite one.
    pub fn store_from_script(&mut self, url: &str, header: &str, now: i64) -> bool {
        let ctx = CookieContext::default();
        self.store_inner(url, header, &ctx, now, true)
    }

    fn store_inner(
        &mut self,
        url: &str,
        header: &str,
        ctx: &CookieContext,
        now: i64,
        from_script: bool,
    ) -> bool {
        let Some(parsed) = parse_absolute(url) else {
            return false;
        };
        if !matches!(parsed.scheme.as_str(), "http" | "https") {
            return false;
        }
        let mut parts = header.split(';');
        let Some(first) = parts.next() else {
            return false;
        };
        let Some((name, value)) = first.split_once('=') else {
            return false;
        };
        let name = name.trim().to_string();
        let mut value = value.trim().to_string();
        if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
            value = value[1..value.len() - 1].to_string();
        }
        // Cookie names are HTTP tokens (RFC 6265bis): separators
        // such as `()<>@,;:\"/[]?={}` can never be a name, and
        // accepting one would emit an ambiguous `Cookie:` header.
        if name.is_empty()
            || name.chars().any(|c| {
                c.is_control()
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
            || value.chars().any(|c| c.is_control() || c == ';')
            || name.len() + value.len() > MAX_COOKIE_BYTES
        {
            return false;
        }

        let mut domain_attr: Option<String> = None;
        let mut path_attr: Option<String> = None;
        let mut max_age: Option<i64> = None;
        let mut expires: Option<i64> = None;
        let mut secure = false;
        let mut http_only = false;
        let mut same_site: Option<SameSite> = None;
        let mut partitioned = false;
        for part in parts {
            let part = part.trim();
            let (key, val) = match part.split_once('=') {
                Some((k, v)) => (k.trim().to_ascii_lowercase(), v.trim().to_string()),
                None => (part.to_ascii_lowercase(), String::new()),
            };
            match key.as_str() {
                // Leading dot is legacy noise; a trailing dot is
                // the same host (`Domain=example.com.`).
                "domain" => {
                    domain_attr = Some(
                        val.trim_start_matches('.')
                            .trim_end_matches('.')
                            .to_ascii_lowercase(),
                    )
                }
                "path" => {
                    // A path with whitespace/control bytes can
                    // never match a request path (which is
                    // percent-encoded); ignore the attribute and
                    // fall back to the default-path.
                    if val.starts_with('/')
                        && !val.chars().any(|c| c.is_control() || c.is_whitespace())
                    {
                        path_attr = Some(val);
                    }
                }
                // RFC 6265 Max-Age grammar: optional `-`, then
                // digits only. `+60`, `60s`, `6.0` are invalid
                // attributes to ignore (Expires may still apply),
                // not numbers to be lenient about.
                "max-age" => {
                    let digits = val.strip_prefix('-').unwrap_or(&val);
                    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                        max_age = val.parse::<i64>().ok();
                    }
                }
                "expires" => expires = parse_http_date(&val),
                "secure" => secure = true,
                "httponly" => http_only = true,
                "samesite" => {
                    same_site = Some(match val.to_ascii_lowercase().as_str() {
                        "strict" => SameSite::Strict,
                        "none" => SameSite::None,
                        _ => SameSite::Lax,
                    })
                }
                "partitioned" => partitioned = true,
                _ => {} // Unknown attrs ignored.
            }
        }
        if from_script && http_only {
            return false;
        }
        // CHIPS: Partitioned requires Secure (checked against a
        // trustworthy origin below) and keys the cookie to the
        // top-level site. A partitioned cookie is the one
        // third-party cookie the block lets through.
        if partitioned && !secure {
            return false;
        }
        if ctx.block_third_party && !partitioned && self.is_third_party(&parsed, ctx) {
            return false;
        }
        // CHIPS partition key is the schemeful top-level site:
        // the same embed under an http top level and an https
        // top level on one domain gets separate partitions.
        // Unknown top-level scheme (legacy caller) keys by the
        // request's own scheme.
        let partition_key = if partitioned {
            Some(schemeful_site(
                ctx.top_level_scheme.as_deref().unwrap_or(&parsed.scheme),
                ctx.top_level_host.as_deref().unwrap_or(&parsed.host),
            ))
        } else {
            None
        };
        let same_site_explicit = same_site.is_some();
        let same_site = same_site.unwrap_or(SameSite::Lax);
        if same_site == SameSite::None && !secure {
            return false;
        }
        // Secure cookies may only be set from trustworthy origins,
        // and an insecure origin may not overwrite a Secure cookie.
        if secure && !is_trustworthy(&parsed) {
            return false;
        }

        let (domain, host_only) = match domain_attr {
            Some(d) => {
                if d.is_empty()
                    || !domain_matches(&parsed.host, &d)
                    // Suffix guard: refuse Domain=<single label> or
                    // a bare TLD-ish value from a different host.
                    || (!is_ipv4(&parsed.host)
                        && parsed.host != "localhost"
                        && !d.contains('.'))
                    || (is_ipv4(&parsed.host) && d != parsed.host)
                    // Never a cookie for a public suffix itself
                    // (Domain=co.uk / Domain=github.io).
                    || is_public_suffix(&d)
                {
                    return false;
                }
                (d, false)
            }
            None => (parsed.host.clone(), true),
        };
        let path = path_attr.unwrap_or_else(|| default_path(&parsed.path));

        // Prefix enforcement (RFC 6265bis).
        let lower_name = name.to_ascii_lowercase();
        if lower_name.starts_with("__secure-") && !secure {
            return false;
        }
        if lower_name.starts_with("__host-") && (!secure || !host_only || path != "/") {
            return false;
        }

        let expires_at = match max_age {
            Some(secs) => Some(
                now.saturating_add(secs.clamp(-MAX_COOKIE_LIFETIME_SECS, MAX_COOKIE_LIFETIME_SECS)),
            ),
            None => expires.map(|e| e.min(now + MAX_COOKIE_LIFETIME_SECS)),
        };

        // Replacement identity: (name, domain, path, partition).
        let existing = self.cookies.iter().position(|c| {
            c.name == name
                && c.domain == domain
                && c.path == path
                && c.partition_key == partition_key
        });
        if let Some(i) = existing {
            let old = &self.cookies[i];
            if from_script && old.http_only {
                return false;
            }
            if old.secure && !is_trustworthy(&parsed) {
                return false;
            }
        }
        // Strict secure cookies: an insecure origin may not set
        // or delete *any* cookie whose name matches an existing
        // Secure cookie for an overlapping domain, even under a
        // different path -- otherwise http can shadow/toss a
        // same-name cookie ahead of the Secure one in send order.
        if !is_trustworthy(&parsed)
            && self.cookies.iter().any(|c| {
                c.secure
                    && c.name == name
                    && (domain_matches(&domain, &c.domain) || domain_matches(&c.domain, &domain))
            })
        {
            return false;
        }
        // RFC 6265 replacement keeps the original creation time,
        // so send ordering (longer path, then earlier creation)
        // does not churn when a session cookie is refreshed.
        let preserved_seq = existing.map(|i| self.cookies[i].seq);
        if let Some(i) = existing {
            self.cookies.remove(i);
        }
        if expires_at.map(|e| e <= now).unwrap_or(false) {
            return true; // deletion
        }
        let seq = match preserved_seq {
            Some(seq) => seq,
            None => {
                self.next_seq += 1;
                self.next_seq
            }
        };
        self.cookies.push(Cookie {
            name,
            value,
            domain,
            host_only,
            path,
            secure,
            http_only,
            same_site,
            partition_key,
            expires_at,
            seq,
            set_at: now,
            same_site_explicit,
        });
        self.enforce_caps(now);
        true
    }

    fn enforce_caps(&mut self, now: i64) {
        self.purge_expired(now);
        // Per-domain cap: evict oldest (lowest seq) first.
        loop {
            let mut counts: HashMap<&str, usize> = HashMap::new();
            for c in &self.cookies {
                *counts.entry(c.domain.as_str()).or_default() += 1;
            }
            let Some(over) = counts
                .iter()
                .find(|(_, &n)| n > MAX_COOKIES_PER_DOMAIN)
                .map(|(d, _)| d.to_string())
            else {
                break;
            };
            if let Some(i) = self
                .cookies
                .iter()
                .enumerate()
                .filter(|(_, c)| c.domain == over)
                .min_by_key(|(_, c)| c.seq)
                .map(|(i, _)| i)
            {
                self.cookies.remove(i);
            } else {
                break;
            }
        }
        while self.cookies.len() > MAX_COOKIES {
            if let Some(i) = self
                .cookies
                .iter()
                .enumerate()
                .min_by_key(|(_, c)| c.seq)
                .map(|(i, _)| i)
            {
                self.cookies.remove(i);
            } else {
                break;
            }
        }
    }

    fn matching<'a>(
        &'a self,
        parsed: &ParsedUrl,
        ctx: &CookieContext,
        now: i64,
        for_script: bool,
    ) -> Vec<&'a Cookie> {
        let third_party = self.is_third_party(parsed, ctx);
        // The partition this request runs under: the schemeful
        // top-level site, or the request's own when it is
        // top-level / the initiator scheme is unknown.
        let partition = schemeful_site(
            ctx.top_level_scheme.as_deref().unwrap_or(&parsed.scheme),
            ctx.top_level_host.as_deref().unwrap_or(&parsed.host),
        );
        if ctx.block_third_party && third_party {
            // Only CHIPS cookies for this partition may pass.
            let mut out: Vec<&Cookie> = self
                .cookies
                .iter()
                .filter(|c| {
                    c.partition_key.as_deref() == Some(partition.as_str())
                        && cookie_applies(c, parsed, ctx, now, for_script, false)
                })
                .collect();
            out.sort_by(|a, b| b.path.len().cmp(&a.path.len()).then(a.seq.cmp(&b.seq)));
            return out;
        }
        let same_site_request = !self.is_cross_site(parsed, ctx);
        let mut out: Vec<&Cookie> = self
            .cookies
            .iter()
            .filter(|c| {
                // Partitioned cookies only travel under their
                // own top-level site, even first-party.
                if let Some(key) = &c.partition_key {
                    if *key != partition {
                        return false;
                    }
                }
                cookie_applies(c, parsed, ctx, now, for_script, same_site_request)
            })
            .collect();
        // Longer paths first, then earlier creation (RFC 6265 5.4).
        out.sort_by(|a, b| b.path.len().cmp(&a.path.len()).then(a.seq.cmp(&b.seq)));
        out
    }

    /// `Cookie:` header value for a request, if any cookie applies.
    pub fn cookie_header(&self, url: &str, ctx: &CookieContext, now: i64) -> Option<String> {
        let parsed = parse_absolute(url)?;
        if !matches!(parsed.scheme.as_str(), "http" | "https") {
            return None;
        }
        let pairs: Vec<String> = self
            .matching(&parsed, ctx, now, false)
            .iter()
            .map(|c| format!("{}={}", c.name, c.value))
            .collect();
        if pairs.is_empty() {
            None
        } else {
            Some(pairs.join("; "))
        }
    }

    /// `document.cookie` getter: non-HttpOnly cookies for the
    /// document URL, same ordering.
    pub fn document_cookie(&self, url: &str, now: i64) -> String {
        let Some(parsed) = parse_absolute(url) else {
            return String::new();
        };
        if !matches!(parsed.scheme.as_str(), "http" | "https") {
            return String::new();
        }
        self.matching(&parsed, &CookieContext::default(), now, true)
            .iter()
            .map(|c| format!("{}={}", c.name, c.value))
            .collect::<Vec<_>>()
            .join("; ")
    }

    // -- persistence: tab-separated, percent-escaped fields. Only
    // persistent (non-session) cookies are written.
    pub fn serialize(&self, now: i64) -> String {
        let mut out = String::from("# crabby-cookies v3\n");
        for c in &self.cookies {
            let Some(exp) = c.expires_at else { continue };
            if exp <= now {
                continue;
            }
            let fields = [
                esc(&c.name),
                esc(&c.value),
                esc(&c.domain),
                if c.host_only { "1".into() } else { "0".into() },
                esc(&c.path),
                if c.secure { "1".into() } else { "0".into() },
                if c.http_only { "1".into() } else { "0".into() },
                match c.same_site {
                    SameSite::Strict => "strict".into(),
                    SameSite::Lax => "lax".into(),
                    SameSite::None => "none".into(),
                },
                exp.to_string(),
                // CHIPS partition key; "-" = unpartitioned.
                // v1 readers skip 10-field lines (partitioned
                // cookies simply do not survive a downgrade).
                c.partition_key
                    .as_deref()
                    .map(esc)
                    .unwrap_or_else(|| "-".into()),
                // v3: set time + explicit-SameSite flag, so the
                // Lax-Allow-Unsafe grace survives a restart
                // exactly as long as it should (and no longer).
                // Older readers skip 12-field lines.
                c.set_at.to_string(),
                if c.same_site_explicit {
                    "1".into()
                } else {
                    "0".into()
                },
            ];
            out.push_str(&fields.join("\t"));
            out.push('\n');
        }
        out
    }

    pub fn deserialize(text: &str, now: i64) -> CookieJar {
        let mut jar = CookieJar::new();
        for line in text.lines() {
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            if !matches!(f.len(), 9 | 10 | 12) {
                continue;
            }
            let (Some(name), Some(value), Some(domain), Some(path)) =
                (unesc(f[0]), unesc(f[1]), unesc(f[2]), unesc(f[4]))
            else {
                continue;
            };
            let Ok(exp) = f[8].parse::<i64>() else {
                continue;
            };
            // A crafted/imported profile file gets the same
            // invariants as the wire: no public-suffix domain
            // cookies, no SameSite=None without Secure, bounded
            // name+value, absolute path, no control bytes that
            // could split a later `Cookie:` header.
            let secure = f[5] == "1";
            if exp <= now
                || name.is_empty()
                || domain.is_empty()
                || name.len() + value.len() > MAX_COOKIE_BYTES
                || !path.starts_with('/')
                || name.chars().any(|c| c.is_control() || c.is_whitespace())
                || value.chars().any(|c| c.is_control() || c == ';')
                || (f[3] != "1" && is_public_suffix(&domain))
                || (f[7] == "none" && !secure)
            {
                continue;
            }
            jar.next_seq += 1;
            jar.cookies.push(Cookie {
                name,
                value,
                domain,
                host_only: f[3] == "1",
                path,
                secure: f[5] == "1",
                http_only: f[6] == "1",
                same_site: match f[7] {
                    "strict" => SameSite::Strict,
                    "none" => SameSite::None,
                    _ => SameSite::Lax,
                },
                partition_key: if f.len() >= 10 && f[9] != "-" {
                    unesc(f[9])
                } else {
                    None
                },
                expires_at: Some(exp),
                seq: jar.next_seq,
                // Pre-v3 lines recorded neither field: unknown
                // set time + treated as explicit, so a restored
                // cookie never earns the Lax grace on faith. A
                // v3 set_at in the future is kept as-is; the
                // grace check itself refuses future timestamps.
                set_at: if f.len() == 12 {
                    f[10].parse::<i64>().unwrap_or(0)
                } else {
                    0
                },
                same_site_explicit: f.len() != 12 || f[11] == "1",
            });
        }
        jar.enforce_caps(now);
        jar
    }
}

fn esc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            0x21..=0x7e if b != b'%' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn unesc(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

// ------------------------------------------------------------------ HTTP cache

#[derive(Clone, Debug)]
pub struct CacheEntry {
    pub url: String,
    pub status: u16,
    /// Stored response headers (Set-Cookie stripped, never replayed).
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub stored_at: i64,
    pub last_access: i64,
    /// Seconds the response stays fresh from `stored_at`.
    pub freshness_lifetime: i64,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub must_revalidate: bool,
    /// Corrected age (Age header / apparent age) already
    /// subtracted from `freshness_lifetime` at store time, so
    /// request `max-age`/`min-fresh` compare against true age.
    pub initial_age: i64,
    /// RFC 5861 windows, seconds past the freshness lifetime.
    pub stale_while_revalidate: Option<i64>,
    pub stale_if_error: Option<i64>,
    /// Response said `no-cache`: never serve without
    /// revalidation, stale windows do not apply.
    pub no_cache_response: bool,
    /// Response carried a section 3.5 authorized-reuse
    /// exception (`public` / `s-maxage` / `must-revalidate`).
    pub authorized_reuse: bool,
    pub immutable: bool,
    /// Selecting field names from the response `Vary` header
    /// (lowercased, deduplicated, in header order; empty when
    /// the response did not vary). Parallel to `vary_values`.
    pub vary_fields: Vec<String>,
    /// The selecting request-header values this variant was
    /// stored for, normalized (repeated lines combined, OWS
    /// collapsed); `None` when the request carried no such
    /// field. A later request selects this variant only when
    /// every selecting value matches exactly.
    pub vary_values: Vec<Option<String>>,
}

impl CacheEntry {
    pub fn is_fresh(&self, now: i64) -> bool {
        // must-revalidate only bites once stale: a stale entry is
        // never served without revalidation (see lookup), but a
        // fresh one is served normally.
        now - self.stored_at < self.freshness_lifetime
    }
    /// Current age in seconds (RFC 9111 5.1, resident time plus
    /// the corrected age at store time).
    pub fn age(&self, now: i64) -> i64 {
        self.initial_age + (now - self.stored_at).max(0)
    }
    /// Seconds past the freshness lifetime (0 while fresh).
    pub fn staleness(&self, now: i64) -> i64 {
        ((now - self.stored_at) - self.freshness_lifetime).max(0)
    }
    fn stale_serving_forbidden(&self) -> bool {
        self.must_revalidate || self.no_cache_response
    }
    /// Within the RFC 5861 stale-while-revalidate window.
    pub fn in_swr_window(&self, now: i64) -> bool {
        !self.is_fresh(now)
            && !self.stale_serving_forbidden()
            && self
                .stale_while_revalidate
                .map(|w| self.staleness(now) <= w)
                .unwrap_or(false)
    }
    /// May this stale entry answer when revalidation/refetch
    /// fails? `status` is the error status when the network
    /// produced one (RFC 5861: 500/502/503/504), `None` for a
    /// transport failure. A 4xx is a real answer, never masked.
    pub fn stale_if_error_applies(&self, now: i64, status: Option<u16>) -> bool {
        if self.is_fresh(now) || self.stale_serving_forbidden() {
            return false;
        }
        if let Some(status) = status {
            if !matches!(status, 500 | 502 | 503 | 504) {
                return false;
            }
        }
        self.stale_if_error
            .map(|w| self.staleness(now) <= w)
            .unwrap_or(false)
    }
    /// Copy with an RFC 9111 `Warning: 110` (stale) or `111`
    /// (revalidation failed) header for a stale serve.
    pub fn with_stale_warning(mut self, revalidation_failed: bool) -> CacheEntry {
        self.headers
            .retain(|(k, _)| !k.eq_ignore_ascii_case("warning"));
        self.headers.push((
            "Warning".into(),
            if revalidation_failed {
                "111 - \"Revalidation Failed\"".into()
            } else {
                "110 - \"Response is Stale\"".into()
            },
        ));
        self
    }
    /// Copy with the `Age` header synthesized for serving at
    /// `now` (RFC 9111 5.1): any stored `Age` lines are
    /// replaced by the single current age, so a hit an hour
    /// after storing does not replay the origin's `Age: 0`.
    /// The stored entry itself is never mutated by serving.
    pub fn with_age(mut self, now: i64) -> CacheEntry {
        self.headers.retain(|(k, _)| !k.eq_ignore_ascii_case("age"));
        self.headers
            .push(("Age".into(), self.age(now).max(0).to_string()));
        self
    }
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn approx_bytes(&self) -> u64 {
        (self.body.len()
            + self.url.len()
            + self
                .headers
                .iter()
                .map(|(k, v)| k.len() + v.len())
                .sum::<usize>()
            + self.vary_fields.iter().map(|f| f.len()).sum::<usize>()
            + self
                .vary_values
                .iter()
                .map(|v| v.as_ref().map_or(0, |v| v.len()))
                .sum::<usize>()) as u64
    }
    /// Does this variant's secondary key match a request
    /// carrying `request_headers`? Every selecting value must
    /// equal the stored one (absent matches only absent).
    fn vary_matches(&self, request_headers: &[(String, String)]) -> bool {
        if self.vary_fields.len() != self.vary_values.len() {
            return false; // crafted/corrupt entry never selects
        }
        self.vary_fields
            .iter()
            .zip(&self.vary_values)
            .all(|(field, stored)| {
                selecting_value(request_headers, field).as_ref() == stored.as_ref()
            })
    }
}

#[derive(Debug)]
pub enum CacheLookup {
    Fresh(CacheEntry),
    /// Stale but revalidatable / reusable after a 304.
    Stale(CacheEntry),
    Miss,
}

/// fetch() cache mode (WHATWG Fetch `RequestCache`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CacheMode {
    #[default]
    Default,
    NoStore,
    Reload,
    NoCache,
    ForceCache,
    OnlyIfCached,
}

impl CacheMode {
    pub fn parse(value: &str) -> Option<CacheMode> {
        Some(match value {
            "default" => CacheMode::Default,
            "no-store" => CacheMode::NoStore,
            "reload" => CacheMode::Reload,
            "no-cache" => CacheMode::NoCache,
            "force-cache" => CacheMode::ForceCache,
            "only-if-cached" => CacheMode::OnlyIfCached,
            _ => return None,
        })
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            CacheMode::Default => "default",
            CacheMode::NoStore => "no-store",
            CacheMode::Reload => "reload",
            CacheMode::NoCache => "no-cache",
            CacheMode::ForceCache => "force-cache",
            CacheMode::OnlyIfCached => "only-if-cached",
        }
    }
}

/// Request `Cache-Control` directives (RFC 9111 5.2.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RequestCacheDirectives {
    pub no_store: bool,
    pub no_cache: bool,
    pub only_if_cached: bool,
    /// Accept only a response whose age is at most this.
    pub max_age: Option<i64>,
    /// Accept stale up to this many seconds; `Some(None)` is a
    /// bare `max-stale` (any staleness).
    pub max_stale: Option<Option<i64>>,
    /// Accept only a response fresh for at least this longer.
    pub min_fresh: Option<i64>,
}

impl RequestCacheDirectives {
    pub fn parse(headers: &[(String, String)]) -> RequestCacheDirectives {
        let mut out = RequestCacheDirectives::default();
        for value in header_values(headers, "cache-control") {
            for part in split_list(value) {
                let part = part.to_ascii_lowercase();
                let (name, arg) = match part.split_once('=') {
                    Some((n, v)) => (
                        n.trim().to_string(),
                        Some(v.trim().trim_matches('"').trim().to_string()),
                    ),
                    None => (part.trim().to_string(), None),
                };
                match name.as_str() {
                    "no-store" => out.no_store = true,
                    "no-cache" => out.no_cache = true,
                    "only-if-cached" => out.only_if_cached = true,
                    "max-age" => {
                        if let Some(n) = delta_seconds(arg.as_deref()) {
                            out.max_age = Some(out.max_age.map_or(n, |old| old.min(n)));
                        }
                    }
                    "min-fresh" => {
                        if let Some(n) = delta_seconds(arg.as_deref()) {
                            out.min_fresh = Some(out.min_fresh.map_or(n, |old| old.max(n)));
                        }
                    }
                    "max-stale" => {
                        // Bare max-stale accepts any staleness;
                        // a bounded one keeps the tightest bound.
                        let bound = arg.as_deref().and_then(|v| delta_seconds(Some(v)));
                        out.max_stale = Some(match (out.max_stale, bound) {
                            (Some(Some(old)), Some(n)) => Some(old.min(n)),
                            (Some(existing), _) => existing,
                            (None, b) => b,
                        });
                    }
                    _ => {}
                }
            }
        }
        // Legacy Pragma: no-cache counts only when no
        // Cache-Control header is present at all (RFC 9111 5.4).
        if header_values(headers, "cache-control").is_empty()
            && header_values(headers, "pragma").iter().any(|v| {
                split_list(v)
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case("no-cache"))
            })
        {
            out.no_cache = true;
        }
        out
    }
}

/// What the cache says to do with one request.
#[derive(Debug)]
pub enum CacheDecision {
    /// Serve this entry without a network round trip first.
    /// `revalidate_after` is the stale-while-revalidate case:
    /// serve stale, then revalidate to refresh the entry.
    Serve {
        entry: CacheEntry,
        stale: bool,
        revalidate_after: bool,
    },
    /// Entry exists but must be revalidated (conditional when
    /// it has validators, full refetch otherwise). It remains
    /// the stale-if-error fallback candidate.
    Revalidate { entry: CacheEntry },
    /// No usable entry; go to the network. `stale_fallback`
    /// is set only when an entry exists that stale-if-error
    /// could still rescue (e.g. reload past a stale entry).
    Network { stale_fallback: Option<CacheEntry> },
    /// only-if-cached with nothing usable: a network error,
    /// never a network request.
    OnlyIfCachedMiss,
}

pub const DEFAULT_CACHE_CAP_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_CACHE_ENTRY_BYTES: usize = 8 * 1024 * 1024;

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Every value of a repeated header. `Cache-Control` and `Vary`
/// are list headers: a response may split them across several
/// field lines (`Cache-Control: max-age=60` then
/// `Cache-Control: no-store`), and reading only the first line
/// would cache exactly what the second line forbade.
fn header_values<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
        .collect()
}

/// Split a list header on commas that are not inside a quoted
/// string (`private="Set-Cookie, X-Custom"` is one directive).
fn split_list(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for c in value.chars() {
        match c {
            '\\' if in_quotes && !escaped => {
                escaped = true;
                cur.push(c);
            }
            '"' if !escaped => {
                in_quotes = !in_quotes;
                cur.push(c);
            }
            ',' if !in_quotes => {
                out.push(cur.trim().to_string());
                cur = String::new();
            }
            _ => cur.push(c),
        }
        if c != '\\' {
            escaped = false;
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

#[derive(Clone, Copy, Default)]
struct CacheControl {
    no_store: bool,
    no_cache: bool,
    private: bool,
    must_revalidate: bool,
    max_age: Option<i64>,
    public: bool,
    s_maxage: Option<i64>,
    immutable: bool,
    stale_while_revalidate: Option<i64>,
    stale_if_error: Option<i64>,
}

/// Parse a delta-seconds argument: digits only, capped at a
/// year. A malformed value (`-5`, `6.0`, `60s`) invalidates
/// that directive, never the whole header.
fn delta_seconds(arg: Option<&str>) -> Option<i64> {
    let v = arg?;
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse::<i64>().ok().map(|n| n.min(366 * 86400))
}

/// Parse every `Cache-Control` field line as one list.
/// Directive names are case-insensitive, whitespace around `=`
/// is allowed, values may be quoted, and the field-name forms
/// `no-cache="X"` / `private="X"` count as their directives
/// (conservatively for `no-cache`: revalidate rather than serve
/// a response whose named fields we do not model). Duplicate
/// `max-age` takes the smallest, never the most permissive.
fn parse_cache_control(headers: &[(String, String)]) -> CacheControl {
    let mut cc = CacheControl::default();
    for value in header_values(headers, "cache-control") {
        for part in split_list(value) {
            let part = part.to_ascii_lowercase();
            let (name, arg) = match part.split_once('=') {
                Some((n, v)) => (
                    n.trim().to_string(),
                    Some(v.trim().trim_matches('"').trim().to_string()),
                ),
                None => (part.trim().to_string(), None),
            };
            match name.as_str() {
                "no-store" => cc.no_store = true,
                "no-cache" => cc.no_cache = true,
                "private" => cc.private = true,
                "must-revalidate" | "proxy-revalidate" => cc.must_revalidate = true,
                "public" => cc.public = true,
                "immutable" => cc.immutable = true,
                // Duplicate delta-seconds directives take the
                // smallest, never the most permissive.
                "max-age" => {
                    if let Some(n) = delta_seconds(arg.as_deref()) {
                        cc.max_age = Some(cc.max_age.map_or(n, |old| old.min(n)));
                    }
                }
                "s-maxage" => {
                    if let Some(n) = delta_seconds(arg.as_deref()) {
                        cc.s_maxage = Some(cc.s_maxage.map_or(n, |old| old.min(n)));
                    }
                }
                "stale-while-revalidate" => {
                    if let Some(n) = delta_seconds(arg.as_deref()) {
                        cc.stale_while_revalidate =
                            Some(cc.stale_while_revalidate.map_or(n, |old| old.min(n)));
                    }
                }
                "stale-if-error" => {
                    if let Some(n) = delta_seconds(arg.as_deref()) {
                        cc.stale_if_error = Some(cc.stale_if_error.map_or(n, |old| old.min(n)));
                    }
                }
                // `no-transform` and unknown extensions are
                // ignored, as RFC 9111 requires.
                _ => {}
            }
        }
    }
    cc
}

/// Heuristic freshness is capped at a day: 10% of a years-old
/// `Last-Modified` must not make a response fresh for months
/// without ever revalidating (browser-like cap, labeled).
pub const MAX_HEURISTIC_FRESHNESS_SECS: i64 = 24 * 3600;

/// Freshness lifetime per RFC 9111 5.2/5.3, simplified: explicit
/// max-age, else Expires-Date, else 10% heuristic from
/// Last-Modified. `no-cache` means store-but-revalidate (0).
/// The returned lifetime is *remaining* freshness from
/// `stored_at`: the corrected age (the larger of the `Age`
/// header and the apparent age `stored_at - Date`) is already
/// subtracted, so a response generated an hour ago with
/// `max-age=3600` is stale on arrival, not fresh for an hour.
/// An unparseable `Expires` is already expired (RFC 9111
/// 5.3), never a reason to fall through to heuristic freshness.
/// (remaining freshness, must_revalidate, corrected initial age)
fn freshness_lifetime(headers: &[(String, String)], stored_at: i64) -> (i64, bool, i64) {
    let cc = parse_cache_control(headers);
    let date0 = header_value(headers, "date").and_then(parse_http_date);
    let apparent0 = date0.map_or(0, |d| (stored_at - d).max(0));
    let age0 = header_value(headers, "age")
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(0)
        .max(0);
    if cc.no_cache {
        return (0, true, apparent0.max(age0));
    }
    let date = header_value(headers, "date").and_then(parse_http_date);
    let apparent_age = date.map_or(0, |d| (stored_at - d).max(0));
    let age_header = header_value(headers, "age")
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(0)
        .max(0);
    let corrected_age = apparent_age.max(age_header);
    if let Some(max_age) = cc.max_age {
        return (
            (max_age - corrected_age).max(0),
            cc.must_revalidate,
            corrected_age,
        );
    }
    if let Some(expires_raw) = header_value(headers, "expires") {
        return match parse_http_date(expires_raw) {
            Some(expires) => {
                let lifetime = expires - date.unwrap_or(stored_at);
                (
                    (lifetime - corrected_age).max(0),
                    cc.must_revalidate,
                    corrected_age,
                )
            }
            None => (0, cc.must_revalidate, corrected_age),
        };
    }
    if let Some(lm) = header_value(headers, "last-modified").and_then(parse_http_date) {
        let heuristic =
            ((date.unwrap_or(stored_at) - lm).max(0) / 10).min(MAX_HEURISTIC_FRESHNESS_SECS);
        return (
            (heuristic - corrected_age).max(0),
            cc.must_revalidate,
            corrected_age,
        );
    }
    (0, cc.must_revalidate, corrected_age)
}

/// Cache key for a URL: the parsed/normalized form (host
/// lowercased, default port and trailing dot dropped, userinfo
/// stripped) with the fragment removed -- fragments are never
/// sent to a server, so `page#a` and `page#b` are one response.
pub fn cache_key(url: &str) -> String {
    match parse_absolute(url) {
        Some(mut parsed) => {
            parsed.fragment = None;
            parsed.display()
        }
        None => url.split('#').next().unwrap_or(url).to_string(),
    }
}

/// Statuses a cache may store by default (RFC 9111 section 3),
/// minus 206 (no partial-content assembly here). Permanent
/// redirects and explicitly-fresh error pages are the common
/// real-world cases; anything else needs to not be stored
/// rather than be replayed as if it were a 200.
pub fn cacheable_status(status: u16) -> bool {
    matches!(
        status,
        200 | 203 | 204 | 300 | 301 | 308 | 404 | 405 | 410 | 414 | 501
    )
}

/// Response headers that must never be stored/replayed from
/// cache: credentials, hop-by-hop fields, and the encoding of
/// a body we store decoded.
fn is_unstorable_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "set-cookie"
            | "set-cookie2"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "content-encoding"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "upgrade"
    )
}

/// Labeled subset caps for multi-variant storage: a hostile
/// or pathological origin cannot grow one URI's variant set
/// (or one selecting key) without bound. Past a cap the
/// response is simply not stored (and existing variants for
/// the URI are purged, fail-closed); the LRU variant is
/// evicted when a URI exceeds the variant cap.
pub const MAX_VARIANTS_PER_URL: usize = 8;
pub const MAX_VARY_FIELDS: usize = 16;
pub const MAX_VARY_VALUE_BYTES: usize = 1024;

/// Selecting fields whose values must never be persisted as a
/// cache secondary key: they are credentials, and a variant
/// keyed by them would write them to the cache directory.
fn is_sensitive_vary_field(field: &str) -> bool {
    matches!(
        field,
        "cookie" | "cookie2" | "authorization" | "proxy-authorization"
    )
}

fn is_header_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// The selecting field names named by every `Vary` line of a
/// response, lowercased and deduplicated in header order.
/// `None` means unstoreable: `Vary: *`, a non-token field
/// name, a credential field, or more than [`MAX_VARY_FIELDS`]
/// fields.
fn vary_fields_of(headers: &[(String, String)]) -> Option<Vec<String>> {
    let mut fields: Vec<String> = Vec::new();
    for vary in header_values(headers, "vary") {
        for part in split_list(vary) {
            let field = part.trim().to_ascii_lowercase();
            if field == "*" || !is_header_token(&field) || is_sensitive_vary_field(&field) {
                return None;
            }
            if !fields.contains(&field) {
                fields.push(field);
            }
        }
    }
    if fields.len() > MAX_VARY_FIELDS {
        return None;
    }
    Some(fields)
}

/// Normalized selecting value of `field` in a request:
/// repeated lines combined with `, ` (RFC 9110 list
/// combination), optional whitespace collapsed. `None` when
/// the request carries no such field -- distinct from a
/// present-but-empty value, which normalizes to `Some("")`.
/// Comparison is exact after this normalization (values are
/// opaque; case-folding them could serve the wrong variant).
fn selecting_value(headers: &[(String, String)], field: &str) -> Option<String> {
    let values = header_values(headers, field);
    if values.is_empty() {
        return None;
    }
    let combined = values.join(", ");
    Some(
        combined
            .split(',')
            .map(|part| part.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect::<Vec<_>>()
            .join(", "),
    )
}

/// Selecting values for `fields` from a request, or `None`
/// when one value exceeds [`MAX_VARY_VALUE_BYTES`] (the
/// response is then unstoreable rather than keyed by a
/// truncated, colliding prefix).
fn selecting_values(
    fields: &[String],
    request_headers: &[(String, String)],
) -> Option<Vec<Option<String>>> {
    let mut out = Vec::with_capacity(fields.len());
    for field in fields {
        let value = selecting_value(request_headers, field);
        if value
            .as_ref()
            .map_or(false, |v| v.len() > MAX_VARY_VALUE_BYTES)
        {
            return None;
        }
        out.push(value);
    }
    Some(out)
}

/// Merge update headers (304 / HEAD) into stored headers:
/// every stored line of an updated name is replaced by the
/// update's lines for that name (a split `Vary`/`Cache-Control`
/// must not leave a stale second line behind). Hop-by-hop and
/// credential headers are never merged.
fn merge_update_headers(stored: &mut Vec<(String, String)>, update: &[(String, String)]) {
    let mut names: Vec<String> = Vec::new();
    for (k, _) in update {
        if is_unstorable_header(k) {
            continue;
        }
        let lower = k.to_ascii_lowercase();
        if !names.contains(&lower) {
            names.push(lower);
        }
    }
    stored.retain(|(k, _)| !names.contains(&k.to_ascii_lowercase()));
    for (k, v) in update {
        if !is_unstorable_header(k) {
            stored.push((k.clone(), v.clone()));
        }
    }
}

#[derive(Clone, Debug)]
pub struct HttpCache {
    /// Stored variants per normalized URL (RFC 9111 4.1
    /// secondary keys); a URL with no `Vary` has one variant.
    entries: HashMap<String, Vec<CacheEntry>>,
    pub cap_bytes: u64,
    disk_dir: Option<PathBuf>,
}

impl Default for HttpCache {
    fn default() -> Self {
        HttpCache {
            entries: HashMap::new(),
            cap_bytes: DEFAULT_CACHE_CAP_BYTES,
            disk_dir: None,
        }
    }
}

impl HttpCache {
    pub fn new(cap_bytes: u64) -> Self {
        HttpCache {
            cap_bytes,
            ..Self::default()
        }
    }

    /// Total stored variants across all URLs.
    pub fn len(&self) -> usize {
        self.entries.values().map(|v| v.len()).sum()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.values().all(|v| v.is_empty())
    }
    pub fn bytes(&self) -> u64 {
        self.entries
            .values()
            .flat_map(|v| v.iter())
            .map(|e| e.approx_bytes())
            .sum()
    }

    pub fn clear(&mut self) -> u64 {
        let bytes = self.bytes();
        if let Some(dir) = &self.disk_dir {
            for entry in self.entries.values().flat_map(|v| v.iter()) {
                let _ = std::fs::remove_file(disk_path_for(dir, entry));
            }
        }
        self.entries.clear();
        bytes
    }

    /// Attach a disk directory (created if needed) and load any
    /// entries already there. Files are hash-named and verified
    /// to live directly inside the canonicalized directory, so a
    /// crafted entry name can never escape the cache dir.
    pub fn open_disk(&mut self, dir: &Path) -> std::io::Result<usize> {
        std::fs::create_dir_all(dir)?;
        let canon = dir.canonicalize()?;
        self.disk_dir = Some(canon.clone());
        let mut loaded = 0;
        if let Ok(read) = std::fs::read_dir(&canon) {
            for item in read.flatten() {
                let path = item.path();
                if path.parent() != Some(canon.as_path()) {
                    continue;
                }
                let name = item.file_name().to_string_lossy().into_owned();
                if !name.ends_with(".entry")
                    || !name[..name.len() - 6]
                        .chars()
                        .all(|c| c.is_ascii_hexdigit())
                {
                    continue;
                }
                let Ok(bytes) = std::fs::read(&path) else {
                    continue;
                };
                if bytes.len() > MAX_CACHE_ENTRY_BYTES + 65536 {
                    continue;
                }
                if let Some(mut entry) = decode_entry(&bytes) {
                    // The file name must be the hash of its URL +
                    // secondary key: a renamed/planted file
                    // cannot shadow another variant.
                    if disk_path_for(&canon, &entry) == path {
                        // Entries written before key normalization
                        // may carry a fragment/default port; the
                        // map key and entry URL are the normalized
                        // form from here on.
                        entry.url = cache_key(&entry.url);
                        self.insert_variant(entry);
                        loaded += 1;
                    }
                }
            }
        }
        self.evict_to_cap();
        Ok(loaded)
    }

    /// Index of the variant a request selects: among variants
    /// whose secondary key matches `request_headers`, the most
    /// recently stored wins (RFC 9111 4.1 -- when several
    /// stored responses are suitable, use the most recent).
    /// With `authorized`, variants without a section 3.5 reuse
    /// exception are invisible and never selected.
    fn select_index(
        &self,
        key: &str,
        request_headers: &[(String, String)],
        authorized: bool,
    ) -> Option<usize> {
        let variants = self.entries.get(key)?;
        variants
            .iter()
            .enumerate()
            .filter(|(_, e)| e.vary_matches(request_headers))
            .filter(|(_, e)| !authorized || e.authorized_reuse)
            .max_by_key(|(i, e)| (e.stored_at, e.last_access, *i))
            .map(|(i, _)| i)
    }

    /// Touch the selected variant and clone it for serving,
    /// with `Age` synthesized at `now`.
    fn touch_clone(&mut self, key: &str, index: usize, now: i64) -> CacheEntry {
        let entry = &mut self.entries.get_mut(key).expect("selected")[index];
        entry.last_access = now;
        entry.clone().with_age(now)
    }

    pub fn lookup(&mut self, url: &str, now: i64) -> CacheLookup {
        self.lookup_for_request(url, now, &[])
    }

    /// [`HttpCache::lookup`] selecting the variant by the
    /// request's selecting header values.
    pub fn lookup_for_request(
        &mut self,
        url: &str,
        now: i64,
        request_headers: &[(String, String)],
    ) -> CacheLookup {
        let key = cache_key(url);
        let Some(index) = self.select_index(&key, request_headers, false) else {
            return CacheLookup::Miss;
        };
        let entry = self.touch_clone(&key, index, now);
        if entry.is_fresh(now) {
            CacheLookup::Fresh(entry)
        } else {
            // Stale entries are retained even without validators:
            // stale-if-error, force-cache and only-if-cached can
            // still use them, and eviction bounds the cost.
            CacheLookup::Stale(entry)
        }
    }

    pub fn decide(
        &mut self,
        url: &str,
        now: i64,
        mode: CacheMode,
        directives: &RequestCacheDirectives,
        authorized: bool,
    ) -> CacheDecision {
        self.decide_for_request(url, now, mode, directives, authorized, &[])
    }

    /// Full cache decision for one GET/HEAD request, combining
    /// variant selection by `request_headers` (the effective
    /// headers as sent), the fetch() cache mode, request
    /// directives, freshness, RFC 5861 stale windows and the
    /// authorized-reuse rule. The caller owns store policy:
    /// `NoStore` mode or a request `no-store` must not store
    /// the response; `Reload`/`NoCache` responses are stored
    /// normally.
    pub fn decide_for_request(
        &mut self,
        url: &str,
        now: i64,
        mode: CacheMode,
        directives: &RequestCacheDirectives,
        authorized: bool,
        request_headers: &[(String, String)],
    ) -> CacheDecision {
        if mode == CacheMode::NoStore || directives.no_store {
            return CacheDecision::Network {
                stale_fallback: None,
            };
        }
        let key = cache_key(url);
        let only_cached = mode == CacheMode::OnlyIfCached || directives.only_if_cached;
        // An authorized request may only reuse a response the
        // origin marked reusable for it (RFC 9111 3.5); other
        // variants are invisible, including as stale fallbacks,
        // and only-if-cached misses rather than leaking one.
        let Some(index) = self.select_index(&key, request_headers, authorized) else {
            return if only_cached {
                CacheDecision::OnlyIfCachedMiss
            } else {
                CacheDecision::Network {
                    stale_fallback: None,
                }
            };
        };
        let entry = self.touch_clone(&key, index, now);
        let fresh = entry.is_fresh(now);
        if mode == CacheMode::Reload {
            // Reload bypasses reuse but a stale-if-error entry
            // may still rescue a failed reload. A fresh
            // immutable entry is the one exception browsers
            // make: reload does not revalidate it.
            if fresh && entry.immutable {
                return CacheDecision::Serve {
                    entry,
                    stale: false,
                    revalidate_after: false,
                };
            }
            return CacheDecision::Network {
                stale_fallback: (!fresh).then_some(entry),
            };
        }
        if mode == CacheMode::ForceCache || only_cached {
            // Stale is fine; response no-cache still forbids
            // serving without revalidation, so only-if-cached
            // misses and force-cache revalidates in that case.
            if !entry.no_cache_response {
                return CacheDecision::Serve {
                    stale: !fresh,
                    entry,
                    revalidate_after: false,
                };
            }
            return if only_cached {
                CacheDecision::OnlyIfCachedMiss
            } else {
                CacheDecision::Revalidate { entry }
            };
        }
        // Default / NoCache mode with request directives.
        let revalidate_first = mode == CacheMode::NoCache
            || directives.no_cache
            || entry.no_cache_response
            || directives
                .max_age
                .map(|max| entry.age(now) > max)
                .unwrap_or(false)
            || directives
                .min_fresh
                .map(|min| entry.freshness_lifetime - (now - entry.stored_at) < min)
                .unwrap_or(false);
        if fresh && !revalidate_first {
            return CacheDecision::Serve {
                entry,
                stale: false,
                revalidate_after: false,
            };
        }
        if !fresh && !revalidate_first {
            // Request max-stale explicitly accepts this staleness
            // (but never past must-revalidate / no-cache).
            let max_stale_ok = !entry.stale_serving_forbidden()
                && match directives.max_stale {
                    Some(None) => true,
                    Some(Some(bound)) => entry.staleness(now) <= bound,
                    None => false,
                };
            if max_stale_ok {
                return CacheDecision::Serve {
                    entry,
                    stale: true,
                    revalidate_after: false,
                };
            }
            if entry.in_swr_window(now) {
                return CacheDecision::Serve {
                    entry,
                    stale: true,
                    revalidate_after: true,
                };
            }
        }
        CacheDecision::Revalidate { entry }
    }

    /// Drop every variant for `url` (unsafe-method
    /// invalidation, RFC 9111 4.4: the target URI, all
    /// variants of it).
    pub fn invalidate(&mut self, url: &str) {
        self.remove(&cache_key(url));
    }

    fn remove(&mut self, key: &str) {
        if let Some(variants) = self.entries.remove(key) {
            if let Some(dir) = &self.disk_dir {
                for entry in &variants {
                    let _ = std::fs::remove_file(disk_path_for(dir, entry));
                }
            }
        }
    }

    fn remove_variant(&mut self, key: &str, index: usize) {
        let entry = {
            let Some(variants) = self.entries.get_mut(key) else {
                return;
            };
            if index >= variants.len() {
                return;
            }
            variants.remove(index)
        };
        if self.entries.get(key).map_or(false, |v| v.is_empty()) {
            self.entries.remove(key);
        }
        if let Some(dir) = &self.disk_dir {
            let _ = std::fs::remove_file(disk_path_for(dir, &entry));
        }
    }

    /// Insert a variant, replacing any existing variant with
    /// the identical secondary key and evicting LRU variants
    /// of the same URL past [`MAX_VARIANTS_PER_URL`]. Evicted
    /// variants' disk files are removed when a directory is
    /// attached (a replaced variant shares the new entry's
    /// file, already written by the caller on the store path).
    fn insert_variant(&mut self, entry: CacheEntry) {
        let key = entry.url.clone();
        let variants = self.entries.entry(key.clone()).or_default();
        variants.retain(|e| {
            !(e.vary_fields == entry.vary_fields && e.vary_values == entry.vary_values)
        });
        variants.push(entry);
        while self.entries.get(&key).map_or(0, |v| v.len()) > MAX_VARIANTS_PER_URL {
            let victim = self.entries[&key]
                .iter()
                .enumerate()
                .min_by_key(|(i, e)| (e.last_access, e.stored_at, *i))
                .map(|(i, _)| i)
                .expect("over cap implies non-empty");
            self.remove_variant(&key, victim);
        }
    }

    pub fn store(
        &mut self,
        url: &str,
        status: u16,
        headers: &[(String, String)],
        body: &[u8],
        now: i64,
        request_had_authorization: bool,
    ) -> bool {
        self.store_for_request(
            url,
            status,
            headers,
            body,
            now,
            request_had_authorization,
            &[],
        )
    }

    /// Decide storability and store a GET response as the
    /// variant selected by `request_headers` (the effective
    /// headers as sent). Returns true when stored.
    /// `request_had_authorization` gates storage per RFC 9111
    /// 3.5; response directives are parsed here. Only
    /// [`cacheable_status`] statuses are stored, and only with
    /// explicit/heuristic freshness or a validator to
    /// revalidate with -- except permanent redirects
    /// (301/308), which browsers retain heuristically even
    /// without explicit freshness (a `Location` is the
    /// reusable payload).
    pub fn store_for_request(
        &mut self,
        url: &str,
        status: u16,
        headers: &[(String, String)],
        body: &[u8],
        now: i64,
        request_had_authorization: bool,
        request_headers: &[(String, String)],
    ) -> bool {
        let key = cache_key(url);
        if !cacheable_status(status) || body.len() > MAX_CACHE_ENTRY_BYTES {
            return false;
        }
        let cc = parse_cache_control(headers);
        // RFC 9111 3.5: an authorized response is storable only
        // when it carries public / s-maxage / must-revalidate.
        let authorized_reuse = cc.public || cc.s_maxage.is_some() || cc.must_revalidate;
        if request_had_authorization && !authorized_reuse {
            return false;
        }
        // Secondary key from every Vary line. An unstoreable
        // Vary (`*`, credential field, non-token, too many
        // fields, oversized selecting value) purges the URI's
        // existing variants too: the origin just declared the
        // response varies on something we cannot key, so a
        // previously stored variant may be the wrong one for
        // the next request (fail-closed).
        let vary = vary_fields_of(headers)
            .and_then(|fields| selecting_values(&fields, request_headers).map(|v| (fields, v)));
        let Some((vary_fields, vary_values)) = vary else {
            self.remove(&key);
            return false;
        };
        if cc.no_store {
            // Remove only the variant this response would have
            // replaced; a no-store for one language must not
            // purge another language's variant. A no-store
            // without Vary removes every variant.
            if vary_fields.is_empty() {
                self.remove(&key);
            } else if let Some(index) = self.entries.get(&key).and_then(|variants| {
                variants
                    .iter()
                    .position(|e| e.vary_fields == vary_fields && e.vary_values == vary_values)
            }) {
                self.remove_variant(&key, index);
            }
            return false;
        }
        // private is fine for a single-user browser cache.
        let _ = cc.private;
        let (lifetime, must_revalidate, initial_age) = freshness_lifetime(headers, now);
        let etag = header_value(headers, "etag").map(|v| v.to_string());
        let last_modified = header_value(headers, "last-modified").map(|v| v.to_string());
        let permanent_redirect =
            matches!(status, 301 | 308) && header_value(headers, "location").is_some();
        if lifetime == 0
            && etag.is_none()
            && last_modified.is_none()
            && !permanent_redirect
            && cc.stale_while_revalidate.is_none()
            && cc.stale_if_error.is_none()
        {
            return false; // nothing reusable
        }
        // A permanent redirect without explicit freshness gets
        // the heuristic cap as its lifetime rather than forever:
        // a wrong 301 must eventually be rechecked.
        let explicit_freshness = cc.max_age.is_some() || header_value(headers, "expires").is_some();
        let lifetime = if permanent_redirect && lifetime == 0 && !cc.no_cache && !explicit_freshness
        {
            MAX_HEURISTIC_FRESHNESS_SECS
        } else {
            lifetime
        };
        let stored_headers: Vec<(String, String)> = headers
            .iter()
            .filter(|(k, _)| !is_unstorable_header(k))
            .cloned()
            .collect();
        let entry = CacheEntry {
            url: key.clone(),
            status,
            headers: stored_headers,
            body: body.to_vec(),
            stored_at: now,
            last_access: now,
            freshness_lifetime: lifetime,
            etag,
            last_modified,
            must_revalidate,
            initial_age,
            stale_while_revalidate: cc.stale_while_revalidate,
            stale_if_error: cc.stale_if_error,
            no_cache_response: cc.no_cache,
            authorized_reuse,
            immutable: cc.immutable,
            vary_fields,
            vary_values,
        };
        if let Some(dir) = &self.disk_dir {
            let _ = write_entry_file(dir, &entry);
        }
        self.insert_variant(entry);
        self.evict_to_cap();
        true
    }

    pub fn revalidated(
        &mut self,
        url: &str,
        headers_304: &[(String, String)],
        now: i64,
    ) -> Option<CacheEntry> {
        self.revalidated_for_request(url, headers_304, now, &[])
    }

    /// A 304 arrived for `url`: merge its headers into the
    /// variant the revalidating request selected, refresh
    /// freshness, return the reusable entry (with synthesized
    /// `Age`). Hop-by-hop/credential headers in the 304 are
    /// never merged. If the merged result says `no-store` or
    /// varies on something unstoreable, the variant is served
    /// this once and removed rather than retained; a changed
    /// `Vary` re-keys the variant from the revalidating
    /// request's selecting values.
    pub fn revalidated_for_request(
        &mut self,
        url: &str,
        headers_304: &[(String, String)],
        now: i64,
        request_headers: &[(String, String)],
    ) -> Option<CacheEntry> {
        let key = cache_key(url);
        let index = self.select_index(&key, request_headers, false)?;
        let old_path_entry = self.entries[&key][index].clone();
        let entry = &mut self.entries.get_mut(&key).expect("selected")[index];
        merge_update_headers(&mut entry.headers, headers_304);
        entry.stored_at = now;
        entry.last_access = now;
        let merged = entry.headers.clone();
        let (lifetime, must, initial_age) = freshness_lifetime(&merged, now);
        entry.freshness_lifetime = lifetime;
        entry.must_revalidate = must;
        entry.initial_age = initial_age;
        let cc_merged = parse_cache_control(&merged);
        entry.stale_while_revalidate = cc_merged.stale_while_revalidate;
        entry.stale_if_error = cc_merged.stale_if_error;
        entry.no_cache_response = cc_merged.no_cache;
        entry.authorized_reuse =
            cc_merged.public || cc_merged.s_maxage.is_some() || cc_merged.must_revalidate;
        entry.immutable = cc_merged.immutable;
        if let Some(etag) = header_value(headers_304, "etag") {
            entry.etag = Some(etag.to_string());
        }
        if let Some(lm) = header_value(headers_304, "last-modified") {
            entry.last_modified = Some(lm.to_string());
        }
        let vary = vary_fields_of(&merged)
            .and_then(|fields| selecting_values(&fields, request_headers).map(|v| (fields, v)));
        let Some((vary_fields, vary_values)) = vary else {
            let out = self.entries[&key][index].clone().with_age(now);
            self.remove_variant(&key, index);
            return Some(out);
        };
        if cc_merged.no_store {
            let out = self.entries[&key][index].clone().with_age(now);
            self.remove_variant(&key, index);
            return Some(out);
        }
        let entry = &mut self.entries.get_mut(&key).expect("selected")[index];
        entry.vary_fields = vary_fields;
        entry.vary_values = vary_values;
        let out = entry.clone();
        // Re-keying may collide with another variant or move
        // the disk file; drop a colliding sibling and the old
        // file, then write through under the new key.
        if let Some(dir) = &self.disk_dir.clone() {
            let old_path = disk_path_for(dir, &old_path_entry);
            if old_path != disk_path_for(dir, &out) {
                let _ = std::fs::remove_file(old_path);
            }
            let _ = write_entry_file(dir, &out);
        }
        // Drop siblings the re-key now collides with (the
        // revalidated variant itself, at `index`, stays).
        let mut self_index = index;
        let mut i = 0;
        while i < self.entries[&key].len() {
            let collides = i != self_index
                && self.entries[&key][i].vary_fields == out.vary_fields
                && self.entries[&key][i].vary_values == out.vary_values;
            if collides {
                self.remove_variant(&key, i);
                if i < self_index {
                    self_index -= 1;
                }
            } else {
                i += 1;
            }
        }
        Some(out.with_age(now))
    }

    pub fn head_update(
        &mut self,
        url: &str,
        status: u16,
        headers: &[(String, String)],
        now: i64,
    ) -> bool {
        self.head_update_for_request(url, status, headers, now, &[])
    }

    /// A HEAD response for `url`: update the selected
    /// variant's headers/freshness in place (RFC 9111 4.3.5
    /// allows a HEAD to update stored header fields), never
    /// its body. A HEAD saying `no-store`, or varying on an
    /// unstoreable field, removes that variant; a changed
    /// `Vary` re-keys it from the HEAD request's selecting
    /// values. Returns true when a variant was updated or
    /// removed. No entry is created from a HEAD alone: there
    /// is no body to serve later.
    pub fn head_update_for_request(
        &mut self,
        url: &str,
        status: u16,
        headers: &[(String, String)],
        now: i64,
        request_headers: &[(String, String)],
    ) -> bool {
        let key = cache_key(url);
        let Some(index) = self.select_index(&key, request_headers, false) else {
            return false;
        };
        let cc = parse_cache_control(headers);
        // A HEAD carrying its own Vary must be keyable; one
        // without inherits the stored variant's secondary key.
        let head_vary = if header_values(headers, "vary").is_empty() {
            None
        } else {
            match vary_fields_of(headers)
                .and_then(|f| selecting_values(&f, request_headers).map(|v| (f, v)))
            {
                Some(vary) => Some(vary),
                None => {
                    self.remove_variant(&key, index);
                    return true;
                }
            }
        };
        if cc.no_store {
            self.remove_variant(&key, index);
            return true;
        }
        // Only a successful HEAD refreshes; an error HEAD is
        // not evidence the stored GET body changed.
        if !(200..300).contains(&status) {
            return false;
        }
        let old_path_entry = self.entries[&key][index].clone();
        let entry = &mut self.entries.get_mut(&key).expect("selected")[index];
        merge_update_headers(&mut entry.headers, headers);
        entry.stored_at = now;
        entry.last_access = now;
        let merged = entry.headers.clone();
        let (lifetime, must, initial_age) = freshness_lifetime(&merged, now);
        entry.freshness_lifetime = lifetime;
        entry.must_revalidate = must;
        entry.initial_age = initial_age;
        let cc_merged = parse_cache_control(&merged);
        entry.stale_while_revalidate = cc_merged.stale_while_revalidate;
        entry.stale_if_error = cc_merged.stale_if_error;
        entry.no_cache_response = cc_merged.no_cache;
        entry.authorized_reuse =
            cc_merged.public || cc_merged.s_maxage.is_some() || cc_merged.must_revalidate;
        entry.immutable = cc_merged.immutable;
        if let Some(etag) = header_value(headers, "etag") {
            entry.etag = Some(etag.to_string());
        }
        if let Some(lm) = header_value(headers, "last-modified") {
            entry.last_modified = Some(lm.to_string());
        }
        if let Some((fields, values)) = head_vary {
            entry.vary_fields = fields;
            entry.vary_values = values;
        }
        let out = entry.clone();
        if let Some(dir) = &self.disk_dir.clone() {
            let old_path = disk_path_for(dir, &old_path_entry);
            if old_path != disk_path_for(dir, &out) {
                let _ = std::fs::remove_file(old_path);
            }
            let _ = write_entry_file(dir, &out);
        }
        true
    }

    fn evict_to_cap(&mut self) {
        while self.bytes() > self.cap_bytes {
            let victim = self
                .entries
                .iter()
                .flat_map(|(key, variants)| {
                    variants
                        .iter()
                        .enumerate()
                        .map(move |(i, e)| (key.clone(), i, e.last_access, e.stored_at))
                })
                .min_by_key(|(_, i, last_access, stored_at)| (*last_access, *stored_at, *i))
                .map(|(key, i, _, _)| (key, i));
            let Some((key, index)) = victim else {
                break;
            };
            self.remove_variant(&key, index);
        }
    }
}

/// FNV-1a 64 over the URL plus, for a variant, its secondary
/// key (fields and selecting values, NUL-separated with a
/// distinct marker for an absent value), hex. A non-varying
/// entry keeps the legacy URL-only name, so pre-variant cache
/// directories load unchanged. Collision risk only means one
/// entry shadows another; the stored URL + secondary key are
/// verified against the file name on load and the map key is
/// the real URL, so a collision can never serve the wrong
/// page or variant.
fn disk_path_for(dir: &Path, entry: &CacheEntry) -> PathBuf {
    let mut hash: u64 = 0xcbf29ce484222325;
    let mut mix = |bytes: &[u8]| {
        for b in bytes {
            hash ^= *b as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
    };
    mix(entry.url.as_bytes());
    for (field, value) in entry.vary_fields.iter().zip(&entry.vary_values) {
        mix(&[0]);
        mix(field.as_bytes());
        mix(&[0]);
        match value {
            Some(v) => {
                mix(&[1]);
                mix(v.as_bytes());
            }
            None => mix(&[2]),
        }
    }
    dir.join(format!("{hash:016x}.entry"))
}

fn write_entry_file(dir: &Path, entry: &CacheEntry) -> std::io::Result<()> {
    let path = disk_path_for(dir, entry);
    // Containment: the final path must sit directly in `dir`.
    if path.parent() != Some(dir) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cache path escaped its directory",
        ));
    }
    let tmp = dir.join(format!(
        "{}.tmp{}",
        path.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ));
    std::fs::write(&tmp, encode_entry(entry))?;
    std::fs::rename(&tmp, &path)
}

fn put_u32(out: &mut Vec<u8>, n: u32) {
    out.extend_from_slice(&n.to_le_bytes());
}
fn put_i64(out: &mut Vec<u8>, n: i64) {
    out.extend_from_slice(&n.to_le_bytes());
}
fn put_str(out: &mut Vec<u8>, s: &str) {
    put_u32(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}
fn put_opt(out: &mut Vec<u8>, s: &Option<String>) {
    match s {
        Some(s) => {
            out.push(1);
            put_str(out, s);
        }
        None => out.push(0),
    }
}

fn encode_entry(e: &CacheEntry) -> Vec<u8> {
    let mut out = b"CRABBYCACHE1".to_vec();
    put_str(&mut out, &e.url);
    out.extend_from_slice(&e.status.to_le_bytes());
    put_i64(&mut out, e.stored_at);
    put_i64(&mut out, e.last_access);
    put_i64(&mut out, e.freshness_lifetime);
    out.push(u8::from(e.must_revalidate));
    put_opt(&mut out, &e.etag);
    put_opt(&mut out, &e.last_modified);
    put_u32(&mut out, e.headers.len() as u32);
    for (k, v) in &e.headers {
        put_str(&mut out, k);
        put_str(&mut out, v);
    }
    put_u32(&mut out, e.body.len() as u32);
    out.extend_from_slice(&e.body);
    // v2 tail: stale windows / reuse flags / initial age.
    // v1 readers stop after the body and ignore the tail.
    put_i64(&mut out, e.initial_age);
    put_opt_i64(&mut out, e.stale_while_revalidate);
    put_opt_i64(&mut out, e.stale_if_error);
    out.push(u8::from(e.no_cache_response));
    out.push(u8::from(e.authorized_reuse));
    out.push(u8::from(e.immutable));
    // v3 tail: the Vary secondary key (fields + selecting
    // values). Older readers stop after the v2 tail.
    put_u32(&mut out, e.vary_fields.len() as u32);
    for (field, value) in e.vary_fields.iter().zip(&e.vary_values) {
        put_str(&mut out, field);
        put_opt(&mut out, value);
    }
    out
}

fn put_opt_i64(out: &mut Vec<u8>, v: Option<i64>) {
    match v {
        Some(n) => {
            out.push(1);
            put_i64(out, n);
        }
        None => out.push(0),
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let slice = self.data.get(self.pos..self.pos + n)?;
        self.pos += n;
        Some(slice)
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn i64(&mut self) -> Option<i64> {
        Some(i64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn string(&mut self) -> Option<String> {
        let len = self.u32()? as usize;
        if len > 1024 * 1024 {
            return None;
        }
        String::from_utf8(self.take(len)?.to_vec()).ok()
    }
    fn opt_string(&mut self) -> Option<Option<String>> {
        match self.take(1)?[0] {
            0 => Some(None),
            1 => Some(Some(self.string()?)),
            _ => None,
        }
    }
}

fn decode_entry(data: &[u8]) -> Option<CacheEntry> {
    let mut r = Reader { data, pos: 0 };
    if r.take(12)? != b"CRABBYCACHE1" {
        return None;
    }
    let url = r.string()?;
    let status = u16::from_le_bytes(r.take(2)?.try_into().ok()?);
    let stored_at = r.i64()?;
    let last_access = r.i64()?;
    let freshness_lifetime = r.i64()?;
    let must_revalidate = r.take(1)?[0] != 0;
    let etag = r.opt_string()?;
    let last_modified = r.opt_string()?;
    let header_count = r.u32()? as usize;
    if header_count > 256 {
        return None;
    }
    let mut headers = Vec::new();
    for _ in 0..header_count {
        headers.push((r.string()?, r.string()?));
    }
    let body_len = r.u32()? as usize;
    if body_len > MAX_CACHE_ENTRY_BYTES {
        return None;
    }
    let body = r.take(body_len)?.to_vec();
    // v2 tail when present; a v1 entry derives the same fields
    // from its stored headers instead.
    let cc = parse_cache_control(&headers);
    let (initial_age, swr, sie, no_cache_response, authorized_reuse, immutable) =
        if r.pos < data.len() {
            let initial_age = r.i64()?;
            let opt = |r: &mut Reader| -> Option<Option<i64>> {
                match r.take(1)?[0] {
                    0 => Some(None),
                    1 => Some(Some(r.i64()?)),
                    _ => None,
                }
            };
            let swr = opt(&mut r)?;
            let sie = opt(&mut r)?;
            let flags = r.take(3)?;
            (
                initial_age,
                swr,
                sie,
                flags[0] != 0,
                flags[1] != 0,
                flags[2] != 0,
            )
        } else {
            (
                0,
                cc.stale_while_revalidate,
                cc.stale_if_error,
                cc.no_cache,
                cc.public || cc.s_maxage.is_some() || cc.must_revalidate,
                cc.immutable,
            )
        };
    // v3 tail when present: the Vary secondary key. A v1/v2
    // entry has none recorded; it was only ever stored when
    // its Vary was absent or Accept-Encoding-only (constant
    // then), so an empty key is exact -- but a crafted/legacy
    // entry varying on anything else has unknown selecting
    // values and must not be served blindly.
    let (vary_fields, vary_values) = if r.pos < data.len() {
        let count = r.u32()? as usize;
        if count > MAX_VARY_FIELDS {
            return None;
        }
        let mut fields = Vec::with_capacity(count);
        let mut values = Vec::with_capacity(count);
        for _ in 0..count {
            let field = r.string()?;
            let value = r.opt_string()?;
            if !is_header_token(&field)
                || field != field.to_ascii_lowercase()
                || is_sensitive_vary_field(&field)
                || fields.contains(&field)
                || value
                    .as_ref()
                    .map_or(false, |v| v.len() > MAX_VARY_VALUE_BYTES)
            {
                return None;
            }
            fields.push(field);
            values.push(value);
        }
        if r.pos != data.len() {
            return None; // trailing junk: tampered entry
        }
        // The recorded key must be the key the stored Vary
        // header names; a mismatch is a crafted entry.
        if vary_fields_of(&headers).as_ref() != Some(&fields) {
            return None;
        }
        (fields, values)
    } else {
        match vary_fields_of(&headers) {
            Some(fields) if fields.is_empty() || fields == ["accept-encoding".to_string()] => {
                (Vec::new(), Vec::new())
            }
            _ => return None,
        }
    };
    Some(CacheEntry {
        url,
        status,
        headers,
        body,
        stored_at,
        last_access,
        freshness_lifetime,
        etag,
        last_modified,
        must_revalidate,
        initial_age,
        stale_while_revalidate: swr,
        stale_if_error: sie,
        no_cache_response,
        authorized_reuse,
        immutable,
        vary_fields,
        vary_values,
    })
}

// ------------------------------------------------------------------ combined state

/// Jar + cache + privacy flag, the unit the engine holds.
#[derive(Default)]
pub struct NetState {
    pub cookies: CookieJar,
    pub cache: HttpCache,
    /// Known-host HSTS policies (see
    /// [`crate::transport_security`]); persisted as
    /// `hsts.txt` beside `cookies.txt` when opened on disk.
    pub hsts: HstsStore,
    pub block_third_party_cookies: bool,
    cookie_file: Option<PathBuf>,
    hsts_file: Option<PathBuf>,
}

impl NetState {
    pub fn new() -> Self {
        NetState {
            block_third_party_cookies: true,
            ..Self::default()
        }
    }

    /// Open persistent state under `dir`: `cookies.txt` plus a
    /// `cache/` subdirectory. Creates the directory. This is the
    /// only path that writes cookie/cache data to disk.
    pub fn open(dir: &Path) -> std::io::Result<NetState> {
        std::fs::create_dir_all(dir)?;
        let canon = dir.canonicalize()?;
        let cookie_file = canon.join("cookies.txt");
        let cookies = std::fs::read_to_string(&cookie_file)
            .map(|text| CookieJar::deserialize(&text, now_unix()))
            .unwrap_or_default();
        let mut cache = HttpCache::default();
        cache.open_disk(&canon.join("cache"))?;
        let hsts_file = canon.join("hsts.txt");
        let hsts = std::fs::read_to_string(&hsts_file)
            .map(|text| HstsStore::deserialize(&text, now_unix()))
            .unwrap_or_default();
        Ok(NetState {
            cookies,
            cache,
            hsts,
            block_third_party_cookies: true,
            cookie_file: Some(cookie_file),
            hsts_file: Some(hsts_file),
        })
    }

    /// Persist the cookie jar if a file is attached. Cache
    /// entries are written through on store.
    pub fn save_cookies(&self) {
        if let Some(path) = &self.cookie_file {
            if let Some(parent) = path.parent() {
                let tmp = parent.join(format!(".cookies.tmp{}", std::process::id()));
                if std::fs::write(&tmp, self.cookies.serialize(now_unix())).is_ok() {
                    let _ = std::fs::rename(&tmp, path);
                }
            }
        }
    }

    /// Persist HSTS pins if a file is attached (same
    /// write-temp-then-rename discipline as cookies).
    pub fn save_hsts(&self) {
        if let Some(path) = &self.hsts_file {
            if let Some(parent) = path.parent() {
                let tmp = parent.join(format!(".hsts.tmp{}", std::process::id()));
                if std::fs::write(&tmp, self.hsts.serialize(now_unix())).is_ok() {
                    let _ = std::fs::rename(&tmp, path);
                }
            }
        }
    }

    pub fn context(
        &self,
        top_level_host: Option<String>,
        top_level_scheme: Option<String>,
        top_level_navigation: bool,
        method_is_safe: bool,
    ) -> CookieContext {
        CookieContext {
            top_level_host,
            top_level_scheme,
            top_level_navigation,
            method_is_safe,
            block_third_party: self.block_third_party_cookies,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000; // 2027-01-15-ish

    fn ctx_nav() -> CookieContext {
        CookieContext::default()
    }
    fn ctx_sub(top: &str) -> CookieContext {
        CookieContext {
            top_level_host: Some(top.into()),
            top_level_scheme: Some("https".into()),
            top_level_navigation: false,
            method_is_safe: true,
            block_third_party: true,
        }
    }
    /// Cross-site top-level navigation from an https initiator.
    fn ctx_nav_from(top: &str, method_is_safe: bool) -> CookieContext {
        CookieContext {
            top_level_host: Some(top.into()),
            top_level_scheme: Some("https".into()),
            top_level_navigation: true,
            method_is_safe,
            block_third_party: true,
        }
    }

    #[test]
    fn http_date_roundtrip_and_variants() {
        assert_eq!(format_http_date(784111777), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(
            parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784111777)
        );
        assert_eq!(
            parse_http_date("Sunday, 06-Nov-94 08:49:37 GMT"),
            Some(784111777)
        );
        assert_eq!(parse_http_date("Sun Nov  6 08:49:37 1994"), Some(784111777));
        assert_eq!(parse_http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(parse_http_date("not a date"), None);
    }

    #[test]
    fn public_suffix_domain_and_same_site() {
        let mut jar = CookieJar::new();
        // Domain=co.uk is a public suffix: refused.
        assert!(!jar.store_from_header(
            "https://www.example.co.uk/",
            "a=1; Domain=co.uk; Path=/",
            &ctx_nav(),
            NOW
        ));
        // Domain=github.io likewise.
        assert!(!jar.store_from_header(
            "https://alice.github.io/",
            "a=1; Domain=github.io; Path=/",
            &ctx_nav(),
            NOW
        ));
        // Registrable domain cookie spans subdomains, and
        // a.example.co.uk is same-site with b.example.co.uk
        // (not third-party under the block).
        assert!(jar.store_from_header(
            "https://a.example.co.uk/",
            "sid=1; Domain=example.co.uk; Path=/; SameSite=Strict",
            &ctx_sub("b.example.co.uk"),
            NOW
        ));
        assert_eq!(
            jar.cookie_header("https://b.example.co.uk/", &ctx_sub("b.example.co.uk"), NOW)
                .as_deref(),
            Some("sid=1")
        );
        // A different registrable domain under co.uk is
        // third-party and blocked.
        assert!(!jar.store_from_header(
            "https://tracker.other.co.uk/",
            "t=1; Path=/",
            &ctx_sub("www.example.co.uk"),
            NOW
        ));
    }

    #[test]
    fn chips_partitioned_cookies() {
        let mut jar = CookieJar::new();
        // Partitioned without Secure is refused.
        assert!(!jar.store_from_header(
            "https://embed.example.net/",
            "p=1; Path=/; Partitioned",
            &ctx_sub("news.example.com"),
            NOW
        ));
        // Third-party partitioned cookie stores despite the
        // third-party block, keyed to the top-level site.
        assert!(jar.store_from_header(
            "https://embed.example.net/",
            "p=1; Path=/; Secure; Partitioned; SameSite=None; Max-Age=3600",
            &ctx_sub("news.example.com"),
            NOW
        ));
        // Unpartitioned third-party cookie still blocked.
        assert!(!jar.store_from_header(
            "https://embed.example.net/",
            "u=1; Path=/; Secure; SameSite=None",
            &ctx_sub("news.example.com"),
            NOW
        ));
        // Sent back under the same top-level site only.
        assert_eq!(
            jar.cookie_header(
                "https://embed.example.net/",
                &ctx_sub("news.example.com"),
                NOW
            )
            .as_deref(),
            Some("p=1")
        );
        assert_eq!(
            jar.cookie_header(
                "https://embed.example.net/",
                &ctx_sub("shop.example.org"),
                NOW
            ),
            None
        );
        // Not visible to document.cookie on the embed origin
        // itself (its partition is news.example.com), and a
        // first-party partitioned cookie is separate identity.
        assert_eq!(jar.document_cookie("https://embed.example.net/", NOW), "");
        assert!(jar.store_from_script(
            "https://embed.example.net/",
            "p=first; Path=/; Secure; Partitioned",
            NOW
        ));
        assert_eq!(
            jar.document_cookie("https://embed.example.net/", NOW),
            "p=first"
        );
        assert_eq!(jar.len(), 2, "partitions are distinct cookies");
        // Persistence round-trips the partition key; a v1
        // (9-field) line still loads as unpartitioned.
        let text = jar.serialize(NOW);
        let restored = CookieJar::deserialize(&text, NOW);
        assert_eq!(
            restored
                .cookie_header(
                    "https://embed.example.net/",
                    &ctx_sub("news.example.com"),
                    NOW
                )
                .as_deref(),
            Some("p=1")
        );
        let v1 = "# crabby-cookies v1\nold\tv\texample.com\t1\t/\t0\t0\tlax\t9999999999\n";
        let jar_v1 = CookieJar::deserialize(v1, NOW);
        assert_eq!(
            jar_v1
                .cookie_header("https://example.com/", &ctx_nav(), NOW)
                .as_deref(),
            Some("old=v")
        );
    }

    #[test]
    fn cookie_set_and_send_host_only_vs_domain() {
        let mut jar = CookieJar::new();
        assert!(jar.store_from_header(
            "https://www.example.com/app/page",
            "sid=abc; Path=/app; HttpOnly",
            &ctx_nav(),
            NOW
        ));
        assert!(jar.store_from_header(
            "https://www.example.com/",
            "wide=1; Domain=example.com; Path=/",
            &ctx_nav(),
            NOW
        ));
        // Host-only cookie not sent to sibling subdomain; domain
        // cookie is. Path scoping applies too.
        assert_eq!(
            jar.cookie_header("https://www.example.com/app/x", &ctx_nav(), NOW)
                .as_deref(),
            Some("sid=abc; wide=1")
        );
        assert_eq!(
            jar.cookie_header("https://api.example.com/app/x", &ctx_nav(), NOW)
                .as_deref(),
            Some("wide=1")
        );
        assert_eq!(
            jar.cookie_header("https://www.example.com/other", &ctx_nav(), NOW)
                .as_deref(),
            Some("wide=1")
        );
        // Path boundary: /app must not match /apple.
        assert_eq!(
            jar.cookie_header("https://www.example.com/apple", &ctx_nav(), NOW)
                .as_deref(),
            Some("wide=1")
        );
    }

    #[test]
    fn cookie_domain_validation_and_default_path() {
        let mut jar = CookieJar::new();
        // Foreign domain refused.
        assert!(!jar.store_from_header(
            "https://example.com/",
            "a=1; Domain=other.com",
            &ctx_nav(),
            NOW
        ));
        // Bare suffix refused.
        assert!(!jar.store_from_header("https://example.com/", "a=1; Domain=com", &ctx_nav(), NOW));
        // Default path is the directory of the request path.
        assert!(jar.store_from_header("https://example.com/app/sub/page", "d=1", &ctx_nav(), NOW));
        assert!(jar
            .cookie_header("https://example.com/app/sub/other", &ctx_nav(), NOW)
            .is_some());
        assert!(jar
            .cookie_header("https://example.com/app/other", &ctx_nav(), NOW)
            .is_none());
    }

    #[test]
    fn cookie_expiry_max_age_and_deletion() {
        let mut jar = CookieJar::new();
        assert!(jar.store_from_header(
            "https://example.com/",
            "a=1; Max-Age=60; Path=/",
            &ctx_nav(),
            NOW
        ));
        assert!(jar
            .cookie_header("https://example.com/", &ctx_nav(), NOW + 59)
            .is_some());
        assert!(jar
            .cookie_header("https://example.com/", &ctx_nav(), NOW + 61)
            .is_none());
        // Max-Age=0 deletes.
        assert!(jar.store_from_header("https://example.com/", "b=2; Path=/", &ctx_nav(), NOW));
        assert_eq!(jar.len(), 2);
        assert!(jar.store_from_header(
            "https://example.com/",
            "b=; Max-Age=0; Path=/",
            &ctx_nav(),
            NOW
        ));
        assert_eq!(jar.len(), 1);
        // Expires in the past deletes / never stores.
        assert!(jar.store_from_header(
            "https://example.com/",
            "c=3; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/",
            &ctx_nav(),
            NOW
        ));
        assert_eq!(jar.len(), 1);
        // Lifetime capped at 400 days.
        assert!(jar.store_from_header(
            "https://example.com/",
            "d=4; Max-Age=999999999; Path=/",
            &ctx_nav(),
            NOW
        ));
        assert!(jar
            .cookie_header(
                "https://example.com/",
                &ctx_nav(),
                NOW + MAX_COOKIE_LIFETIME_SECS + 1
            )
            .map(|h| !h.contains("d=4"))
            .unwrap_or(true));
    }

    #[test]
    fn cookie_secure_and_prefix_rules() {
        let mut jar = CookieJar::new();
        // Secure cookie over plain http (non-localhost) refused.
        assert!(!jar.store_from_header(
            "http://example.com/",
            "s=1; Secure; Path=/",
            &ctx_nav(),
            NOW
        ));
        assert!(jar.store_from_header(
            "https://example.com/",
            "s=1; Secure; Path=/",
            &ctx_nav(),
            NOW
        ));
        // Not sent over http; insecure overwrite refused.
        assert!(jar
            .cookie_header("http://example.com/", &ctx_nav(), NOW)
            .is_none());
        assert!(!jar.store_from_header("http://example.com/", "s=hijack; Path=/", &ctx_nav(), NOW));
        assert_eq!(
            jar.cookie_header("https://example.com/", &ctx_nav(), NOW)
                .as_deref(),
            Some("s=1")
        );
        // Prefixes.
        assert!(!jar.store_from_header(
            "https://example.com/",
            "__Host-a=1; Path=/",
            &ctx_nav(),
            NOW
        ));
        assert!(jar.store_from_header(
            "https://example.com/",
            "__Host-a=1; Secure; Path=/",
            &ctx_nav(),
            NOW
        ));
        assert!(!jar.store_from_header(
            "https://example.com/",
            "__Host-b=1; Secure; Domain=example.com; Path=/",
            &ctx_nav(),
            NOW
        ));
        assert!(!jar.store_from_header(
            "https://example.com/",
            "__Secure-c=1; Path=/",
            &ctx_nav(),
            NOW
        ));
    }

    #[test]
    fn cookie_samesite_and_third_party_blocking() {
        let mut jar = CookieJar::new();
        for (name, attr) in [
            ("strict_c", "SameSite=Strict"),
            ("lax_c", "SameSite=Lax"),
            ("none_c", "SameSite=None; Secure"),
            ("default_c", ""),
        ] {
            assert!(jar.store_from_header(
                "https://tracker.example.net/",
                &format!("{name}=1; Path=/; {attr}"),
                &ctx_nav(),
                NOW
            ));
        }
        // SameSite=None without Secure is refused at set time.
        assert!(!jar.store_from_header(
            "https://tracker.example.net/",
            "bad=1; SameSite=None; Path=/",
            &ctx_nav(),
            NOW
        ));
        // Cross-site subresource with third-party blocking on:
        // nothing sent, nothing stored.
        let blocked = ctx_sub("news.example.com");
        assert!(jar
            .cookie_header("https://tracker.example.net/pixel", &blocked, NOW)
            .is_none());
        assert!(!jar.store_from_header(
            "https://tracker.example.net/pixel",
            "tp=1; Path=/",
            &blocked,
            NOW
        ));
        // Blocking off: Strict withheld cross-site, Lax withheld
        // for subresource but sent on top-level GET navigation,
        // None sent.
        let mut open = ctx_sub("news.example.com");
        open.block_third_party = false;
        let header = jar
            .cookie_header("https://tracker.example.net/pixel", &open, NOW)
            .unwrap();
        assert!(header.contains("none_c=1"), "{header}");
        assert!(!header.contains("strict_c"), "{header}");
        assert!(!header.contains("lax_c"), "{header}");
        let mut nav = open.clone();
        nav.top_level_navigation = true;
        let header = jar
            .cookie_header("https://tracker.example.net/", &nav, NOW)
            .unwrap();
        assert!(
            header.contains("lax_c=1") && header.contains("default_c=1"),
            "{header}"
        );
        assert!(!header.contains("strict_c"), "{header}");
        // Same-site subresource sends everything.
        let same = ctx_sub("www.example.net");
        let header = jar
            .cookie_header("https://tracker.example.net/pixel", &same, NOW)
            .unwrap();
        assert!(header.contains("strict_c=1"), "{header}");
    }

    #[test]
    fn schemeful_same_site_strict_and_third_party() {
        let mut jar = CookieJar::new();
        for (name, attr) in [
            ("strict_c", "SameSite=Strict"),
            ("lax_c", "SameSite=Lax"),
            ("none_c", "SameSite=None; Secure"),
        ] {
            assert!(jar.store_from_header(
                "https://app.example.com/",
                &format!("{name}=1; Path=/; {attr}"),
                &ctx_nav(),
                NOW
            ));
        }
        // Same registrable domain, same scheme: same-site.
        let same = ctx_sub("www.example.com");
        let header = jar
            .cookie_header("https://app.example.com/x", &same, NOW)
            .unwrap();
        assert!(header.contains("strict_c=1"), "{header}");
        // Same domain, http top level embedding https: schemeful
        // cross-site, so the third-party block refuses all of it.
        let mut downgraded_top = ctx_sub("www.example.com");
        downgraded_top.top_level_scheme = Some("http".into());
        assert!(jar
            .cookie_header("https://app.example.com/x", &downgraded_top, NOW)
            .is_none());
        // With the block off, only SameSite=None rides along.
        downgraded_top.block_third_party = false;
        let header = jar
            .cookie_header("https://app.example.com/x", &downgraded_top, NOW)
            .unwrap();
        assert!(header.contains("none_c=1"), "{header}");
        assert!(!header.contains("strict_c"), "{header}");
        assert!(!header.contains("lax_c"), "{header}");
        // https top level, http subresource on the same domain:
        // also schemeful cross-site (Strict withheld even though
        // the cookie itself is not Secure-scoped).
        let mut open = ctx_sub("www.example.com");
        open.block_third_party = false;
        let header = jar
            .cookie_header("http://app.example.com/x", &open, NOW)
            .unwrap_or_default();
        assert!(!header.contains("strict_c"), "{header}");
        assert!(!header.contains("lax_c"), "{header}");
        // Unknown top-level scheme (legacy caller) falls back to
        // the domain-only comparison, documented in module docs.
        let mut legacy = ctx_sub("www.example.com");
        legacy.top_level_scheme = None;
        let header = jar
            .cookie_header("https://app.example.com/x", &legacy, NOW)
            .unwrap();
        assert!(header.contains("strict_c=1"), "{header}");
        // http initiator navigating to https on the same domain
        // is a cross-site navigation: Lax rides the GET, Strict
        // does not, and the third-party block does not refuse
        // the navigation outright.
        let mut nav = ctx_nav_from("www.example.com", true);
        nav.top_level_scheme = Some("http".into());
        let header = jar
            .cookie_header("https://app.example.com/", &nav, NOW)
            .unwrap();
        assert!(header.contains("lax_c=1"), "{header}");
        assert!(!header.contains("strict_c"), "{header}");
    }

    #[test]
    fn lax_allow_unsafe_grace_window() {
        let mut jar = CookieJar::new();
        for (name, attr) in [
            ("default_c", ""),
            ("explicit_c", "SameSite=Lax"),
            ("strict_c", "SameSite=Strict"),
            ("none_c", "SameSite=None; Secure"),
        ] {
            assert!(jar.store_from_header(
                "https://idp.example.net/",
                &format!("{name}=1; Path=/; {attr}"),
                &ctx_nav(),
                NOW
            ));
        }
        // Cross-site top-level POST one minute after setting:
        // the Lax-by-default cookie rides (login flow), the
        // explicit-Lax and Strict cookies do not.
        let post = ctx_nav_from("news.example.com", false);
        let header = jar
            .cookie_header("https://idp.example.net/callback", &post, NOW + 60)
            .unwrap();
        assert!(header.contains("default_c=1"), "{header}");
        assert!(header.contains("none_c=1"), "{header}");
        assert!(!header.contains("explicit_c"), "{header}");
        assert!(!header.contains("strict_c"), "{header}");
        // Boundary: exactly at the window edge still rides, one
        // second past it does not.
        let header = jar
            .cookie_header(
                "https://idp.example.net/callback",
                &post,
                NOW + LAX_ALLOW_UNSAFE_SECS,
            )
            .unwrap_or_default();
        assert!(header.contains("default_c=1"), "{header}");
        let header = jar
            .cookie_header(
                "https://idp.example.net/callback",
                &post,
                NOW + LAX_ALLOW_UNSAFE_SECS + 1,
            )
            .unwrap_or_default();
        assert!(!header.contains("default_c"), "{header}");
        // The grace never applies to subresource POSTs.
        let mut sub_post = ctx_sub("news.example.com");
        sub_post.method_is_safe = false;
        sub_post.block_third_party = false;
        let header = jar
            .cookie_header("https://idp.example.net/xhr", &sub_post, NOW + 60)
            .unwrap_or_default();
        assert!(!header.contains("default_c"), "{header}");
        // Safe-method navigation keeps ordinary Lax behaviour
        // long after the grace window.
        let get = ctx_nav_from("news.example.com", true);
        let header = jar
            .cookie_header("https://idp.example.net/", &get, NOW + 100_000)
            .unwrap();
        assert!(header.contains("default_c=1"), "{header}");
        assert!(header.contains("explicit_c=1"), "{header}");
        // Same-site POST navigation always sends Lax.
        let same_post = ctx_nav_from("www.example.net", false);
        let header = jar
            .cookie_header(
                "https://idp.example.net/callback",
                &same_post,
                NOW + 100_000,
            )
            .unwrap();
        assert!(header.contains("explicit_c=1"), "{header}");
        // Refreshing the cookie restarts its grace window.
        assert!(jar.store_from_header(
            "https://idp.example.net/",
            "default_c=2; Path=/",
            &ctx_nav(),
            NOW + 100_000
        ));
        let header = jar
            .cookie_header("https://idp.example.net/callback", &post, NOW + 100_060)
            .unwrap();
        assert!(header.contains("default_c=2"), "{header}");
    }

    #[test]
    fn top_level_navigation_is_first_party_under_third_party_block() {
        // Regression: with blocking on (the default), a
        // cross-site top-level navigation used to be treated as
        // third-party, so Lax cookies never rode the navigation
        // and the navigation response could not set cookies.
        let mut jar = CookieJar::new();
        assert!(jar.store_from_header(
            "https://shop.example.net/",
            "lax_c=1; Path=/; SameSite=Lax",
            &ctx_nav(),
            NOW
        ));
        assert!(jar.store_from_header(
            "https://shop.example.net/",
            "strict_c=1; Path=/; SameSite=Strict",
            &ctx_nav(),
            NOW
        ));
        let get = ctx_nav_from("news.example.com", true);
        assert!(get.block_third_party);
        let header = jar
            .cookie_header("https://shop.example.net/", &get, NOW)
            .unwrap();
        assert!(header.contains("lax_c=1"), "{header}");
        assert!(!header.contains("strict_c"), "{header}");
        // The navigation response may set cookies (first-party),
        // including on a cross-site POST navigation.
        assert!(jar.store_from_header(
            "https://shop.example.net/landing",
            "landed=1; Path=/",
            &get,
            NOW
        ));
        let post = ctx_nav_from("news.example.com", false);
        assert!(jar.store_from_header(
            "https://shop.example.net/callback",
            "posted=1; Path=/",
            &post,
            NOW
        ));
        // A cross-site subresource is still third-party: no
        // store, no send, under the same block.
        let sub = ctx_sub("news.example.com");
        assert!(!jar.store_from_header(
            "https://shop.example.net/pixel",
            "tp=1; Path=/",
            &sub,
            NOW
        ));
        assert!(jar
            .cookie_header("https://shop.example.net/pixel", &sub, NOW)
            .is_none());
    }

    #[test]
    fn chips_partition_key_is_schemeful() {
        let mut jar = CookieJar::new();
        // Partitioned under an https top level.
        assert!(jar.store_from_header(
            "https://embed.example.net/",
            "p=https-part; Path=/; Secure; Partitioned; SameSite=None; Max-Age=3600",
            &ctx_sub("news.example.com"),
            NOW
        ));
        // Same embed, same top-level domain, http top level:
        // a different partition, so nothing is sent.
        let mut http_top = ctx_sub("news.example.com");
        http_top.top_level_scheme = Some("http".into());
        assert!(jar
            .cookie_header("https://embed.example.net/", &http_top, NOW)
            .is_none());
        // It can hold its own cookie under that partition.
        assert!(jar.store_from_header(
            "https://embed.example.net/",
            "p=http-part; Path=/; Secure; Partitioned; SameSite=None; Max-Age=3600",
            &http_top,
            NOW
        ));
        assert_eq!(jar.len(), 2, "schemeful partitions are distinct");
        assert_eq!(
            jar.cookie_header(
                "https://embed.example.net/",
                &ctx_sub("news.example.com"),
                NOW
            )
            .as_deref(),
            Some("p=https-part")
        );
        assert_eq!(
            jar.cookie_header("https://embed.example.net/", &http_top, NOW)
                .as_deref(),
            Some("p=http-part")
        );
    }

    #[test]
    fn cookie_persistence_v3_grace_and_legacy_lines() {
        let mut jar = CookieJar::new();
        assert!(jar.store_from_header(
            "https://idp.example.net/",
            "default_c=1; Path=/; Max-Age=100000",
            &ctx_nav(),
            NOW
        ));
        let text = jar.serialize(NOW);
        assert!(text.starts_with("# crabby-cookies v3"), "{text}");
        let restored = CookieJar::deserialize(&text, NOW);
        let post = ctx_nav_from("news.example.com", false);
        // Grace survives the restart inside its window only.
        let header = restored
            .cookie_header("https://idp.example.net/cb", &post, NOW + 60)
            .unwrap_or_default();
        assert!(header.contains("default_c=1"), "{header}");
        let header = restored
            .cookie_header(
                "https://idp.example.net/cb",
                &post,
                NOW + LAX_ALLOW_UNSAFE_SECS + 1,
            )
            .unwrap_or_default();
        assert!(!header.contains("default_c"), "{header}");
        // Legacy v2 (10-field) and v1 (9-field) lines load, but
        // with no recorded set time / explicitness they never
        // earn the grace; ordinary Lax GET navigation works.
        for line in [
            format!(
                "old_c\t1\tidp.example.net\t1\t/\t0\t0\tlax\t{}\t-",
                NOW + 100_000
            ),
            format!(
                "old_c\t1\tidp.example.net\t1\t/\t0\t0\tlax\t{}",
                NOW + 100_000
            ),
        ] {
            let legacy = CookieJar::deserialize(&line, NOW);
            let header = legacy
                .cookie_header("https://idp.example.net/cb", &post, NOW + 60)
                .unwrap_or_default();
            assert!(!header.contains("old_c"), "{header}");
            let get = ctx_nav_from("news.example.com", true);
            let header = legacy
                .cookie_header("https://idp.example.net/", &get, NOW + 60)
                .unwrap_or_default();
            assert!(header.contains("old_c=1"), "{header}");
        }
        // Crafted v3 lines: a future set_at and a garbage set_at
        // both earn no grace.
        for set_at in [(NOW + 10_000).to_string(), "notanumber".to_string()] {
            let line = format!(
                "craft_c\t1\tidp.example.net\t1\t/\t0\t0\tlax\t{}\t-\t{set_at}\t0",
                NOW + 100_000
            );
            let crafted = CookieJar::deserialize(&line, NOW);
            let header = crafted
                .cookie_header("https://idp.example.net/cb", &post, NOW + 60)
                .unwrap_or_default();
            assert!(!header.contains("craft_c"), "{header}");
        }
    }

    #[test]
    fn document_cookie_hides_httponly_and_script_cannot_set_it() {
        let mut jar = CookieJar::new();
        assert!(jar.store_from_header(
            "https://example.com/",
            "secret=1; HttpOnly; Path=/",
            &ctx_nav(),
            NOW
        ));
        assert!(jar.store_from_script("https://example.com/", "visible=2; Path=/", NOW));
        assert_eq!(
            jar.document_cookie("https://example.com/", NOW),
            "visible=2"
        );
        assert!(!jar.store_from_script("https://example.com/", "secret=pwned; Path=/", NOW));
        assert!(!jar.store_from_script("https://example.com/", "x=1; HttpOnly; Path=/", NOW));
        let header = jar
            .cookie_header("https://example.com/", &ctx_nav(), NOW)
            .unwrap();
        assert!(header.contains("secret=1"), "{header}");
    }

    #[test]
    fn cookie_persistence_roundtrip_session_excluded() {
        let mut jar = CookieJar::new();
        jar.store_from_header(
            "https://example.com/",
            "persist=a%09b; Max-Age=3600; Path=/; HttpOnly; SameSite=Strict",
            &ctx_nav(),
            NOW,
        );
        jar.store_from_header("https://example.com/", "session=1; Path=/", &ctx_nav(), NOW);
        let text = jar.serialize(NOW);
        assert!(!text.contains("session"));
        let loaded = CookieJar::deserialize(&text, NOW + 10);
        assert_eq!(loaded.len(), 1);
        assert_eq!(
            loaded
                .cookie_header("https://example.com/", &ctx_nav(), NOW + 10)
                .as_deref(),
            Some("persist=a%09b")
        );
        // Expired on load: dropped.
        assert_eq!(CookieJar::deserialize(&text, NOW + 7200).len(), 0);
    }

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn cache_fresh_stale_and_revalidation() {
        let mut cache = HttpCache::new(DEFAULT_CACHE_CAP_BYTES);
        let h = headers(&[
            ("Content-Type", "text/html"),
            ("Cache-Control", "max-age=60"),
            ("ETag", "\"v1\""),
            ("Set-Cookie", "sid=secret; Path=/"),
        ]);
        assert!(cache.store("https://example.com/", 200, &h, b"<h1>hi</h1>", NOW, false));
        match cache.lookup("https://example.com/", NOW + 30) {
            CacheLookup::Fresh(e) => {
                assert_eq!(e.body, b"<h1>hi</h1>");
                // Set-Cookie is never stored/replayed.
                assert!(e.header("set-cookie").is_none());
            }
            other => panic!("expected fresh, got {other:?}"),
        }
        match cache.lookup("https://example.com/", NOW + 120) {
            CacheLookup::Stale(e) => assert_eq!(e.etag.as_deref(), Some("\"v1\"")),
            other => panic!("expected stale, got {other:?}"),
        }
        // 304 refreshes freshness.
        let h304 = headers(&[("Cache-Control", "max-age=60"), ("ETag", "\"v1\"")]);
        let entry = cache
            .revalidated("https://example.com/", &h304, NOW + 120)
            .unwrap();
        assert!(entry.is_fresh(NOW + 150));
        assert_eq!(entry.body, b"<h1>hi</h1>");
    }

    #[test]
    fn cache_directives_no_store_no_cache_vary_auth() {
        let mut cache = HttpCache::new(DEFAULT_CACHE_CAP_BYTES);
        assert!(!cache.store(
            "https://e.com/a",
            200,
            &headers(&[("Cache-Control", "no-store, max-age=60")]),
            b"x",
            NOW,
            false
        ));
        // no-cache: stored for revalidation, never fresh.
        assert!(cache.store(
            "https://e.com/b",
            200,
            &headers(&[("Cache-Control", "no-cache"), ("ETag", "\"e\"")]),
            b"x",
            NOW,
            false
        ));
        assert!(matches!(
            cache.lookup("https://e.com/b", NOW),
            CacheLookup::Stale(_)
        ));
        // Vary beyond Accept-Encoding: stored as a variant keyed
        // by the selecting value (absent here, since store()
        // carries no request headers); a request carrying the
        // field does not select it.
        assert!(cache.store(
            "https://e.com/c",
            200,
            &headers(&[("Cache-Control", "max-age=60"), ("Vary", "Accept-Language")]),
            b"x",
            NOW,
            false
        ));
        assert!(matches!(
            cache.lookup("https://e.com/c", NOW),
            CacheLookup::Fresh(_)
        ));
        assert!(matches!(
            cache.lookup_for_request(
                "https://e.com/c",
                NOW,
                &headers(&[("Accept-Language", "en")])
            ),
            CacheLookup::Miss
        ));
        assert!(cache.store(
            "https://e.com/d",
            200,
            &headers(&[("Cache-Control", "max-age=60"), ("Vary", "Accept-Encoding")]),
            b"x",
            NOW,
            false
        ));
        // Authorized request: not stored.
        assert!(!cache.store(
            "https://e.com/e",
            200,
            &headers(&[("Cache-Control", "max-age=60")]),
            b"x",
            NOW,
            true
        ));
        // No freshness and no validators: nothing reusable.
        assert!(!cache.store("https://e.com/f", 200, &headers(&[]), b"x", NOW, false));
        // Explicitly-fresh 404 is cacheable (RFC 9111 section
        // 3); a 500 is not stored even with max-age.
        assert!(cache.store(
            "https://e.com/g",
            404,
            &headers(&[("Cache-Control", "max-age=60")]),
            b"x",
            NOW,
            false
        ));
        assert!(!cache.store(
            "https://e.com/h500",
            500,
            &headers(&[("Cache-Control", "max-age=60")]),
            b"x",
            NOW,
            false
        ));
    }

    #[test]
    fn cache_heuristic_and_expires_freshness() {
        let mut cache = HttpCache::new(DEFAULT_CACHE_CAP_BYTES);
        let date = format_http_date(NOW);
        let lm = format_http_date(NOW - 1000);
        assert!(cache.store(
            "https://e.com/h",
            200,
            &headers(&[("Date", &date), ("Last-Modified", &lm)]),
            b"x",
            NOW,
            false
        ));
        // 10% of 1000s = 100s fresh.
        assert!(matches!(
            cache.lookup("https://e.com/h", NOW + 50),
            CacheLookup::Fresh(_)
        ));
        assert!(matches!(
            cache.lookup("https://e.com/h", NOW + 150),
            CacheLookup::Stale(_)
        ));
        let expires = format_http_date(NOW + 300);
        assert!(cache.store(
            "https://e.com/i",
            200,
            &headers(&[("Date", &date), ("Expires", &expires)]),
            b"x",
            NOW,
            false
        ));
        assert!(matches!(
            cache.lookup("https://e.com/i", NOW + 100),
            CacheLookup::Fresh(_)
        ));
    }

    #[test]
    fn cache_lru_eviction_to_cap() {
        let mut cache = HttpCache::new(300);
        let h = headers(&[("Cache-Control", "max-age=600")]);
        for i in 0..5 {
            cache.store(
                &format!("https://e.com/{i}"),
                200,
                &h,
                &[b'x'; 100],
                NOW + i,
                false,
            );
        }
        assert!(cache.bytes() <= 300, "{}", cache.bytes());
        // Oldest evicted, newest kept.
        assert!(matches!(
            cache.lookup("https://e.com/0", NOW + 10),
            CacheLookup::Miss
        ));
        assert!(matches!(
            cache.lookup("https://e.com/4", NOW + 10),
            CacheLookup::Fresh(_)
        ));
    }

    #[test]
    fn cache_disk_roundtrip_and_containment() {
        let dir = std::env::temp_dir().join(format!("crabby-cache-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cache = HttpCache::default();
        cache.open_disk(&dir).unwrap();
        let h = headers(&[
            ("Cache-Control", "max-age=600"),
            ("Content-Type", "text/html"),
        ]);
        assert!(cache.store("https://e.com/page?q=1", 200, &h, b"body", NOW, false));
        // A planted file with a traversal-ish name is ignored.
        std::fs::write(dir.join("..%2Fevil.entry"), b"junk").unwrap();
        std::fs::write(dir.join("deadbeef.entry"), b"junk").unwrap();
        let mut reopened = HttpCache::default();
        let loaded = reopened.open_disk(&dir).unwrap();
        assert_eq!(loaded, 1);
        match reopened.lookup("https://e.com/page?q=1", NOW + 1) {
            CacheLookup::Fresh(e) => assert_eq!(e.body, b"body"),
            other => panic!("expected fresh from disk, got {other:?}"),
        }
        reopened.clear();
        assert!(reopened.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_date_hostile_and_two_digit_years() {
        // Impossible calendar dates are invalid, not rolled over.
        assert_eq!(parse_http_date("Sun, 31 Feb 2027 08:49:37 GMT"), None);
        assert_eq!(parse_http_date("Sun, 31 Apr 2027 08:49:37 GMT"), None);
        assert_eq!(parse_http_date("Sun, 29 Feb 2027 08:49:37 GMT"), None);
        assert!(parse_http_date("Tue, 29 Feb 2028 08:49:37 GMT").is_some());
        assert_eq!(parse_http_date("Sun, 00 Nov 1994 08:49:37 GMT"), None);
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 24:49:37 GMT"), None);
        // Two-digit years in every shape, 70/69 window.
        assert_eq!(
            parse_http_date("Sun, 06 Nov 94 08:49:37 GMT"),
            Some(784111777)
        );
        assert_eq!(parse_http_date("Sun Nov  6 08:49:37 94"), Some(784111777));
        assert_eq!(
            parse_http_date("Sunday, 06-Nov-1994 08:49:37 GMT"),
            Some(784111777)
        );
        let y2069 = parse_http_date("Wed, 06 Nov 69 08:49:37 GMT").unwrap();
        assert!(
            format_http_date(y2069).contains("2069"),
            "{}",
            format_http_date(y2069)
        );
        let y1970 = parse_http_date("Thu, 06 Nov 70 08:49:37 GMT").unwrap();
        assert!(format_http_date(y1970).contains("1970"));
    }

    #[test]
    fn cookie_hostile_names_max_age_and_domain_dot() {
        let mut jar = CookieJar::new();
        for bad in [
            "a(b=1; Path=/",
            "a/b=1; Path=/",
            "a@b=1; Path=/",
            "a,b=1; Path=/",
        ] {
            assert!(
                !jar.store_from_header("https://example.com/", bad, &ctx_nav(), NOW),
                "{bad}"
            );
        }
        // Invalid Max-Age is ignored, Expires still applies;
        // `+60` must not become a 60-second cookie.
        assert!(jar.store_from_header(
            "https://example.com/",
            "m=1; Max-Age=+60; Path=/",
            &ctx_nav(),
            NOW
        ));
        assert!(jar
            .cookie_header("https://example.com/", &ctx_nav(), NOW + 3600)
            .is_some());
        assert!(jar.store_from_header(
            "https://example.com/",
            "n=1; Max-Age=60s; Max-Age=30; Path=/",
            &ctx_nav(),
            NOW
        ));
        // Trailing-dot Domain is the same host.
        assert!(jar.store_from_header(
            "https://www.example.com/",
            "d=1; Domain=.example.com.; Path=/",
            &ctx_nav(),
            NOW
        ));
        assert!(jar
            .cookie_header("https://api.example.com/", &ctx_nav(), NOW)
            .unwrap()
            .contains("d=1"));
        // Whitespace path attribute ignored -> default-path.
        assert!(jar.store_from_header(
            "https://example.com/app/page",
            "p=1; Path=/a b",
            &ctx_nav(),
            NOW
        ));
        assert!(jar
            .cookie_header("https://example.com/app/other", &ctx_nav(), NOW)
            .unwrap()
            .contains("p=1"));
    }

    #[test]
    fn cookie_replacement_keeps_creation_order_and_secure_shadow_refused() {
        let mut jar = CookieJar::new();
        assert!(jar.store_from_header("https://example.com/", "a=1; Path=/", &ctx_nav(), NOW));
        assert!(jar.store_from_header("https://example.com/", "b=2; Path=/", &ctx_nav(), NOW));
        // Refreshing `a` must not move it behind `b`.
        assert!(jar.store_from_header(
            "https://example.com/",
            "a=refreshed; Path=/",
            &ctx_nav(),
            NOW + 10
        ));
        assert_eq!(
            jar.cookie_header("https://example.com/", &ctx_nav(), NOW + 10)
                .as_deref(),
            Some("a=refreshed; b=2")
        );
        // Insecure origin cannot shadow a Secure cookie under a
        // different path, nor delete it that way.
        assert!(jar.store_from_header(
            "https://example.com/",
            "sid=real; Secure; Path=/app",
            &ctx_nav(),
            NOW
        ));
        assert!(!jar.store_from_header(
            "http://example.com/",
            "sid=shadow; Path=/",
            &ctx_nav(),
            NOW
        ));
        assert!(!jar.store_from_header(
            "http://example.com/",
            "sid=; Max-Age=0; Path=/",
            &ctx_nav(),
            NOW
        ));
        let header = jar
            .cookie_header("https://example.com/app/x", &ctx_nav(), NOW)
            .unwrap();
        assert!(
            header.contains("sid=real") && !header.contains("shadow"),
            "{header}"
        );
    }

    #[test]
    fn cookie_deserialize_rejects_crafted_invariants() {
        let text = "# crabby-cookies v2\n\
            ok\t1\texample.com\t1\t/\t0\t0\tlax\t9999999999\t-\n\
            suffix\t1\tco.uk\t0\t/\t0\t0\tlax\t9999999999\t-\n\
            none\t1\texample.com\t1\t/\t0\t0\tnone\t9999999999\t-\n\
            rel\t1\texample.com\t1\trelative\t0\t0\tlax\t9999999999\t-\n";
        let jar = CookieJar::deserialize(text, NOW);
        assert_eq!(jar.len(), 1);
        assert_eq!(
            jar.cookie_header("https://example.com/", &ctx_nav(), NOW)
                .as_deref(),
            Some("ok=1")
        );
    }

    #[test]
    fn cache_repeated_headers_and_directive_forms() {
        let mut cache = HttpCache::new(DEFAULT_CACHE_CAP_BYTES);
        // Second Cache-Control line forbids what the first allowed.
        assert!(!cache.store(
            "https://e.com/a",
            200,
            &headers(&[
                ("Cache-Control", "max-age=600"),
                ("Cache-Control", "no-store"),
            ]),
            b"x",
            NOW,
            false
        ));
        // Second Vary line counts too: both fields key the
        // variant, so a request matching only one misses.
        assert!(cache.store_for_request(
            "https://e.com/b",
            200,
            &headers(&[
                ("Cache-Control", "max-age=600"),
                ("Vary", "Accept-Encoding"),
                ("Vary", "Accept-Language"),
            ]),
            b"x",
            NOW,
            false,
            &headers(&[("Accept-Encoding", "gzip"), ("Accept-Language", "en")])
        ));
        assert!(matches!(
            cache.lookup_for_request(
                "https://e.com/b",
                NOW,
                &headers(&[("Accept-Encoding", "gzip")])
            ),
            CacheLookup::Miss
        ));
        // Quoted field-name forms and spaces around `=`.
        assert!(cache.store(
            "https://e.com/c",
            200,
            &headers(&[
                (
                    "Cache-Control",
                    "private=\"Set-Cookie, X-Custom\", max-age = 600"
                ),
                ("ETag", "\"e\""),
            ]),
            b"x",
            NOW,
            false
        ));
        assert!(matches!(
            cache.lookup("https://e.com/c", NOW + 10),
            CacheLookup::Fresh(_)
        ));
        assert!(cache.store(
            "https://e.com/d",
            200,
            &headers(&[
                ("Cache-Control", "no-cache=\"X-Custom\", max-age=600"),
                ("ETag", "\"e\""),
            ]),
            b"x",
            NOW,
            false
        ));
        assert!(matches!(
            cache.lookup("https://e.com/d", NOW),
            CacheLookup::Stale(_)
        ));
        // Duplicate max-age: smallest wins.
        assert!(cache.store(
            "https://e.com/e",
            200,
            &headers(&[
                ("Cache-Control", "max-age=600, max-age=10"),
                ("ETag", "\"e\"")
            ]),
            b"x",
            NOW,
            false
        ));
        assert!(matches!(
            cache.lookup("https://e.com/e", NOW + 20),
            CacheLookup::Stale(_)
        ));
    }

    #[test]
    fn cache_age_date_and_invalid_expires_freshness() {
        let mut cache = HttpCache::new(DEFAULT_CACHE_CAP_BYTES);
        // Generated an hour ago, max-age an hour: stale on arrival.
        let old_date = format_http_date(NOW - 3600);
        assert!(cache.store(
            "https://e.com/aged",
            200,
            &headers(&[
                ("Date", &old_date),
                ("Cache-Control", "max-age=3600"),
                ("ETag", "\"e\""),
            ]),
            b"x",
            NOW,
            false
        ));
        assert!(matches!(
            cache.lookup("https://e.com/aged", NOW),
            CacheLookup::Stale(_)
        ));
        // Age header larger than max-age: likewise.
        assert!(cache.store(
            "https://e.com/agehdr",
            200,
            &headers(&[
                ("Age", "7200"),
                ("Cache-Control", "max-age=3600"),
                ("ETag", "\"e\""),
            ]),
            b"x",
            NOW,
            false
        ));
        assert!(matches!(
            cache.lookup("https://e.com/agehdr", NOW),
            CacheLookup::Stale(_)
        ));
        // Invalid Expires is already expired; it must not fall
        // through to Last-Modified heuristic freshness.
        let lm = format_http_date(NOW - 100_000);
        assert!(cache.store(
            "https://e.com/badexp",
            200,
            &headers(&[("Expires", "0"), ("Last-Modified", &lm), ("ETag", "\"e\"")]),
            b"x",
            NOW,
            false
        ));
        assert!(matches!(
            cache.lookup("https://e.com/badexp", NOW),
            CacheLookup::Stale(_)
        ));
        // Heuristic freshness capped at a day.
        let ancient = format_http_date(NOW - 10 * 365 * 86400);
        let date = format_http_date(NOW);
        assert!(cache.store(
            "https://e.com/ancient",
            200,
            &headers(&[("Date", &date), ("Last-Modified", &ancient)]),
            b"x",
            NOW,
            false
        ));
        assert!(matches!(
            cache.lookup("https://e.com/ancient", NOW + 3600),
            CacheLookup::Fresh(_)
        ));
        assert!(matches!(
            cache.lookup(
                "https://e.com/ancient",
                NOW + MAX_HEURISTIC_FRESHNESS_SECS + 1
            ),
            CacheLookup::Stale(_)
        ));
    }

    #[test]
    fn cache_permanent_redirect_and_key_normalization() {
        let mut cache = HttpCache::new(DEFAULT_CACHE_CAP_BYTES);
        // 301 without explicit freshness is retained heuristically.
        assert!(cache.store(
            "https://e.com/old#frag",
            301,
            &headers(&[("Location", "/new")]),
            b"",
            NOW,
            false
        ));
        // Fragment, default port, host case and trailing dot are
        // the same cache entry.
        for url in [
            "https://e.com/old",
            "https://e.com/old#other",
            "https://E.com:443/old",
            "https://e.com./old",
        ] {
            match cache.lookup(url, NOW + 60) {
                CacheLookup::Fresh(e) => {
                    assert_eq!(e.status, 301);
                    assert_eq!(e.header("location"), Some("/new"));
                }
                other => panic!("{url}: expected fresh 301, got {other:?}"),
            }
        }
        // Explicitly expired 301 does not get heuristic freshness.
        let past = format_http_date(NOW - 60);
        assert!(cache.store(
            "https://e.com/gone",
            301,
            &headers(&[("Location", "/new"), ("Expires", &past), ("ETag", "\"e\"")]),
            b"",
            NOW,
            false
        ));
        assert!(matches!(
            cache.lookup("https://e.com/gone", NOW),
            CacheLookup::Stale(_)
        ));
        // Temporary redirects and 206 are not stored by default.
        for status in [302u16, 303, 307, 206] {
            assert!(!cache.store(
                &format!("https://e.com/t{status}"),
                status,
                &headers(&[("Location", "/new"), ("Cache-Control", "max-age=600")]),
                b"",
                NOW,
                false
            ));
        }
        assert_eq!(
            cache_key("https://user@E.com:443/a?b=1#frag"),
            "https://e.com/a?b=1"
        );
    }

    #[test]
    fn cache_304_no_store_and_hop_by_hop_merge() {
        let mut cache = HttpCache::new(DEFAULT_CACHE_CAP_BYTES);
        assert!(cache.store(
            "https://e.com/a",
            200,
            &headers(&[("Cache-Control", "max-age=10"), ("ETag", "\"e\"")]),
            b"body",
            NOW,
            false
        ));
        // 304 carrying hop-by-hop/credential headers: none merge.
        let entry = cache
            .revalidated(
                "https://e.com/a",
                &headers(&[
                    ("Cache-Control", "max-age=600"),
                    ("Connection", "close"),
                    ("Content-Encoding", "gzip"),
                    ("Set-Cookie", "sid=x; Path=/"),
                ]),
                NOW + 20,
            )
            .unwrap();
        assert!(entry.header("connection").is_none());
        assert!(entry.header("content-encoding").is_none());
        assert!(entry.header("set-cookie").is_none());
        assert!(matches!(
            cache.lookup("https://e.com/a", NOW + 30),
            CacheLookup::Fresh(_)
        ));
        // 304 saying no-store: served once, then gone.
        let entry = cache
            .revalidated(
                "https://e.com/a",
                &headers(&[("Cache-Control", "no-store")]),
                NOW + 40,
            )
            .unwrap();
        assert_eq!(entry.body, b"body");
        assert!(matches!(
            cache.lookup("https://e.com/a", NOW + 41),
            CacheLookup::Miss
        ));
    }

    fn decide(
        cache: &mut HttpCache,
        url: &str,
        now: i64,
        mode: CacheMode,
        req_cc: Option<&str>,
        authorized: bool,
    ) -> CacheDecision {
        let headers: Vec<(String, String)> = req_cc
            .map(|v| vec![("Cache-Control".into(), v.into())])
            .unwrap_or_default();
        cache.decide(
            url,
            now,
            mode,
            &RequestCacheDirectives::parse(&headers),
            authorized,
        )
    }

    #[test]
    fn cache_stale_while_revalidate_and_if_error_windows() {
        let mut cache = HttpCache::new(DEFAULT_CACHE_CAP_BYTES);
        assert!(cache.store(
            "https://e.com/swr",
            200,
            &headers(&[(
                "Cache-Control",
                "max-age=10, stale-while-revalidate=60, stale-if-error=120"
            )]),
            b"v1",
            NOW,
            false
        ));
        // Fresh: plain serve.
        assert!(matches!(
            decide(
                &mut cache,
                "https://e.com/swr",
                NOW + 5,
                CacheMode::Default,
                None,
                false
            ),
            CacheDecision::Serve {
                stale: false,
                revalidate_after: false,
                ..
            }
        ));
        // Inside SWR window: serve stale + revalidate after.
        match decide(
            &mut cache,
            "https://e.com/swr",
            NOW + 30,
            CacheMode::Default,
            None,
            false,
        ) {
            CacheDecision::Serve {
                entry,
                stale,
                revalidate_after,
            } => {
                assert!(stale && revalidate_after);
                assert_eq!(entry.body, b"v1");
                assert!(entry.stale_if_error_applies(NOW + 30, Some(503)));
                assert!(entry.stale_if_error_applies(NOW + 30, None));
                // A 404 is a real answer, never masked by stale.
                assert!(!entry.stale_if_error_applies(NOW + 30, Some(404)));
            }
            other => panic!("expected SWR serve, got {other:?}"),
        }
        // Past SWR but inside SIE: revalidate first, fallback held.
        assert!(matches!(
            decide(
                &mut cache,
                "https://e.com/swr",
                NOW + 100,
                CacheMode::Default,
                None,
                false
            ),
            CacheDecision::Revalidate { .. }
        ));
        // Past both windows: SIE no longer applies.
        match decide(
            &mut cache,
            "https://e.com/swr",
            NOW + 500,
            CacheMode::Default,
            None,
            false,
        ) {
            CacheDecision::Revalidate { entry } => {
                assert!(!entry.stale_if_error_applies(NOW + 500, Some(500)));
            }
            other => panic!("expected revalidate, got {other:?}"),
        }
        // must-revalidate and no-cache forbid stale serving even
        // with generous stale windows.
        for (path, cc) in [
            (
                "mr",
                "max-age=10, must-revalidate, stale-while-revalidate=600, stale-if-error=600",
            ),
            (
                "nc",
                "no-cache, stale-while-revalidate=600, stale-if-error=600",
            ),
        ] {
            let url = format!("https://e.com/{path}");
            assert!(cache.store(
                &url,
                200,
                &headers(&[("Cache-Control", cc), ("ETag", "\"e\"")]),
                b"x",
                NOW,
                false
            ));
            match decide(&mut cache, &url, NOW + 30, CacheMode::Default, None, false) {
                CacheDecision::Revalidate { entry } => {
                    assert!(!entry.stale_if_error_applies(NOW + 30, Some(503)));
                    assert!(!entry.in_swr_window(NOW + 30));
                }
                other => panic!("{path}: expected revalidate, got {other:?}"),
            }
        }
        // Malformed stale windows are ignored directives.
        assert!(cache.store(
            "https://e.com/bad",
            200,
            &headers(&[(
                "Cache-Control",
                "max-age=10, stale-while-revalidate=-5, stale-if-error=6.0"
            )]),
            b"x",
            NOW,
            false
        ));
        assert!(matches!(
            decide(
                &mut cache,
                "https://e.com/bad",
                NOW + 30,
                CacheMode::Default,
                None,
                false
            ),
            CacheDecision::Revalidate { .. }
        ));
    }

    #[test]
    fn cache_request_directives_and_modes() {
        let mut cache = HttpCache::new(DEFAULT_CACHE_CAP_BYTES);
        assert!(cache.store(
            "https://e.com/a",
            200,
            &headers(&[("Cache-Control", "max-age=600"), ("ETag", "\"e\"")]),
            b"body",
            NOW,
            false
        ));
        let url = "https://e.com/a";
        // Request no-cache / max-age=0 / min-fresh force revalidation of a fresh entry.
        for req in ["no-cache", "max-age=0", "min-fresh=1000"] {
            assert!(
                matches!(
                    decide(
                        &mut cache,
                        url,
                        NOW + 10,
                        CacheMode::Default,
                        Some(req),
                        false
                    ),
                    CacheDecision::Revalidate { .. }
                ),
                "{req}"
            );
        }
        // max-age above the age and small min-fresh still serve.
        assert!(matches!(
            decide(
                &mut cache,
                url,
                NOW + 10,
                CacheMode::Default,
                Some("max-age=60, min-fresh=60"),
                false
            ),
            CacheDecision::Serve { stale: false, .. }
        ));
        // Modes: no-store and reload bypass; no-cache revalidates;
        // force-cache/only-if-cached serve even stale.
        assert!(matches!(
            decide(&mut cache, url, NOW + 10, CacheMode::NoStore, None, false),
            CacheDecision::Network {
                stale_fallback: None
            }
        ));
        assert!(matches!(
            decide(&mut cache, url, NOW + 10, CacheMode::Reload, None, false),
            CacheDecision::Network {
                stale_fallback: None
            }
        ));
        assert!(matches!(
            decide(&mut cache, url, NOW + 10, CacheMode::NoCache, None, false),
            CacheDecision::Revalidate { .. }
        ));
        assert!(matches!(
            decide(
                &mut cache,
                url,
                NOW + 5000,
                CacheMode::ForceCache,
                None,
                false
            ),
            CacheDecision::Serve { stale: true, .. }
        ));
        assert!(matches!(
            decide(
                &mut cache,
                url,
                NOW + 5000,
                CacheMode::OnlyIfCached,
                None,
                false
            ),
            CacheDecision::Serve { stale: true, .. }
        ));
        assert!(matches!(
            decide(
                &mut cache,
                "https://e.com/missing",
                NOW,
                CacheMode::OnlyIfCached,
                None,
                false
            ),
            CacheDecision::OnlyIfCachedMiss
        ));
        assert!(matches!(
            decide(
                &mut cache,
                "https://e.com/missing",
                NOW,
                CacheMode::Default,
                Some("only-if-cached"),
                false
            ),
            CacheDecision::OnlyIfCachedMiss
        ));
        // Request max-stale accepts bounded / unbounded staleness.
        assert!(matches!(
            decide(
                &mut cache,
                url,
                NOW + 700,
                CacheMode::Default,
                Some("max-stale=200"),
                false
            ),
            CacheDecision::Serve { stale: true, .. }
        ));
        assert!(matches!(
            decide(
                &mut cache,
                url,
                NOW + 700,
                CacheMode::Default,
                Some("max-stale=50"),
                false
            ),
            CacheDecision::Revalidate { .. }
        ));
        assert!(matches!(
            decide(
                &mut cache,
                url,
                NOW + 99999,
                CacheMode::Default,
                Some("max-stale"),
                false
            ),
            CacheDecision::Serve { stale: true, .. }
        ));
        // Pragma: no-cache applies only without Cache-Control.
        let pragma = vec![("Pragma".into(), "no-cache".into())];
        assert!(RequestCacheDirectives::parse(&pragma).no_cache);
        let both = vec![
            ("Pragma".into(), "no-cache".into()),
            ("Cache-Control".into(), "max-age=60".into()),
        ];
        assert!(!RequestCacheDirectives::parse(&both).no_cache);
        // Immutable fresh entry survives reload.
        assert!(cache.store(
            "https://e.com/imm",
            200,
            &headers(&[("Cache-Control", "max-age=600, immutable")]),
            b"i",
            NOW,
            false
        ));
        assert!(matches!(
            decide(
                &mut cache,
                "https://e.com/imm",
                NOW + 10,
                CacheMode::Reload,
                None,
                false
            ),
            CacheDecision::Serve { stale: false, .. }
        ));
    }

    #[test]
    fn cache_authorized_reuse_exceptions_and_head_update() {
        let mut cache = HttpCache::new(DEFAULT_CACHE_CAP_BYTES);
        // Authorized response without an exception: not stored.
        assert!(!cache.store(
            "https://e.com/priv",
            200,
            &headers(&[("Cache-Control", "max-age=600")]),
            b"secret",
            NOW,
            true
        ));
        // Each section 3.5 exception makes it storable/reusable.
        for (path, cc) in [
            ("pub", "max-age=600, public"),
            ("sm", "max-age=600, s-maxage=600"),
            ("mr", "max-age=600, must-revalidate"),
        ] {
            let url = format!("https://e.com/{path}");
            assert!(
                cache.store(
                    &url,
                    200,
                    &headers(&[("Cache-Control", cc)]),
                    b"ok",
                    NOW,
                    true
                ),
                "{path}"
            );
            assert!(
                matches!(
                    decide(&mut cache, &url, NOW + 10, CacheMode::Default, None, true),
                    CacheDecision::Serve { .. }
                ),
                "{path} authorized reuse"
            );
        }
        // A plain entry is invisible to an authorized request.
        assert!(cache.store(
            "https://e.com/plain",
            200,
            &headers(&[("Cache-Control", "max-age=600")]),
            b"plain",
            NOW,
            false
        ));
        assert!(matches!(
            decide(
                &mut cache,
                "https://e.com/plain",
                NOW + 10,
                CacheMode::Default,
                None,
                true
            ),
            CacheDecision::Network {
                stale_fallback: None
            }
        ));
        assert!(matches!(
            decide(
                &mut cache,
                "https://e.com/plain",
                NOW + 10,
                CacheMode::OnlyIfCached,
                None,
                true
            ),
            CacheDecision::OnlyIfCachedMiss
        ));
        // HEAD refreshes freshness/headers, keeps the body.
        assert!(cache.head_update(
            "https://e.com/plain",
            200,
            &headers(&[
                ("Cache-Control", "max-age=600"),
                ("ETag", "\"new\""),
                ("X-Rev", "2")
            ]),
            NOW + 5000
        ));
        match decide(
            &mut cache,
            "https://e.com/plain",
            NOW + 5010,
            CacheMode::Default,
            None,
            false,
        ) {
            CacheDecision::Serve {
                entry,
                stale: false,
                ..
            } => {
                assert_eq!(entry.body, b"plain");
                assert_eq!(entry.etag.as_deref(), Some("\"new\""));
                assert_eq!(entry.header("x-rev"), Some("2"));
            }
            other => panic!("expected fresh serve after HEAD, got {other:?}"),
        }
        // HEAD no-store removes; HEAD on a miss creates nothing;
        // error HEAD leaves the entry alone.
        assert!(!cache.head_update("https://e.com/plain", 500, &headers(&[]), NOW + 5020));
        assert!(cache.head_update(
            "https://e.com/plain",
            200,
            &headers(&[("Cache-Control", "no-store")]),
            NOW + 5030
        ));
        assert!(matches!(
            cache.lookup("https://e.com/plain", NOW + 5031),
            CacheLookup::Miss
        ));
        assert!(!cache.head_update(
            "https://e.com/never",
            200,
            &headers(&[("Cache-Control", "max-age=600")]),
            NOW
        ));
    }

    #[test]
    fn cache_entry_v2_tail_roundtrip_and_v1_compat() {
        let mut cache = HttpCache::new(DEFAULT_CACHE_CAP_BYTES);
        assert!(cache.store(
            "https://e.com/v2",
            200,
            &headers(&[(
                "Cache-Control",
                "max-age=10, stale-while-revalidate=60, stale-if-error=120, public"
            )]),
            b"body",
            NOW,
            false
        ));
        let entry = match cache.lookup("https://e.com/v2", NOW) {
            CacheLookup::Fresh(e) => e,
            other => panic!("{other:?}"),
        };
        let decoded = decode_entry(&encode_entry(&entry)).expect("v2 decode");
        assert_eq!(decoded.stale_while_revalidate, Some(60));
        assert_eq!(decoded.stale_if_error, Some(120));
        assert!(decoded.authorized_reuse);
        // Truncating the v3 tail yields a v2 entry; truncating
        // both tails yields a v1 entry whose fields are
        // re-derived from the stored headers.
        let mut v2_bytes = encode_entry(&entry);
        v2_bytes.truncate(v2_bytes.len() - 4);
        let v2 = decode_entry(&v2_bytes).expect("v2 decode");
        assert_eq!(v2.stale_while_revalidate, Some(60));
        assert!(v2.vary_fields.is_empty());
        let mut bytes = encode_entry(&entry);
        bytes.truncate(bytes.len() - (4 + 8 + 9 + 9 + 3));
        let v1 = decode_entry(&bytes).expect("v1 decode");
        assert_eq!(v1.stale_while_revalidate, Some(60));
        assert_eq!(v1.body, b"body");
        // Warning header on stale serves.
        let warned = entry.with_stale_warning(true);
        assert_eq!(
            warned.header("warning"),
            Some("111 - \"Revalidation Failed\"")
        );
    }

    fn vary_store(
        cache: &mut HttpCache,
        url: &str,
        vary: &str,
        body: &[u8],
        now: i64,
        request: &[(&str, &str)],
    ) -> bool {
        cache.store_for_request(
            url,
            200,
            &headers(&[("Cache-Control", "max-age=600"), ("Vary", vary)]),
            body,
            now,
            false,
            &headers(request),
        )
    }

    fn fresh_body(cache: &mut HttpCache, url: &str, now: i64, request: &[(&str, &str)]) -> Vec<u8> {
        match cache.lookup_for_request(url, now, &headers(request)) {
            CacheLookup::Fresh(e) => e.body,
            other => panic!("expected fresh for {request:?}, got {other:?}"),
        }
    }

    #[test]
    fn cache_vary_variants_select_replace_and_invalidate() {
        let mut cache = HttpCache::new(DEFAULT_CACHE_CAP_BYTES);
        let url = "https://e.com/lang";
        assert!(vary_store(
            &mut cache,
            url,
            "Accept-Language",
            b"en",
            NOW,
            &[("Accept-Language", "en")]
        ));
        assert!(vary_store(
            &mut cache,
            url,
            "Accept-Language",
            b"fr",
            NOW + 1,
            &[("Accept-Language", "fr")]
        ));
        assert!(vary_store(
            &mut cache,
            url,
            "Accept-Language",
            b"none",
            NOW + 2,
            &[]
        ));
        assert_eq!(cache.len(), 3);
        assert_eq!(
            fresh_body(&mut cache, url, NOW + 3, &[("Accept-Language", "en")]),
            b"en"
        );
        assert_eq!(
            fresh_body(&mut cache, url, NOW + 3, &[("Accept-Language", "fr")]),
            b"fr"
        );
        assert_eq!(fresh_body(&mut cache, url, NOW + 3, &[]), b"none");
        // A language never stored misses; present-but-empty is
        // its own selecting value, distinct from absent.
        assert!(matches!(
            cache.lookup_for_request(url, NOW + 3, &headers(&[("Accept-Language", "de")])),
            CacheLookup::Miss
        ));
        assert!(matches!(
            cache.lookup_for_request(url, NOW + 3, &headers(&[("Accept-Language", "")])),
            CacheLookup::Miss
        ));
        // Re-storing the same selecting tuple replaces that
        // variant only.
        assert!(vary_store(
            &mut cache,
            url,
            "Accept-Language",
            b"en2",
            NOW + 4,
            &[("Accept-Language", "en")]
        ));
        assert_eq!(cache.len(), 3);
        assert_eq!(
            fresh_body(&mut cache, url, NOW + 5, &[("Accept-Language", "en")]),
            b"en2"
        );
        assert_eq!(
            fresh_body(&mut cache, url, NOW + 5, &[("Accept-Language", "fr")]),
            b"fr"
        );
        // Whitespace / list-combination normalization: repeated
        // request lines and OWS spellings select the same
        // variant; values stay case-sensitive.
        assert!(vary_store(
            &mut cache,
            "https://e.com/enc",
            "Accept-Encoding",
            b"gz",
            NOW,
            &[("Accept-Encoding", "gzip, deflate")]
        ));
        assert_eq!(
            fresh_body(
                &mut cache,
                "https://e.com/enc",
                NOW,
                &[("Accept-Encoding", "gzip,deflate")]
            ),
            b"gz"
        );
        assert_eq!(
            fresh_body(
                &mut cache,
                "https://e.com/enc",
                NOW,
                &[("Accept-Encoding", "gzip"), ("Accept-Encoding", "deflate")]
            ),
            b"gz"
        );
        assert!(matches!(
            cache.lookup_for_request(
                "https://e.com/enc",
                NOW,
                &headers(&[("Accept-Encoding", "GZIP, deflate")])
            ),
            CacheLookup::Miss
        ));
        // Unsafe-method invalidation drops every variant.
        cache.invalidate(url);
        assert!(matches!(
            cache.lookup_for_request(url, NOW + 6, &headers(&[("Accept-Language", "en")])),
            CacheLookup::Miss
        ));
        assert_eq!(cache.len(), 1); // only /enc remains
    }

    #[test]
    fn cache_vary_unstoreable_purges_and_caps() {
        let mut cache = HttpCache::new(DEFAULT_CACHE_CAP_BYTES);
        let url = "https://e.com/v";
        assert!(vary_store(
            &mut cache,
            url,
            "Accept-Language",
            b"en",
            NOW,
            &[("Accept-Language", "en")]
        ));
        // Vary: * is never stored and purges existing variants.
        assert!(!vary_store(
            &mut cache,
            url,
            "*",
            b"star",
            NOW + 1,
            &[("Accept-Language", "en")]
        ));
        assert!(cache.is_empty());
        // Credential selecting fields are never persisted.
        for field in ["Cookie", "Authorization", "Proxy-Authorization"] {
            assert!(vary_store(
                &mut cache,
                url,
                "Accept-Language",
                b"en",
                NOW,
                &[("Accept-Language", "en")]
            ));
            assert!(!vary_store(
                &mut cache,
                url,
                field,
                b"x",
                NOW + 1,
                &[(field, "secret")]
            ));
            assert!(cache.is_empty(), "{field} variant retained");
        }
        // Non-token field name, too many fields, oversized
        // selecting value: all unstoreable.
        assert!(!vary_store(&mut cache, url, "Bad Field", b"x", NOW, &[]));
        let many = (0..=MAX_VARY_FIELDS)
            .map(|i| format!("X-F{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        assert!(!vary_store(&mut cache, url, &many, b"x", NOW, &[]));
        let huge = "x".repeat(MAX_VARY_VALUE_BYTES + 1);
        assert!(!vary_store(
            &mut cache,
            url,
            "X-Big",
            b"x",
            NOW,
            &[("X-Big", &huge)]
        ));
        assert!(cache.is_empty());
        // Variant cap: LRU variant of the URL is evicted.
        for i in 0..=MAX_VARIANTS_PER_URL {
            let lang = format!("l{i}");
            assert!(vary_store(
                &mut cache,
                url,
                "Accept-Language",
                lang.as_bytes(),
                NOW + i as i64,
                &[("Accept-Language", &lang)]
            ));
        }
        assert_eq!(cache.len(), MAX_VARIANTS_PER_URL);
        assert!(matches!(
            cache.lookup_for_request(url, NOW + 99, &headers(&[("Accept-Language", "l0")])),
            CacheLookup::Miss
        ));
        let newest = format!("l{MAX_VARIANTS_PER_URL}");
        assert_eq!(
            fresh_body(&mut cache, url, NOW + 99, &[("Accept-Language", &newest)]),
            newest.as_bytes()
        );
    }

    #[test]
    fn cache_vary_no_store_and_field_set_change() {
        let mut cache = HttpCache::new(DEFAULT_CACHE_CAP_BYTES);
        let url = "https://e.com/ns";
        assert!(vary_store(
            &mut cache,
            url,
            "Accept-Language",
            b"en",
            NOW,
            &[("Accept-Language", "en")]
        ));
        assert!(vary_store(
            &mut cache,
            url,
            "Accept-Language",
            b"fr",
            NOW,
            &[("Accept-Language", "fr")]
        ));
        // A no-store response removes only its own variant.
        assert!(!cache.store_for_request(
            url,
            200,
            &headers(&[("Cache-Control", "no-store"), ("Vary", "Accept-Language")]),
            b"en-secret",
            NOW + 1,
            false,
            &headers(&[("Accept-Language", "en")]),
        ));
        assert!(matches!(
            cache.lookup_for_request(url, NOW + 2, &headers(&[("Accept-Language", "en")])),
            CacheLookup::Miss
        ));
        assert_eq!(
            fresh_body(&mut cache, url, NOW + 2, &[("Accept-Language", "fr")]),
            b"fr"
        );
        // A newer non-varying response shadows older variants
        // for every request (most recent suitable wins), while
        // a newer variant shadows only its selecting tuple.
        assert!(cache.store(
            url,
            200,
            &headers(&[("Cache-Control", "max-age=600")]),
            b"plain",
            NOW + 3,
            false
        ));
        assert_eq!(
            fresh_body(&mut cache, url, NOW + 4, &[("Accept-Language", "fr")]),
            b"plain"
        );
        assert!(vary_store(
            &mut cache,
            url,
            "Accept-Language",
            b"fr2",
            NOW + 5,
            &[("Accept-Language", "fr")]
        ));
        assert_eq!(
            fresh_body(&mut cache, url, NOW + 6, &[("Accept-Language", "fr")]),
            b"fr2"
        );
        assert_eq!(
            fresh_body(&mut cache, url, NOW + 6, &[("Accept-Language", "de")]),
            b"plain"
        );
    }

    #[test]
    fn cache_vary_decide_authorized_and_revalidation() {
        let mut cache = HttpCache::new(DEFAULT_CACHE_CAP_BYTES);
        let url = "https://e.com/d";
        // en fresh for 600s, fr stale immediately with a
        // validator: decide() answers per variant.
        assert!(vary_store(
            &mut cache,
            url,
            "Accept-Language",
            b"en",
            NOW,
            &[("Accept-Language", "en")]
        ));
        assert!(cache.store_for_request(
            url,
            200,
            &headers(&[
                ("Cache-Control", "max-age=0"),
                ("Vary", "Accept-Language"),
                ("ETag", "\"fr1\""),
            ]),
            b"fr",
            NOW,
            false,
            &headers(&[("Accept-Language", "fr")]),
        ));
        let directives = RequestCacheDirectives::default();
        match cache.decide_for_request(
            url,
            NOW + 10,
            CacheMode::Default,
            &directives,
            false,
            &headers(&[("Accept-Language", "en")]),
        ) {
            CacheDecision::Serve { entry, stale, .. } => {
                assert_eq!(entry.body, b"en");
                assert!(!stale);
            }
            other => panic!("expected en serve, got {other:?}"),
        }
        match cache.decide_for_request(
            url,
            NOW + 10,
            CacheMode::Default,
            &directives,
            false,
            &headers(&[("Accept-Language", "fr")]),
        ) {
            CacheDecision::Revalidate { entry } => assert_eq!(entry.body, b"fr"),
            other => panic!("expected fr revalidate, got {other:?}"),
        }
        // 304 refreshes only the fr variant and can re-key it
        // when Vary changes; en is untouched.
        let out = cache
            .revalidated_for_request(
                url,
                &headers(&[
                    ("Cache-Control", "max-age=600"),
                    ("Vary", "Accept-Language, X-Mode"),
                ]),
                NOW + 20,
                &headers(&[("Accept-Language", "fr"), ("X-Mode", "a")]),
            )
            .expect("304 reuse");
        assert_eq!(out.body, b"fr");
        assert!(matches!(
            cache.lookup_for_request(url, NOW + 21, &headers(&[("Accept-Language", "fr")])),
            CacheLookup::Miss
        ));
        assert_eq!(
            fresh_body(
                &mut cache,
                url,
                NOW + 21,
                &[("Accept-Language", "fr"), ("X-Mode", "a")]
            ),
            b"fr"
        );
        assert_eq!(
            fresh_body(&mut cache, url, NOW + 21, &[("Accept-Language", "en")]),
            b"en"
        );
        // A 304 varying on a credential serves once, then the
        // variant is gone.
        let out = cache
            .revalidated_for_request(
                url,
                &headers(&[("Cache-Control", "max-age=600"), ("Vary", "Cookie")]),
                NOW + 30,
                &headers(&[("Accept-Language", "en")]),
            )
            .expect("304 serve once");
        assert_eq!(out.body, b"en");
        assert!(matches!(
            cache.lookup_for_request(url, NOW + 31, &headers(&[("Accept-Language", "en")])),
            CacheLookup::Miss
        ));
        // Authorized requests see only section 3.5 variants,
        // per selecting tuple.
        let auth_url = "https://e.com/auth-vary";
        assert!(cache.store_for_request(
            auth_url,
            200,
            &headers(&[
                ("Cache-Control", "max-age=600, public"),
                ("Vary", "Accept-Language")
            ]),
            b"pub-en",
            NOW,
            true,
            &headers(&[("Accept-Language", "en")]),
        ));
        assert!(vary_store(
            &mut cache,
            auth_url,
            "Accept-Language",
            b"fr",
            NOW,
            &[("Accept-Language", "fr")]
        ));
        match cache.decide_for_request(
            auth_url,
            NOW + 1,
            CacheMode::OnlyIfCached,
            &directives,
            true,
            &headers(&[("Accept-Language", "en")]),
        ) {
            CacheDecision::Serve { entry, .. } => assert_eq!(entry.body, b"pub-en"),
            other => panic!("expected authorized serve, got {other:?}"),
        }
        assert!(matches!(
            cache.decide_for_request(
                auth_url,
                NOW + 1,
                CacheMode::OnlyIfCached,
                &directives,
                true,
                &headers(&[("Accept-Language", "fr")]),
            ),
            CacheDecision::OnlyIfCachedMiss
        ));
        // HEAD updates only its variant; HEAD no-store removes
        // only its variant.
        assert!(cache.head_update_for_request(
            auth_url,
            200,
            &headers(&[("Cache-Control", "max-age=0"), ("ETag", "\"e\"")]),
            NOW + 2,
            &headers(&[("Accept-Language", "fr")]),
        ));
        assert!(matches!(
            cache.lookup_for_request(auth_url, NOW + 3, &headers(&[("Accept-Language", "fr")])),
            CacheLookup::Stale(_)
        ));
        assert_eq!(
            fresh_body(&mut cache, auth_url, NOW + 3, &[("Accept-Language", "en")]),
            b"pub-en"
        );
    }

    #[test]
    fn cache_age_synthesized_on_serve() {
        let mut cache = HttpCache::new(DEFAULT_CACHE_CAP_BYTES);
        // Origin Age: 100 with max-age 600: fresh for 500s of
        // resident time, and served Age grows from 100.
        assert!(cache.store(
            "https://e.com/age",
            200,
            &headers(&[("Cache-Control", "max-age=600"), ("Age", "100")]),
            b"x",
            NOW,
            false
        ));
        match cache.lookup("https://e.com/age", NOW + 30) {
            CacheLookup::Fresh(e) => assert_eq!(e.header("age"), Some("130")),
            other => panic!("{other:?}"),
        }
        // No stored Age: synthesized from resident time alone,
        // exactly one Age line, stored entry unmutated (a later
        // lookup reports the later age, not a replay).
        assert!(cache.store(
            "https://e.com/age2",
            200,
            &headers(&[("Cache-Control", "max-age=600")]),
            b"x",
            NOW,
            false
        ));
        for (at, want) in [(NOW, "0"), (NOW + 45, "45"), (NOW + 90, "90")] {
            match cache.lookup("https://e.com/age2", at) {
                CacheLookup::Fresh(e) => {
                    assert_eq!(e.header("age"), Some(want));
                    assert_eq!(
                        e.headers
                            .iter()
                            .filter(|(k, _)| k.eq_ignore_ascii_case("age"))
                            .count(),
                        1
                    );
                }
                other => panic!("{other:?}"),
            }
        }
        // Stale serves and 304 reuse carry Age too; a 304 with
        // its own Age re-bases the synthesized value.
        assert!(cache.store(
            "https://e.com/age3",
            200,
            &headers(&[("Cache-Control", "max-age=10"), ("ETag", "\"e\"")]),
            b"x",
            NOW,
            false
        ));
        match cache.lookup("https://e.com/age3", NOW + 70) {
            CacheLookup::Stale(e) => assert_eq!(e.header("age"), Some("70")),
            other => panic!("{other:?}"),
        }
        let out = cache
            .revalidated(
                "https://e.com/age3",
                &headers(&[("Cache-Control", "max-age=600"), ("Age", "5")]),
                NOW + 70,
            )
            .expect("304");
        assert_eq!(out.header("age"), Some("5"));
        match cache.lookup("https://e.com/age3", NOW + 100) {
            CacheLookup::Fresh(e) => assert_eq!(e.header("age"), Some("35")),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn cache_vary_disk_roundtrip_and_tamper() {
        let dir =
            std::env::temp_dir().join(format!("crabby-cache-vary-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let url = "https://e.com/lang";
        {
            let mut cache = HttpCache::default();
            cache.open_disk(&dir).unwrap();
            assert!(vary_store(
                &mut cache,
                url,
                "Accept-Language",
                b"en",
                NOW,
                &[("Accept-Language", "en")]
            ));
            assert!(vary_store(
                &mut cache,
                url,
                "Accept-Language",
                b"fr",
                NOW,
                &[("Accept-Language", "fr")]
            ));
            assert!(cache.store(
                "https://e.com/plain",
                200,
                &headers(&[("Cache-Control", "max-age=600")]),
                b"plain",
                NOW,
                false
            ));
            assert_eq!(cache.len(), 3);
        }
        // Three distinct files; variants survive a reopen and
        // still select by language.
        let files = std::fs::read_dir(&dir).unwrap().count();
        assert_eq!(files, 3);
        let mut reopened = HttpCache::default();
        assert_eq!(reopened.open_disk(&dir).unwrap(), 3);
        assert_eq!(
            fresh_body(&mut reopened, url, NOW + 1, &[("Accept-Language", "en")]),
            b"en"
        );
        assert_eq!(
            fresh_body(&mut reopened, url, NOW + 1, &[("Accept-Language", "fr")]),
            b"fr"
        );
        // Invalidating removes every variant file.
        reopened.invalidate(url);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        // A crafted entry whose recorded secondary key does not
        // match its stored Vary header does not decode; neither
        // does one keyed by a credential field or with
        // trailing junk.
        let mut entry = match reopened.lookup("https://e.com/plain", NOW + 1) {
            CacheLookup::Fresh(e) => e,
            other => panic!("{other:?}"),
        };
        entry
            .headers
            .push(("Vary".into(), "Accept-Language".into()));
        assert!(decode_entry(&encode_entry(&entry)).is_none());
        entry.vary_fields = vec!["accept-language".into()];
        entry.vary_values = vec![Some("en".into())];
        assert!(decode_entry(&encode_entry(&entry)).is_some());
        entry.vary_fields = vec!["cookie".into()];
        entry
            .headers
            .retain(|(k, _)| !k.eq_ignore_ascii_case("vary"));
        entry.headers.push(("Vary".into(), "Cookie".into()));
        assert!(decode_entry(&encode_entry(&entry)).is_none());
        let mut bytes = encode_entry(&entry);
        bytes.push(0);
        assert!(decode_entry(&bytes).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
