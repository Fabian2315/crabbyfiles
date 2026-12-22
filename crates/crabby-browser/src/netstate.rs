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
//! * `Vary` responses other than `Accept-Encoding` are not stored
//!   (we always send the same Accept-Encoding), `Vary: *` never.
//! * Responses to authorized requests are not stored.
//! * Cache/cookie persistence is opt-in via a directory the shell
//!   supplies ([`NetState::open`]); the default process state is
//!   in-memory only, so nothing is written to disk silently.
//! * CHIPS partitioned cookies are real: `Partitioned` requires
//!   `Secure` from a trustworthy origin, the cookie is keyed by
//!   the top-level site, is stored/sent in third-party contexts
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
        let year = if yy >= 70 { 1900 + yy } else { 2000 + yy };
        let time: Vec<i64> = it.filter_map(|t| num(t)).collect();
        (day, month, year, time)
    } else {
        let mut day = None;
        let mut month = None;
        let mut year = None;
        let mut time: Vec<i64> = Vec::new();
        for tok in &tokens {
            if let Some(m) = month_of(tok) {
                month = Some(m);
            } else if let Some(n) = num(tok) {
                if tok.len() == 4 {
                    year = Some(n);
                } else if day.is_none() {
                    day = Some(n);
                } else if time.len() < 3 {
                    time.push(n);
                }
            }
            // Weekday names and GMT are ignored.
        }
        (day?, month?, year?, time)
    };
    if !(1..=31).contains(&day) {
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
}

pub const MAX_COOKIES: usize = 3000;
pub const MAX_COOKIES_PER_DOMAIN: usize = 180;
pub const MAX_COOKIE_BYTES: usize = 4096;
/// Browsers cap persistent cookie lifetime (Chrome: 400 days).
pub const MAX_COOKIE_LIFETIME_SECS: i64 = 400 * 86400;

/// Context a cookie decision is made in.
#[derive(Clone, Debug)]
pub struct CookieContext {
    /// Host of the top-level document, when known. `None` means
    /// the request itself is the top level (navigation).
    pub top_level_host: Option<String>,
    pub top_level_navigation: bool,
    pub method_is_get: bool,
    /// Privacy setting: refuse third-party cookies entirely.
    pub block_third_party: bool,
}

impl Default for CookieContext {
    fn default() -> Self {
        CookieContext {
            top_level_host: None,
            top_level_navigation: true,
            method_is_get: true,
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
        SameSite::Lax => same_site_request || (ctx.top_level_navigation && ctx.method_is_get),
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

    fn is_third_party(&self, request_host: &str, ctx: &CookieContext) -> bool {
        match &ctx.top_level_host {
            Some(top) => site_of(top) != site_of(request_host),
            None => false,
        }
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
        if name.is_empty()
            || name
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || c == ';' || c == '=')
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
                "domain" => domain_attr = Some(val.trim_start_matches('.').to_ascii_lowercase()),
                "path" => {
                    if val.starts_with('/') {
                        path_attr = Some(val);
                    }
                }
                "max-age" => max_age = val.parse::<i64>().ok(),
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
        if ctx.block_third_party && !partitioned && self.is_third_party(&parsed.host, ctx) {
            return false;
        }
        let partition_key = if partitioned {
            Some(site_of(
                ctx.top_level_host.as_deref().unwrap_or(&parsed.host),
            ))
        } else {
            None
        };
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
        if let Some(i) = existing {
            self.cookies.remove(i);
        }
        if expires_at.map(|e| e <= now).unwrap_or(false) {
            return true; // deletion
        }
        self.next_seq += 1;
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
            seq: self.next_seq,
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
        let third_party = self.is_third_party(&parsed.host, ctx);
        // The partition this request runs under: the top-level
        // site, or the request's own site when it is top-level.
        let partition = site_of(ctx.top_level_host.as_deref().unwrap_or(&parsed.host));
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
        let same_site_request = !self.is_third_party(&parsed.host, ctx);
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
        let mut out = String::from("# crabby-cookies v2\n");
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
            if f.len() != 9 && f.len() != 10 {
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
            if exp <= now || name.is_empty() || domain.is_empty() {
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
                partition_key: if f.len() == 10 && f[9] != "-" {
                    unesc(f[9])
                } else {
                    None
                },
                expires_at: Some(exp),
                seq: jar.next_seq,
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
}

impl CacheEntry {
    pub fn is_fresh(&self, now: i64) -> bool {
        // must-revalidate only bites once stale: a stale entry is
        // never served without revalidation (see lookup), but a
        // fresh one is served normally.
        now - self.stored_at < self.freshness_lifetime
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
                .sum::<usize>()) as u64
    }
}

#[derive(Debug)]
pub enum CacheLookup {
    Fresh(CacheEntry),
    /// Stale but revalidatable / reusable after a 304.
    Stale(CacheEntry),
    Miss,
}

pub const DEFAULT_CACHE_CAP_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_CACHE_ENTRY_BYTES: usize = 8 * 1024 * 1024;

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

#[derive(Clone, Copy, Default)]
struct CacheControl {
    no_store: bool,
    no_cache: bool,
    private: bool,
    must_revalidate: bool,
    max_age: Option<i64>,
}

fn parse_cache_control(value: Option<&str>) -> CacheControl {
    let mut cc = CacheControl::default();
    let Some(value) = value else { return cc };
    for part in value.split(',') {
        let part = part.trim().to_ascii_lowercase();
        match part.as_str() {
            "no-store" => cc.no_store = true,
            "no-cache" => cc.no_cache = true,
            "private" => cc.private = true,
            "must-revalidate" | "proxy-revalidate" => cc.must_revalidate = true,
            _ => {
                if let Some(v) = part.strip_prefix("max-age=") {
                    cc.max_age = v.trim_matches('"').parse::<i64>().ok().map(|n| n.max(0));
                } else if let Some(v) = part.strip_prefix("s-maxage=") {
                    // Shared-cache directive; a private browser
                    // cache ignores it (RFC 9111 5.2.2).
                    let _ = v;
                }
            }
        }
    }
    cc
}

/// Freshness lifetime per RFC 9111 5.2/5.3, simplified: explicit
/// max-age, else Expires-Date, else 10% heuristic from
/// Last-Modified. `no-cache` means store-but-revalidate (0).
fn freshness_lifetime(headers: &[(String, String)], stored_at: i64) -> (i64, bool) {
    let cc = parse_cache_control(header_value(headers, "cache-control"));
    if cc.no_cache {
        return (0, true);
    }
    if let Some(max_age) = cc.max_age {
        let age = header_value(headers, "age")
            .and_then(|v| v.trim().parse::<i64>().ok())
            .unwrap_or(0)
            .max(0);
        return ((max_age - age).max(0), cc.must_revalidate);
    }
    if let Some(expires) = header_value(headers, "expires").and_then(parse_http_date) {
        let date = header_value(headers, "date")
            .and_then(parse_http_date)
            .unwrap_or(stored_at);
        return ((expires - date).max(0), cc.must_revalidate);
    }
    if let Some(lm) = header_value(headers, "last-modified").and_then(parse_http_date) {
        let date = header_value(headers, "date")
            .and_then(parse_http_date)
            .unwrap_or(stored_at);
        return (((date - lm).max(0)) / 10, cc.must_revalidate);
    }
    (0, cc.must_revalidate)
}

#[derive(Clone, Debug)]
pub struct HttpCache {
    entries: HashMap<String, CacheEntry>,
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

    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn bytes(&self) -> u64 {
        self.entries.values().map(|e| e.approx_bytes()).sum()
    }

    pub fn clear(&mut self) -> u64 {
        let bytes = self.bytes();
        if let Some(dir) = &self.disk_dir {
            for url in self.entries.keys() {
                let _ = std::fs::remove_file(disk_path(dir, url));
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
                if let Some(entry) = decode_entry(&bytes) {
                    // The file name must be the hash of its URL:
                    // a renamed/planted file cannot shadow another.
                    if disk_path(&canon, &entry.url) == path {
                        self.entries.insert(entry.url.clone(), entry);
                        loaded += 1;
                    }
                }
            }
        }
        self.disk_dir = Some(canon);
        self.evict_to_cap();
        Ok(loaded)
    }

    pub fn lookup(&mut self, url: &str, now: i64) -> CacheLookup {
        let Some(entry) = self.entries.get_mut(url) else {
            return CacheLookup::Miss;
        };
        entry.last_access = now;
        let entry = entry.clone();
        if entry.is_fresh(now) {
            CacheLookup::Fresh(entry)
        } else if entry.etag.is_some() || entry.last_modified.is_some() {
            CacheLookup::Stale(entry)
        } else {
            // Stale with no validators: keep it only as a 304
            // target is impossible, so drop it.
            self.remove(url);
            CacheLookup::Miss
        }
    }

    /// Drop any entry for `url` (unsafe-method invalidation).
    pub fn invalidate(&mut self, url: &str) {
        self.remove(url);
    }

    fn remove(&mut self, url: &str) {
        self.entries.remove(url);
        if let Some(dir) = &self.disk_dir {
            let _ = std::fs::remove_file(disk_path(dir, url));
        }
    }

    /// Decide storability and store a GET response. Returns true
    /// when stored. `request_had_authorization` and request
    /// `Cache-Control: no-store` are honored by the caller passing
    /// them in; response directives are parsed here.
    pub fn store(
        &mut self,
        url: &str,
        status: u16,
        headers: &[(String, String)],
        body: &[u8],
        now: i64,
        request_had_authorization: bool,
    ) -> bool {
        if status != 200 || body.len() > MAX_CACHE_ENTRY_BYTES || request_had_authorization {
            return false;
        }
        let cc = parse_cache_control(header_value(headers, "cache-control"));
        if cc.no_store {
            self.remove(url);
            return false;
        }
        // private is fine for a single-user browser cache.
        let _ = cc.private;
        if let Some(vary) = header_value(headers, "vary") {
            let fields: Vec<String> = vary
                .split(',')
                .map(|f| f.trim().to_ascii_lowercase())
                .collect();
            if fields.iter().any(|f| f != "accept-encoding") {
                return false;
            }
        }
        let (lifetime, must_revalidate) = freshness_lifetime(headers, now);
        let etag = header_value(headers, "etag").map(|v| v.to_string());
        let last_modified = header_value(headers, "last-modified").map(|v| v.to_string());
        if lifetime == 0 && etag.is_none() && last_modified.is_none() {
            return false; // nothing reusable
        }
        let stored_headers: Vec<(String, String)> = headers
            .iter()
            .filter(|(k, _)| {
                !k.eq_ignore_ascii_case("set-cookie")
                    && !k.eq_ignore_ascii_case("set-cookie2")
                    && !k.eq_ignore_ascii_case("content-length")
                    && !k.eq_ignore_ascii_case("transfer-encoding")
                    && !k.eq_ignore_ascii_case("connection")
                    // Body is stored decoded; never replay the
                    // encoding header on a cache hit.
                    && !k.eq_ignore_ascii_case("content-encoding")
            })
            .cloned()
            .collect();
        let entry = CacheEntry {
            url: url.to_string(),
            status,
            headers: stored_headers,
            body: body.to_vec(),
            stored_at: now,
            last_access: now,
            freshness_lifetime: lifetime,
            etag,
            last_modified,
            must_revalidate,
        };
        if let Some(dir) = &self.disk_dir {
            let _ = write_entry_file(dir, &entry);
        }
        self.entries.insert(url.to_string(), entry);
        self.evict_to_cap();
        true
    }

    /// A 304 arrived for `url`: merge its headers into the stored
    /// entry, refresh freshness, return the reusable entry.
    pub fn revalidated(
        &mut self,
        url: &str,
        headers_304: &[(String, String)],
        now: i64,
    ) -> Option<CacheEntry> {
        let entry = self.entries.get_mut(url)?;
        for (k, v) in headers_304 {
            if k.eq_ignore_ascii_case("set-cookie")
                || k.eq_ignore_ascii_case("content-length")
                || k.eq_ignore_ascii_case("transfer-encoding")
            {
                continue;
            }
            if let Some(slot) = entry
                .headers
                .iter_mut()
                .find(|(ek, _)| ek.eq_ignore_ascii_case(k))
            {
                slot.1 = v.clone();
            } else {
                entry.headers.push((k.clone(), v.clone()));
            }
        }
        entry.stored_at = now;
        entry.last_access = now;
        let (lifetime, must) = freshness_lifetime(&entry.headers.clone(), now);
        entry.freshness_lifetime = lifetime;
        entry.must_revalidate = must;
        if let Some(etag) = header_value(headers_304, "etag") {
            entry.etag = Some(etag.to_string());
        }
        if let Some(lm) = header_value(headers_304, "last-modified") {
            entry.last_modified = Some(lm.to_string());
        }
        let out = entry.clone();
        if let Some(dir) = &self.disk_dir.clone() {
            let _ = write_entry_file(dir, &out);
        }
        Some(out)
    }

    fn evict_to_cap(&mut self) {
        while self.bytes() > self.cap_bytes {
            let Some(victim) = self
                .entries
                .values()
                .min_by_key(|e| e.last_access)
                .map(|e| e.url.clone())
            else {
                break;
            };
            self.remove(&victim);
        }
    }
}

/// FNV-1a 64 over the URL, hex. Collision risk only means one
/// entry shadows another; the stored URL is verified on load and
/// on lookup the map key is the real URL, so a collision can
/// never serve the wrong page.
fn disk_path(dir: &Path, url: &str) -> PathBuf {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in url.bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    dir.join(format!("{hash:016x}.entry"))
}

fn write_entry_file(dir: &Path, entry: &CacheEntry) -> std::io::Result<()> {
    let path = disk_path(dir, &entry.url);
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
    out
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
        top_level_navigation: bool,
        method_is_get: bool,
    ) -> CookieContext {
        CookieContext {
            top_level_host,
            top_level_navigation,
            method_is_get,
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
            top_level_navigation: false,
            method_is_get: true,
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
        // Vary beyond Accept-Encoding: not stored.
        assert!(!cache.store(
            "https://e.com/c",
            200,
            &headers(&[("Cache-Control", "max-age=60"), ("Vary", "Accept-Language")]),
            b"x",
            NOW,
            false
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
        // Non-200 not stored.
        assert!(!cache.store(
            "https://e.com/g",
            404,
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
}
