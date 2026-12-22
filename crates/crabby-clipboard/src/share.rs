//! Share-safety depth (Clipboard Leap-5): preparing
//! non-sensitive history content to leave the app, and
//! previewing content coming in, without weakening the
//! sensitive-entry invariants the rest of the crate holds.
//!
//! Four related pieces, all pure and non-mutating except
//! [`apply_import_plan`]:
//!
//! - **Redaction policies** ([`redact_text`] /
//!   [`redact_entry`]): mask personal-data-shaped spans
//!   (emails, phone numbers, IP addresses, URL queries,
//!   home-directory user names, UUIDs, long hex strings) in
//!   otherwise shareable text, with a per-category report
//!   that never echoes the masked content. This is *not* a
//!   secret scrubber: text that already looks sensitive is
//!   refused outright, exactly like transforms and export,
//!   and a redacted result that still looks sensitive is
//!   refused rather than returned half-cleaned.
//! - **Snippet templates** ([`expand_template`],
//!   [`template_variables`]): `{{name}}` variables with
//!   `{{name|fallback}}` defaults, built-in UTC
//!   date/time variables, and `{{entry:ID}}` references to
//!   non-sensitive entries. Substituted values are never
//!   re-expanded, so a value containing `{{...}}` cannot
//!   recurse or smuggle a second expansion, and an
//!   expansion that produces sensitive-looking text is
//!   refused.
//! - **Format negotiation** ([`negotiate_format`]): pick
//!   the best representation (plain / HTML / RTF /
//!   Markdown) for a target's declared capabilities and
//!   byte budget, with the rejected alternatives and any
//!   fidelity loss named instead of silently dropped.
//! - **Import-conflict planning** ([`plan_import_conflicts`]
//!   / [`apply_import_plan`]): a dry-run classification of
//!   import candidates against current history — new,
//!   exact duplicate, near duplicate, duplicate within the
//!   batch, sensitive-refused, invalid — under an explicit
//!   near-duplicate policy, then an apply step that
//!   re-validates every candidate against the history as
//!   it stands at apply time. The plan never carries
//!   candidate text, so a refused sensitive candidate is
//!   not echoed back in the report.
//!
//! Honest limits: redaction detection is heuristic (like
//! sensitive detection) and cannot catch every personal
//! datum — names, street addresses and free-form account
//! numbers are not attempted. Fingerprint masks are a
//! non-cryptographic FNV-1a hash for recognising "the same
//! value again", not a privacy guarantee for low-entropy
//! values. Templates have no conditionals or loops by
//! design. Negotiation produces payloads for a host to
//! place on a clipboard or send; it does not talk to any
//! platform clipboard itself.

use crate::insights::{normalize_for_dedupe, similarity_score, MAX_ANALYSIS_ENTRIES};
use crate::model::MAX_ENTRY_BYTES;
use crate::model::{looks_sensitive, AddOutcome, Entry, EntryKind, History, Source};
use crate::rich::plain_text_to_rtf;
use std::collections::HashMap;

/// Cap on template bytes accepted for expansion/listing.
pub const MAX_TEMPLATE_BYTES: usize = 64 * 1024;
/// Cap on distinct variables in one template.
pub const MAX_TEMPLATE_VARIABLES: usize = 128;
/// Cap on caller-supplied template variable values.
pub const MAX_TEMPLATE_VALUES: usize = 256;
/// Cap on candidates in one import-conflict plan.
pub const MAX_PLAN_CANDIDATES: usize = 2_000;

// --------------------------------------------------------------------
// Redaction policies
// --------------------------------------------------------------------

/// A category of personal-data-shaped span redaction can mask.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RedactionCategory {
    Email,
    Phone,
    Ipv4,
    Ipv6,
    /// Query string / fragment of an http(s) URL (tracking
    /// parameters and signed-URL material ride there).
    UrlQuery,
    /// The user-name segment of `/home/<user>/…`,
    /// `/Users/<user>/…` or `C:\Users\<user>\…` paths.
    HomePathUser,
    Uuid,
    /// Hex string of 32+ characters (hashes, ids, keys that
    /// did not trip sensitive detection).
    LongHex,
    /// MAC address (`aa:bb:cc:dd:ee:ff`, hyphen or Cisco
    /// dotted form): a stable device identifier.
    MacAddress,
    /// Latitude/longitude pair (`51.5074,-0.1278`) with
    /// at least three decimal places: precise location.
    Coordinates,
}

impl RedactionCategory {
    pub const ALL: [RedactionCategory; 10] = [
        RedactionCategory::Email,
        RedactionCategory::Phone,
        RedactionCategory::Ipv4,
        RedactionCategory::Ipv6,
        RedactionCategory::UrlQuery,
        RedactionCategory::HomePathUser,
        RedactionCategory::Uuid,
        RedactionCategory::LongHex,
        RedactionCategory::MacAddress,
        RedactionCategory::Coordinates,
    ];
    pub fn label(self) -> &'static str {
        match self {
            RedactionCategory::Email => "email",
            RedactionCategory::Phone => "phone",
            RedactionCategory::Ipv4 => "ipv4",
            RedactionCategory::Ipv6 => "ipv6",
            RedactionCategory::UrlQuery => "url-query",
            RedactionCategory::HomePathUser => "home-path-user",
            RedactionCategory::Uuid => "uuid",
            RedactionCategory::LongHex => "long-hex",
            RedactionCategory::MacAddress => "mac-address",
            RedactionCategory::Coordinates => "coordinates",
        }
    }
}

/// How a masked span is rendered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaskStyle {
    /// `[email]`, `[phone]`, … — nothing of the value kept.
    Placeholder,
    /// First character + `***` + last two characters
    /// (character-safe; short values collapse to `***`).
    /// Enough to recognise which value was meant.
    Partial,
    /// `[email:1a2b3c4d]` — FNV-1a fingerprint (not
    /// cryptographic) so equal values mask equally.
    Fingerprint,
}

/// Which categories to mask, and how.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedactionPolicy {
    pub style: MaskStyle,
    pub email: bool,
    pub phone: bool,
    pub ipv4: bool,
    pub ipv6: bool,
    pub url_query: bool,
    pub home_path_user: bool,
    pub uuid: bool,
    pub long_hex: bool,
    pub mac_address: bool,
    pub coordinates: bool,
}

impl Default for RedactionPolicy {
    /// Everything on, placeholder style: the safe default
    /// for "make this shareable".
    fn default() -> Self {
        Self {
            style: MaskStyle::Placeholder,
            email: true,
            phone: true,
            ipv4: true,
            ipv6: true,
            url_query: true,
            home_path_user: true,
            uuid: true,
            long_hex: true,
            mac_address: true,
            coordinates: true,
        }
    }
}

impl RedactionPolicy {
    fn enabled(&self, category: RedactionCategory) -> bool {
        match category {
            RedactionCategory::Email => self.email,
            RedactionCategory::Phone => self.phone,
            RedactionCategory::Ipv4 => self.ipv4,
            RedactionCategory::Ipv6 => self.ipv6,
            RedactionCategory::UrlQuery => self.url_query,
            RedactionCategory::HomePathUser => self.home_path_user,
            RedactionCategory::Uuid => self.uuid,
            RedactionCategory::LongHex => self.long_hex,
            RedactionCategory::MacAddress => self.mac_address,
            RedactionCategory::Coordinates => self.coordinates,
        }
    }
}

/// One masked span. Byte range refers to the *original*
/// text; the original content is never included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedactionSpan {
    pub category: RedactionCategory,
    pub start: usize,
    pub end: usize,
}

/// Result of a redaction pass.
/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for RedactionReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedactionReport")
            .field("text_bytes", &self.text.len())
            .field("spans", &self.spans.len())
            .finish()
    }
}

#[derive(Clone, PartialEq)]
pub struct RedactionReport {
    pub text: String,
    pub spans: Vec<RedactionSpan>,
}

impl RedactionReport {
    pub fn count(&self, category: RedactionCategory) -> usize {
        self.spans.iter().filter(|s| s.category == category).count()
    }
    pub fn total(&self) -> usize {
        self.spans.len()
    }
    /// Content-free one-line summary, e.g.
    /// `redacted 3 spans (email×2, phone×1)`.
    pub fn summary(&self) -> String {
        if self.spans.is_empty() {
            return "nothing to redact".to_string();
        }
        let parts: Vec<String> = RedactionCategory::ALL
            .iter()
            .filter(|c| self.count(**c) > 0)
            .map(|c| format!("{}×{}", c.label(), self.count(*c)))
            .collect();
        format!(
            "redacted {} span{} ({})",
            self.spans.len(),
            if self.spans.len() == 1 { "" } else { "s" },
            parts.join(", ")
        )
    }
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn render_mask(style: MaskStyle, category: RedactionCategory, value: &str) -> String {
    match style {
        MaskStyle::Placeholder => format!("[{}]", category.label()),
        MaskStyle::Fingerprint => {
            format!(
                "[{}:{:08x}]",
                category.label(),
                fnv1a64(value.as_bytes()) as u32
            )
        }
        MaskStyle::Partial => {
            let chars: Vec<char> = value.chars().collect();
            if chars.len() <= 4 {
                "***".to_string()
            } else {
                let last2: String = chars[chars.len() - 2..].iter().collect();
                format!("{}***{}", chars[0], last2)
            }
        }
    }
}

/// Trim surrounding punctuation that is not part of a token
/// (sentence punctuation, brackets, quotes) and return the
/// byte range of the core within `text[start..end]`.
fn trim_token(text: &str, start: usize, end: usize) -> (usize, usize) {
    let slice = &text[start..end];
    let lead = slice.len()
        - slice
            .trim_start_matches(|c: char| matches!(c, '(' | '[' | '{' | '<' | '"' | '\''))
            .len();
    let trail = slice[lead..]
        .trim_end_matches(|c: char| {
            matches!(
                c,
                ')' | ']' | '}' | '>' | '"' | '\'' | '.' | ',' | ';' | ':' | '!' | '?'
            )
        })
        .len();
    (start + lead, start + lead + trail)
}

fn is_email(token: &str) -> bool {
    let Some((local, domain)) = token.split_once('@') else {
        return false;
    };
    if local.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || token.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let (host, tld) = domain.rsplit_once('.').unwrap_or((domain, ""));
    !host.is_empty()
        && tld.len() >= 2
        && tld.chars().all(|c| c.is_ascii_alphabetic())
        && local
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '%'))
        && domain
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-'))
}

fn is_ipv4(token: &str) -> bool {
    let mut parts = token.split('.');
    let mut count = 0;
    for part in &mut parts {
        count += 1;
        if part.is_empty()
            || part.len() > 3
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
            || part.parse::<u32>().map(|v| v > 255).unwrap_or(true)
        {
            return false;
        }
    }
    count == 4
}

fn is_ipv6(token: &str) -> bool {
    // Conservative: must contain "::" or exactly 7 colons,
    // every group 1-4 hex digits (empty only around "::").
    // An embedded IPv4 tail (`::ffff:192.0.2.1`,
    // `2001:db8::192.0.2.1`) counts as the last two
    // groups and must itself be a valid IPv4.
    if !token.contains(':')
        || token
            .chars()
            .any(|c| !(c.is_ascii_hexdigit() || c == ':' || c == '.'))
    {
        return false;
    }
    if token.contains('.') {
        let Some((head, tail)) = token.rsplit_once(':') else {
            return false;
        };
        if !is_ipv4(tail) {
            return false;
        }
        // `ffff::192.0.2.1` splits to head `ffff:` and
        // `::192.0.2.1` to head `:`: a trailing colon on
        // the head is the second half of the `::`, and
        // then no second `::` may remain in the head.
        let (head, compressed, trailing) = match head.strip_suffix(':') {
            Some(stripped) => (stripped, true, true),
            None => (head, head.contains("::"), false),
        };
        // One compression total: a trailing-colon `::`
        // plus another `::` in the head is two.
        if head.matches("::").count() > usize::from(!trailing) {
            return false;
        }
        let groups: Vec<&str> = head.split(':').filter(|g| !g.is_empty()).collect();
        let groups_ok = groups
            .iter()
            .all(|g| g.len() <= 4 && g.bytes().all(|b| b.is_ascii_hexdigit()));
        // No empty group except the one `::` compression.
        let empties = head.split(':').filter(|g| g.is_empty()).count();
        let empties_ok = if head.is_empty() {
            compressed
        } else if compressed {
            empties <= 2
        } else {
            empties == 0
        };
        return groups_ok
            && empties_ok
            && if compressed {
                groups.len() <= 5
            } else {
                groups.len() == 6
            };
    }
    if let Some((left, right)) = token.split_once("::") {
        if right.contains("::") {
            return false;
        }
        let groups = |s: &str| {
            s.is_empty()
                || s.split(':').all(|g| {
                    !g.is_empty() && g.len() <= 4 && g.bytes().all(|b| b.is_ascii_hexdigit())
                })
        };
        let total = left.split(':').filter(|g| !g.is_empty()).count()
            + right.split(':').filter(|g| !g.is_empty()).count();
        groups(left) && groups(right) && total <= 7 && token.len() >= 3
    } else {
        let groups: Vec<&str> = token.split(':').collect();
        groups.len() == 8
            && groups
                .iter()
                .all(|g| !g.is_empty() && g.len() <= 4 && g.bytes().all(|b| b.is_ascii_hexdigit()))
    }
}

fn is_uuid(token: &str) -> bool {
    let groups: Vec<&str> = token.split('-').collect();
    groups.len() == 5
        && [8usize, 4, 4, 4, 12]
            .iter()
            .zip(&groups)
            .all(|(len, g)| g.len() == *len && g.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn is_mac_address(token: &str) -> bool {
    // Colon/hyphen form: six groups of two hex digits
    // with one consistent separator.
    for sep in [':', '-'] {
        if token.contains(sep) {
            let groups: Vec<&str> = token.split(sep).collect();
            return groups.len() == 6
                && groups
                    .iter()
                    .all(|g| g.len() == 2 && g.bytes().all(|b| b.is_ascii_hexdigit()));
        }
    }
    // Cisco dotted form: three groups of four hex digits.
    let groups: Vec<&str> = token.split('.').collect();
    groups.len() == 3
        && groups
            .iter()
            .all(|g| g.len() == 4 && g.bytes().all(|b| b.is_ascii_hexdigit()))
        && token.bytes().any(|b| b.is_ascii_alphabetic())
}

/// Parse one coordinate component at `bytes[start..]`:
/// optional `-`, 1-3 integer digits, `.`, at least three
/// fraction digits. Returns (end, value).
fn parse_coordinate(bytes: &[u8], start: usize) -> Option<(usize, f64)> {
    let mut i = start;
    if bytes.get(i) == Some(&b'-') {
        i += 1;
    }
    let int_start = i;
    // Bounded scan: a coordinate has at most three
    // integer digits, so a long digit run refuses in
    // O(1) instead of rescanning the run.
    while i - int_start <= 3 && bytes.get(i).is_some_and(|b| b.is_ascii_digit()) {
        i += 1;
    }
    if !(1..=3).contains(&(i - int_start)) || bytes.get(i) != Some(&b'.') {
        return None;
    }
    i += 1;
    let frac_start = i;
    while bytes.get(i).is_some_and(|b| b.is_ascii_digit()) {
        i += 1;
    }
    if i - frac_start < 3 {
        return None;
    }
    let value: f64 = std::str::from_utf8(&bytes[start..i]).ok()?.parse().ok()?;
    Some((i, value))
}

/// Embedded `lat,lon` pairs in a token (`pos=51.5074,
/// -0.1278` without the space). Precision-gated (>= 3
/// decimal places, in-range values) so ratios and plain
/// decimal pairs stay visible.
fn coordinate_spans(token: &str, out: &mut Vec<(usize, usize)>) {
    let bytes = token.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let boundary = i == 0
            || !(bytes[i - 1].is_ascii_alphanumeric() || matches!(bytes[i - 1], b'.' | b'-'));
        if boundary && (bytes[i].is_ascii_digit() || bytes[i] == b'-') {
            if let Some((mid, lat)) = parse_coordinate(bytes, i) {
                if bytes.get(mid) == Some(&b',') {
                    // Glued (`51.5074,-0.1278`) or spaced
                    // (`51.5074, -0.1278`) pair.
                    let lon_start = if bytes.get(mid + 1) == Some(&b' ') {
                        mid + 2
                    } else {
                        mid + 1
                    };
                    if let Some((end, lon)) = parse_coordinate(bytes, lon_start) {
                        let tail_ok = bytes
                            .get(end)
                            .is_none_or(|b| !(b.is_ascii_digit() || *b == b'.'));
                        if tail_ok
                            && (-90.0..=90.0).contains(&lat)
                            && (-180.0..=180.0).contains(&lon)
                        {
                            out.push((i, end));
                            i = end;
                            continue;
                        }
                    }
                }
            }
        }
        i += 1;
    }
}

fn is_long_hex(token: &str) -> bool {
    token.len() >= 32
        && token.bytes().all(|b| b.is_ascii_hexdigit())
        // Pure digit strings are numbers, not hex ids.
        && token.bytes().any(|b| b.is_ascii_alphabetic())
}

/// Collect candidate spans for one whitespace-delimited
/// token. A token may yield a URL-query span (the query
/// part only) or a home-path-user span (the user segment
/// only) rather than masking the whole token. Embedded
/// shapes count too: `mailto:alice@example.com`,
/// `host=10.0.0.1:8080`, `path=/home/alice/notes`, an
/// email in a URL path, and `addr=[2001:db8::1]:443` must
/// not leak just because the whole token is not itself
/// the personal shape.
fn token_spans(text: &str, start: usize, end: usize, out: &mut Vec<RedactionSpan>) {
    let (s, e) = trim_token(text, start, end);
    if s >= e {
        return;
    }
    let token = &text[s..e];
    let lower = token.to_ascii_lowercase();
    let push =
        |category: RedactionCategory, start: usize, end: usize, out: &mut Vec<RedactionSpan>| {
            if start < end {
                out.push(RedactionSpan {
                    category,
                    start: s + start,
                    end: s + end,
                });
            }
        };
    // URL query/fragment, wherever the URL sits in the
    // token: bare, markdown-wrapped (`[docs](https://…)`)
    // or attribute-wrapped (`href="https://…"`) alike.
    // The query span ends at a wrapper delimiter so the
    // closing quote/bracket survives the mask.
    for scheme in ["https://", "http://"] {
        let mut from = 0;
        while let Some(at) = lower[from..].find(scheme) {
            let url_start = from + at;
            let rest = &token[url_start..];
            let url_end = rest
                .find(|c: char| matches!(c, '"' | '<' | '>'))
                .unwrap_or(rest.len());
            if let Some(q) = rest[..url_end].find(['?', '#']) {
                if q + 1 < url_end {
                    push(
                        RedactionCategory::UrlQuery,
                        url_start + q,
                        url_start + url_end,
                        out,
                    );
                }
            }
            from = url_start + scheme.len();
        }
    }
    // Scheme-less `www.` host with a query: the same
    // tracking/signed material rides there.
    {
        let mut from = 0;
        while let Some(at) = lower[from..].find("www.") {
            let host_start = from + at;
            let boundary = host_start == 0
                || !matches!(token.as_bytes()[host_start - 1], b if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'/'));
            if boundary {
                let rest = &token[host_start..];
                let host_end = rest
                    .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':')))
                    .unwrap_or(rest.len());
                let host = rest[..host_end].split(':').next().unwrap_or("");
                // `www.example.com`: a real dotted host
                // with an alphabetic TLD, not `www.` prose.
                let dotted = host.rsplit_once('.').is_some_and(|(before, tld)| {
                    before.contains('.')
                        && tld.len() >= 2
                        && tld.bytes().all(|b| b.is_ascii_alphabetic())
                });
                if dotted {
                    let url_end = rest
                        .find(|c: char| matches!(c, '"' | '<' | '>' | ')'))
                        .unwrap_or(rest.len());
                    if let Some(q) = rest[..url_end].find(['?', '#']) {
                        if q + 1 < url_end {
                            push(
                                RedactionCategory::UrlQuery,
                                host_start + q,
                                host_start + url_end,
                                out,
                            );
                        }
                    }
                }
            }
            from = host_start + 4;
        }
    }
    // Tilde home path (`~alice/notes.txt`): the user
    // segment is the same datum as `/home/alice/…`.
    {
        let bytes = token.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'~'
                && (i == 0
                    || matches!(
                        bytes[i - 1],
                        b'=' | b':' | b'"' | b'\'' | b'(' | b'[' | b'<' | b'`'
                    ))
            {
                let user_start = i + 1;
                let mut j = user_start;
                while j < bytes.len()
                    && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'.' | b'_' | b'-'))
                {
                    j += 1;
                }
                // Require the path slash: a bare `~alice`
                // mention or `~5` approximation is not a
                // home path.
                if j > user_start && bytes.get(j) == Some(&b'/') {
                    push(RedactionCategory::HomePathUser, i, j, out);
                }
                i = j.max(i + 1);
            } else {
                i += 1;
            }
        }
    }
    // Embedded UUID (`urn:uuid:550e8400-…`): the segment
    // scan below sees one colon-joined segment, so scan
    // for the 8-4-4-4-12 shape directly, bounded by
    // non-hex/non-hyphen so a longer hex run is not
    // carved up.
    {
        let bytes = token.as_bytes();
        let mut i = 0;
        while i + 36 <= bytes.len() {
            let boundary = i == 0 || !(bytes[i - 1].is_ascii_hexdigit() || bytes[i - 1] == b'-');
            let tail_ok = bytes
                .get(i + 36)
                .is_none_or(|b| !(b.is_ascii_hexdigit() || *b == b'-'));
            if boundary && tail_ok && token.get(i..i + 36).is_some_and(is_uuid) {
                push(RedactionCategory::Uuid, i, i + 36, out);
                i += 36;
            } else {
                i += 1;
            }
        }
    }
    // Home-path user, anywhere in the token.
    for prefix in ["/home/", "/users/"] {
        let mut from = 0;
        while let Some(at) = lower[from..].find(prefix) {
            let user_start = from + at + prefix.len();
            let rest = &token[user_start..];
            let user_len = rest
                .find(|c: char| matches!(c, '/' | '\\' | '?' | '#' | '"' | '\''))
                .unwrap_or(rest.len());
            if user_len > 0 {
                push(
                    RedactionCategory::HomePathUser,
                    user_start,
                    user_start + user_len,
                    out,
                );
            }
            from = user_start;
        }
    }
    if let Some(at) = lower.find(":\\users\\") {
        let user_start = at + 8;
        let rest = &token[user_start..];
        let user_len = rest.find('\\').unwrap_or(rest.len());
        if user_len > 0 {
            push(
                RedactionCategory::HomePathUser,
                user_start,
                user_start + user_len,
                out,
            );
        }
    }
    // Embedded email around each '@'.
    for (at, _) in token.match_indices('@') {
        let mut lo = at;
        while lo > 0 {
            let c = token[..lo].chars().next_back().unwrap_or(' ');
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '%') {
                lo -= c.len_utf8();
            } else {
                break;
            }
        }
        let mut hi = at + 1;
        while hi < token.len() {
            let c = token[hi..].chars().next().unwrap_or(' ');
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-') {
                hi += c.len_utf8();
            } else {
                break;
            }
        }
        while hi > at + 1 && matches!(&token[hi - 1..hi], "." | "-") {
            hi -= 1;
        }
        if is_email(&token[lo..hi]) {
            push(RedactionCategory::Email, lo, hi, out);
        }
    }
    // Embedded IPv4: any four consecutive dotted groups in
    // a digit/dot run (`999.1.1.1` stays: its only
    // four-group window is invalid).
    {
        let bytes = token.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if !bytes[i].is_ascii_digit() {
                i += 1;
                continue;
            }
            let run_start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            let run = &token[run_start..i];
            let groups: Vec<(usize, &str)> = {
                let mut v = Vec::new();
                let mut off = 0;
                for g in run.split('.') {
                    v.push((off, g));
                    off += g.len() + 1;
                }
                v
            };
            for w in groups.windows(4) {
                let cand_start = run_start + w[0].0;
                let cand_end = run_start + w[3].0 + w[3].1.len();
                if is_ipv4(&token[cand_start..cand_end]) {
                    push(RedactionCategory::Ipv4, cand_start, cand_end, out);
                    break;
                }
            }
        }
    }
    // Embedded UUID / IPv6 / long-hex segments, split on
    // delimiters such as `=`, `[`, `]`, `/`.
    {
        let bytes = token.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if !(bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b':' | b'.' | b'-')) {
                i += 1;
                continue;
            }
            let seg_start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b':' | b'.' | b'-'))
            {
                i += 1;
            }
            let mut lo = seg_start;
            let mut hi = i;
            // Trim edge punctuation, but keep a leading or
            // trailing `::`: it is the IPv6 compression
            // (`::ffff:192.0.2.1`, `2001:db8::`), not
            // punctuation around the address.
            while lo < hi
                && (matches!(bytes[lo], b'.' | b'-')
                    || (bytes[lo] == b':' && bytes.get(lo + 1) != Some(&b':')))
            {
                lo += 1;
            }
            while hi > lo
                && (matches!(bytes[hi - 1], b'.' | b'-')
                    || (bytes[hi - 1] == b':' && (hi < 2 || bytes[hi - 2] != b':')))
            {
                hi -= 1;
            }
            let segment = &token[lo..hi];
            let category = if is_uuid(segment) {
                Some(RedactionCategory::Uuid)
            } else if is_mac_address(segment) {
                Some(RedactionCategory::MacAddress)
            } else if is_ipv6(segment) {
                Some(RedactionCategory::Ipv6)
            } else if is_long_hex(segment) {
                Some(RedactionCategory::LongHex)
            } else {
                None
            };
            if let Some(category) = category {
                push(category, lo, hi, out);
            }
        }
    }
    // Embedded coordinate pairs.
    {
        let mut coords = Vec::new();
        coordinate_spans(token, &mut coords);
        for (lo, hi) in coords {
            push(RedactionCategory::Coordinates, lo, hi, out);
        }
    }
    // Whole-token shape (covers e.g. `+`-tagged emails the
    // segment scan splits).
    let category = if is_email(token) {
        Some(RedactionCategory::Email)
    } else if is_uuid(token) {
        Some(RedactionCategory::Uuid)
    } else if is_ipv4(token) {
        Some(RedactionCategory::Ipv4)
    } else if is_mac_address(token) {
        Some(RedactionCategory::MacAddress)
    } else if is_ipv6(token) {
        Some(RedactionCategory::Ipv6)
    } else if is_long_hex(token) {
        Some(RedactionCategory::LongHex)
    } else {
        None
    };
    if let Some(category) = category {
        push(category, 0, token.len(), out);
    }
}

/// Phone numbers can contain spaces, so they are scanned
/// over the whole text rather than per token: maximal runs
/// of phone characters starting at a digit/`+`/`(` boundary.
///
/// Linear time: a digit prefix-count makes each candidate
/// start O(1). Rescanning the run from every boundary
/// start was quadratic on phone-character soup (`+ `
/// repeated to the entry cap took minutes).
fn phone_spans(text: &str, out: &mut Vec<RedactionSpan>) {
    let bytes = text.as_bytes();
    let is_phone_char = |b: u8| {
        b.is_ascii_digit() || matches!(b, b'+' | b' ' | b'\t' | b'-' | b'.' | b'/' | b'(' | b')')
    };
    let mut i = 0;
    while i < bytes.len() {
        if !is_phone_char(bytes[i]) {
            i += 1;
            continue;
        }
        // Maximal phone-character run [i, j).
        let mut j = i;
        while j < bytes.len() && is_phone_char(bytes[j]) {
            j += 1;
        }
        let mut e = j;
        while e > i && matches!(bytes[e - 1], b' ' | b'\t' | b'-' | b'.' | b'/') {
            e -= 1;
        }
        phone_spans_in_run(text, i, e, out);
        i = j;
    }
}

/// Segment one phone-character run into phone numbers.
/// Adjacent numbers (`+1 415-555-0132 +44 20 7946 0958`)
/// form a single run; taking the first candidate that
/// reaches the run end masked only the last number and
/// left the first in a "redacted" report. A bounded DP
/// over digit-group atoms maximises covered digits:
/// each candidate is 7-15 digits, so transitions from an
/// atom reach only a constant number of atoms ahead and
/// the scan stays linear on phone-character soup.
fn phone_spans_in_run(text: &str, start: usize, end: usize, out: &mut Vec<RedactionSpan>) {
    let bytes = text.as_bytes();
    // Atoms: digit groups and single separator chars.
    #[derive(Clone, Copy)]
    struct Atom {
        start: usize,
        end: usize,
        digits: usize,
    }
    let mut atoms: Vec<Atom> = Vec::new();
    let mut pos = start;
    while pos < end {
        if bytes[pos].is_ascii_digit() {
            let mut q = pos;
            while q < end && bytes[q].is_ascii_digit() {
                q += 1;
            }
            atoms.push(Atom {
                start: pos,
                end: q,
                digits: q - pos,
            });
            pos = q;
        } else {
            atoms.push(Atom {
                start: pos,
                end: pos + 1,
                digits: 0,
            });
            pos += 1;
        }
    }
    let n = atoms.len();
    // best[k] = most phone digits coverable from atom k;
    // choice[k] = end atom of the phone starting at k.
    let mut best = vec![0usize; n + 1];
    let mut choice: Vec<Option<usize>> = vec![None; n + 1];
    for k in (0..n).rev() {
        // Skip this atom.
        best[k] = best[k + 1];
        let atom = atoms[k];
        // A glued letter prefix (`x415-555-0132`, an
        // extension marker) does not make the number any
        // less a phone; only a preceding digit (mid-number)
        // bars a start.
        let boundary = atom.start == 0 || !bytes[atom.start - 1].is_ascii_digit();
        let starts = atom.digits > 0 || matches!(bytes[atom.start], b'+' | b'(');
        if !boundary || !starts {
            continue;
        }
        let mut digits = 0usize;
        let mut has_separator = bytes[atom.start] == b'+';
        for m in k..n {
            let a = atoms[m];
            // A phone candidate is short: cap the atom
            // window so separator soup (`+ ` repeated)
            // cannot make every start scan the whole run.
            if m - k > 48 || a.end - atom.start > 64 {
                break;
            }
            digits += a.digits;
            if digits > 15 {
                break;
            }
            if a.digits == 0
                && matches!(
                    bytes[a.start],
                    b' ' | b'\t' | b'-' | b'.' | b'/' | b'(' | b')'
                )
            {
                has_separator = true;
            }
            // A candidate ends after a digit group or `)`.
            if a.digits == 0 && bytes[a.start] != b')' {
                continue;
            }
            if !(7..=15).contains(&digits) || !has_separator {
                continue;
            }
            let (s, e) = (atom.start, a.end);
            let token = &bytes[s..e];
            // A date is not a phone: ISO `2026-12-18`,
            // slash `2026/12/18` or `18/12/2026`.
            if token.len() == 10
                && ((token[4] == b'-' && token[7] == b'-')
                    || (token[4] == b'/' && token[7] == b'/')
                    || (token[2] == b'/' && token[5] == b'/'))
                && token
                    .iter()
                    .all(|c| c.is_ascii_digit() || matches!(c, b'-' | b'/'))
            {
                continue;
            }
            let covered = digits + best[m + 1];
            if covered > best[k] {
                best[k] = covered;
                choice[k] = Some(m + 1);
            }
        }
    }
    let mut k = 0;
    while k < n {
        if let Some(next) = choice[k] {
            out.push(RedactionSpan {
                category: RedactionCategory::Phone,
                start: atoms[k].start,
                end: atoms[next - 1].end,
            });
            k = next;
        } else {
            k += 1;
        }
    }
}

/// Mask personal-data-shaped spans in `text` under
/// `policy`. Refuses sensitive-looking input (redaction is
/// for shareable text, not a way to launder a secret into
/// a shareable form) and refuses if the result still
/// looks sensitive. Bounded to [`MAX_ENTRY_BYTES`].
pub fn redact_text(text: &str, policy: RedactionPolicy) -> Result<RedactionReport, String> {
    if text.len() > MAX_ENTRY_BYTES {
        return Err(format!(
            "text is {} bytes; the limit is {MAX_ENTRY_BYTES}",
            text.len()
        ));
    }
    if looks_sensitive(text) {
        return Err(
            "refused: sensitive-looking text is never redacted for sharing; \
             reveal and handle it explicitly instead"
                .into(),
        );
    }
    let mut spans: Vec<RedactionSpan> = Vec::new();
    // Whitespace-delimited tokens (byte ranges).
    let mut start: Option<usize> = None;
    for (i, c) in text.char_indices() {
        if c.is_whitespace() {
            if let Some(s) = start.take() {
                token_spans(text, s, i, &mut spans);
            }
        } else if start.is_none() {
            start = Some(i);
        }
    }
    if let Some(s) = start {
        token_spans(text, s, text.len(), &mut spans);
    }
    if policy.phone {
        phone_spans(text, &mut spans);
    }
    if policy.coordinates {
        // Spaced pairs (`51.5074, -0.1278`) cross token
        // boundaries, so scan the whole text too;
        // duplicates of glued pairs resolve as overlaps.
        let mut coords = Vec::new();
        coordinate_spans(text, &mut coords);
        for (start, end) in coords {
            spans.push(RedactionSpan {
                category: RedactionCategory::Coordinates,
                start,
                end,
            });
        }
    }
    spans.retain(|s| policy.enabled(s.category));
    // Resolve overlaps: earliest start wins, longest span
    // wins ties (a phone run swallowing an IPv4-looking
    // fragment is one mask, not two).
    spans.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));
    let mut kept: Vec<RedactionSpan> = Vec::new();
    for span in spans {
        if kept
            .last()
            .map(|k: &RedactionSpan| span.start < k.end)
            .unwrap_or(false)
        {
            continue;
        }
        kept.push(span);
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for span in &kept {
        out.push_str(&text[cursor..span.start]);
        out.push_str(&render_mask(
            policy.style,
            span.category,
            &text[span.start..span.end],
        ));
        cursor = span.end;
    }
    out.push_str(&text[cursor..]);
    if looks_sensitive(&out) {
        return Err(
            "refused: redacted text still looks sensitive; not returned half-cleaned".into(),
        );
    }
    Ok(RedactionReport {
        text: out,
        spans: kept,
    })
}

/// [`redact_text`] for one entry. Effective sensitivity is
/// re-detected from the text, never trusted from the flag.
pub fn redact_entry(entry: &Entry, policy: RedactionPolicy) -> Result<RedactionReport, String> {
    if entry.is_sensitive() {
        return Err("refused: sensitive entries are never redacted for sharing".into());
    }
    redact_text(&entry.text, policy)
}

// --------------------------------------------------------------------
// Snippet templates
// --------------------------------------------------------------------

/// One variable a template references, as reported by
/// [`template_variables`] (names and defaults only; caller
/// values are never echoed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateVariable {
    pub name: String,
    /// `{{name|fallback}}` default, if written.
    pub default: Option<String>,
    /// Built-in (`date`/`time`/`datetime`) or `entry:ID`
    /// reference, resolved without caller values.
    pub builtin: bool,
}

fn is_builtin(name: &str) -> bool {
    matches!(name, "date" | "time" | "datetime") || parse_entry_ref(name).is_some()
}

fn parse_entry_ref(name: &str) -> Option<u64> {
    name.strip_prefix("entry:")?
        .parse::<u64>()
        .ok()
        .filter(|id| *id != 0)
}

fn valid_var_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':' | '.'))
}

/// Scan a template into literal / variable segments.
/// `\{{` is an escaped literal `{{`. Malformed input
/// (unclosed `{{`, empty or invalid name, stray `}}`)
/// is an honest error naming the byte offset, never a
/// silent pass-through.
enum Segment {
    Literal(String),
    Variable {
        name: String,
        default: Option<String>,
    },
}

fn parse_template(template: &str) -> Result<Vec<Segment>, String> {
    if template.len() > MAX_TEMPLATE_BYTES {
        return Err(format!(
            "template is {} bytes; the limit is {MAX_TEMPLATE_BYTES}",
            template.len()
        ));
    }
    let mut segments = Vec::new();
    let mut literal = String::new();
    let mut rest = template;
    let mut offset = 0usize;
    loop {
        if let Some(stripped) = rest.strip_prefix("\\{{") {
            literal.push_str("{{");
            offset += 3;
            rest = stripped;
            continue;
        }
        if let Some(stripped) = rest.strip_prefix("\\}}") {
            literal.push_str("}}");
            offset += 3;
            rest = stripped;
            continue;
        }
        if rest.starts_with("{{") {
            let Some(close) = rest[2..].find("}}") else {
                return Err(format!("unclosed '{{{{' at byte {offset}"));
            };
            let inner = &rest[2..2 + close];
            let (name, default) = match inner.split_once('|') {
                Some((n, d)) => (n.trim(), Some(d.to_string())),
                None => (inner.trim(), None),
            };
            if !valid_var_name(name) {
                return Err(format!("invalid variable name at byte {offset}"));
            }
            if !literal.is_empty() {
                segments.push(Segment::Literal(std::mem::take(&mut literal)));
            }
            segments.push(Segment::Variable {
                name: name.to_string(),
                default,
            });
            offset += 2 + close + 2;
            rest = &rest[2 + close + 2..];
            continue;
        }
        if rest.starts_with("}}") {
            return Err(format!("stray '}}}}' at byte {offset}"));
        }
        match rest.chars().next() {
            Some(c) => {
                literal.push(c);
                offset += c.len_utf8();
                rest = &rest[c.len_utf8()..];
            }
            None => break,
        }
    }
    if !literal.is_empty() {
        segments.push(Segment::Literal(literal));
    }
    let distinct: std::collections::HashSet<&str> = segments
        .iter()
        .filter_map(|s| match s {
            Segment::Variable { name, .. } => Some(name.as_str()),
            Segment::Literal(_) => None,
        })
        .collect();
    if distinct.len() > MAX_TEMPLATE_VARIABLES {
        return Err(format!(
            "template uses {} variables; the limit is {MAX_TEMPLATE_VARIABLES}",
            distinct.len()
        ));
    }
    Ok(segments)
}

/// List the variables a template needs, in first-use
/// order, without expanding it — a host can prompt for
/// exactly these. Defaults shown are the first written
/// for each name.
pub fn template_variables(template: &str) -> Result<Vec<TemplateVariable>, String> {
    let segments = parse_template(template)?;
    let mut out: Vec<TemplateVariable> = Vec::new();
    for segment in segments {
        if let Segment::Variable { name, default } = segment {
            if !out.iter().any(|v: &TemplateVariable| v.name == name) {
                out.push(TemplateVariable {
                    builtin: is_builtin(&name),
                    name,
                    default,
                });
            }
        }
    }
    Ok(out)
}

/// Civil date/time from Unix seconds (UTC), Howard
/// Hinnant's algorithm; no timezone database, labelled
/// UTC wherever rendered.
fn civil_utc(now_unix: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = now_unix.div_euclid(86_400);
    let secs = now_unix.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if m <= 2 { y + 1 } else { y };
    (
        year,
        m,
        d,
        (secs / 3600) as u32,
        ((secs % 3600) / 60) as u32,
        (secs % 60) as u32,
    )
}

fn builtin_value(name: &str, history: &History, now_unix: i64) -> Option<Result<String, String>> {
    let (y, mo, d, h, mi, s) = civil_utc(now_unix);
    match name {
        "date" => Some(Ok(format!("{y:04}-{mo:02}-{d:02}"))),
        "time" => Some(Ok(format!("{h:02}:{mi:02}:{s:02} UTC"))),
        "datetime" => Some(Ok(format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z"))),
        _ => parse_entry_ref(name).map(|id| {
            // Missing and sensitive references fail with the
            // same message: expansion must not confirm that
            // a sensitive entry exists.
            match history.get(id) {
                Some(entry) if !entry.is_sensitive() => Ok(entry.text.clone()),
                _ => Err(format!("entry reference {name} is unavailable")),
            }
        }),
    }
}

/// Expand a snippet template. `values` supplies caller
/// variables (first value wins on duplicates); built-ins
/// and `entry:ID` references resolve from `history` /
/// `now_unix` and cannot be shadowed by caller values.
/// Unknown variables without a default are an error
/// naming the variable. Substituted values are inserted
/// verbatim and never re-scanned. Output is capped at
/// [`MAX_ENTRY_BYTES`] and refused if it looks sensitive
/// (a caller value or entry must not launder a secret
/// into a snippet).
pub fn expand_template(
    template: &str,
    values: &[(&str, &str)],
    history: &History,
    now_unix: i64,
) -> Result<String, String> {
    if values.len() > MAX_TEMPLATE_VALUES {
        return Err(format!(
            "{} values supplied; the limit is {MAX_TEMPLATE_VALUES}",
            values.len()
        ));
    }
    let segments = parse_template(template)?;
    let mut out = String::new();
    for segment in segments {
        match segment {
            Segment::Literal(text) => out.push_str(&text),
            Segment::Variable { name, default } => {
                let value = if let Some(builtin) = builtin_value(&name, history, now_unix) {
                    builtin?
                } else if let Some((_, v)) = values.iter().find(|(k, _)| *k == name) {
                    (*v).to_string()
                } else if let Some(default) = default {
                    default
                } else {
                    return Err(format!("no value for variable '{name}' and no default"));
                };
                out.push_str(&value);
            }
        }
        if out.len() > MAX_ENTRY_BYTES {
            return Err(format!("expanded template exceeds {MAX_ENTRY_BYTES} bytes"));
        }
    }
    if looks_sensitive(&out) {
        return Err("refused: expanded template looks sensitive".into());
    }
    Ok(out)
}

// --------------------------------------------------------------------
// Format negotiation
// --------------------------------------------------------------------

/// A representation a target can accept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareFormat {
    Plain,
    Html,
    Rtf,
    Markdown,
}

impl ShareFormat {
    pub fn label(self) -> &'static str {
        match self {
            ShareFormat::Plain => "plain",
            ShareFormat::Html => "html",
            ShareFormat::Rtf => "rtf",
            ShareFormat::Markdown => "markdown",
        }
    }
    /// MIME-ish type a host would offer on a clipboard.
    pub fn mime(self) -> &'static str {
        match self {
            ShareFormat::Plain => "text/plain",
            ShareFormat::Html => "text/html",
            ShareFormat::Rtf => "text/rtf",
            ShareFormat::Markdown => "text/markdown",
        }
    }
}

/// What a paste/share target declares it accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TargetCaps {
    pub plain: bool,
    pub html: bool,
    pub rtf: bool,
    pub markdown: bool,
    /// Hard payload budget; `None` is unbounded (still
    /// capped by the entry size itself).
    pub max_bytes: Option<usize>,
    /// Rich formats first when true; plain first when
    /// false (e.g. a terminal or plain-text field that
    /// also happens to accept HTML).
    pub prefer_rich: bool,
}

impl Default for TargetCaps {
    fn default() -> Self {
        Self {
            plain: true,
            html: false,
            rtf: false,
            markdown: false,
            max_bytes: None,
            prefer_rich: true,
        }
    }
}

impl TargetCaps {
    fn accepts(&self, format: ShareFormat) -> bool {
        match format {
            ShareFormat::Plain => self.plain,
            ShareFormat::Html => self.html,
            ShareFormat::Rtf => self.rtf,
            ShareFormat::Markdown => self.markdown,
        }
    }
}

/// The negotiated payload plus why: rejected alternatives
/// and fidelity notes are reported, not hidden.
/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for NegotiatedPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NegotiatedPayload")
            .field("format", &self.format)
            .field("body_bytes", &self.body.len())
            .field("truncated", &self.truncated)
            .field("notes", &self.notes.len())
            .field("rejected", &self.rejected.len())
            .finish()
    }
}

#[derive(Clone, PartialEq)]
pub struct NegotiatedPayload {
    pub format: ShareFormat,
    pub body: String,
    /// Body was cut to fit `max_bytes` (marker included).
    pub truncated: bool,
    pub notes: Vec<String>,
    /// Formats not chosen, with the reason each lost.
    pub rejected: Vec<(ShareFormat, String)>,
}

fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
    out
}

/// Render one entry in one format. Returns the body and
/// any fidelity note. Caller has already refused
/// sensitive entries.
fn render_format(entry: &Entry, format: ShareFormat) -> Result<(String, Option<String>), String> {
    let text = entry.text.trim_end_matches('\n');
    // `Entry.kind` is a pub field: a forged kind=Url over
    // `javascript:…` text must not become a clickable
    // href or a Markdown link. Reclassify from the text
    // (classify only calls http/https/ftp/file and bare
    // domains Url, and only real addresses Email).
    let kind = crate::model::classify(&entry.text);
    match format {
        ShareFormat::Plain => Ok((entry.text.clone(), None)),
        ShareFormat::Rtf => Ok((
            plain_text_to_rtf(&entry.text)?,
            Some("RTF carries text only; kind-specific structure is flattened".into()),
        )),
        ShareFormat::Html => {
            let body = match kind {
                EntryKind::Url => format!(
                    "<a href=\"{}\">{}</a>",
                    escape_html(text.trim()),
                    escape_html(text.trim())
                ),
                EntryKind::Email => format!(
                    "<a href=\"mailto:{}\">{}</a>",
                    escape_html(text.trim()),
                    escape_html(text.trim())
                ),
                EntryKind::Code => format!("<pre>{}</pre>", escape_html(text)),
                _ if text.contains('\n') => format!("<pre>{}</pre>", escape_html(text)),
                _ => format!("<p>{}</p>", escape_html(text)),
            };
            Ok((body, None))
        }
        ShareFormat::Markdown => {
            // Escape the label and refuse link rendering
            // for destinations with Markdown structure:
            // `[x](evil) [y](…)` injection must not ride
            // out as a link the user never copied.
            let linkable = |t: &str| {
                !t.is_empty()
                    && !t.chars().any(|c| {
                        c.is_whitespace() || matches!(c, '(' | ')' | '[' | ']' | '<' | '>')
                    })
            };
            let escape_label = |t: &str| {
                t.replace('\\', "\\\\")
                    .replace('[', "\\[")
                    .replace(']', "\\]")
            };
            let body = match kind {
                EntryKind::Url if linkable(text.trim()) => {
                    format!("[{}]({})", escape_label(text.trim()), text.trim())
                }
                EntryKind::Email if linkable(text.trim()) => {
                    format!("[{}](mailto:{})", escape_label(text.trim()), text.trim())
                }
                EntryKind::Code => {
                    // Fence must outrun any backtick run in
                    // the code itself.
                    let longest = text
                        .split(|c| c != '`')
                        .map(|run| run.len())
                        .max()
                        .unwrap_or(0);
                    let fence = "`".repeat((longest + 1).max(3));
                    format!("{fence}\n{text}\n{fence}")
                }
                _ => entry.text.clone(),
            };
            Ok((body, None))
        }
    }
}

/// Preference order for an entry kind under these caps.
fn preference(entry: &Entry, caps: &TargetCaps) -> Vec<ShareFormat> {
    use ShareFormat::*;
    let rich_first: &[ShareFormat] = match crate::model::classify(&entry.text) {
        EntryKind::Url | EntryKind::Email => &[Markdown, Html, Plain, Rtf],
        EntryKind::Code => &[Markdown, Html, Rtf, Plain],
        _ if entry.text.contains('\n') => &[Html, Markdown, Rtf, Plain],
        _ => &[Html, Markdown, Plain, Rtf],
    };
    if caps.prefer_rich {
        rich_first.to_vec()
    } else {
        let mut order = vec![Plain];
        order.extend(rich_first.iter().filter(|f| **f != Plain));
        order
    }
}

const TRUNCATION_MARKER: &str = "\n[truncated]";

/// Negotiate the best payload for `entry` under `caps`.
/// Sensitive entries are refused (they are never shared,
/// in any format). A format whose rendering fails or
/// cannot fit `max_bytes` even truncated is rejected
/// with its reason and the next preference is tried; if
/// nothing fits, that is an error listing why.
pub fn negotiate_format(entry: &Entry, caps: TargetCaps) -> Result<NegotiatedPayload, String> {
    // Length first: an over-cap forged entry is refused
    // from its size alone, never scanned or rendered.
    if entry.text.len() > MAX_ENTRY_BYTES {
        return Err("refused: entry exceeds the size limit".into());
    }
    if entry.is_sensitive() {
        return Err("refused: sensitive entries are never shared".into());
    }
    let mut rejected: Vec<(ShareFormat, String)> = Vec::new();
    for format in preference(entry, &caps) {
        if !caps.accepts(format) {
            rejected.push((format, "target does not accept it".into()));
            continue;
        }
        let (mut body, note) = match render_format(entry, format) {
            Ok(rendered) => rendered,
            Err(e) => {
                rejected.push((format, format!("rendering failed: {e}")));
                continue;
            }
        };
        let mut truncated = false;
        let mut notes: Vec<String> = note.into_iter().collect();
        if let Some(max) = caps.max_bytes {
            if body.len() > max {
                if max <= TRUNCATION_MARKER.len() {
                    rejected.push((
                        format,
                        format!("{} bytes cannot fit a {max}-byte budget", body.len()),
                    ));
                    continue;
                }
                let mut cut = max - TRUNCATION_MARKER.len();
                while cut > 0 && !body.is_char_boundary(cut) {
                    cut -= 1;
                }
                body.truncate(cut);
                body.push_str(TRUNCATION_MARKER);
                truncated = true;
                notes.push(format!(
                    "truncated to fit the {max}-byte budget; the full entry stays in history"
                ));
            }
        }
        // Later preferences were not needed; record why
        // they lost only for formats the target refused,
        // which is the actionable information.
        return Ok(NegotiatedPayload {
            format,
            body,
            truncated,
            notes,
            rejected,
        });
    }
    let reasons: Vec<String> = rejected
        .iter()
        .map(|(f, r)| format!("{}: {r}", f.label()))
        .collect();
    Err(format!(
        "no acceptable format for this target ({})",
        reasons.join("; ")
    ))
}

// --------------------------------------------------------------------
// Import-conflict planning
// --------------------------------------------------------------------

/// One candidate offered for import (e.g. parsed from an
/// export file by the exchange layer, or supplied by a
/// host). The plan built from these never echoes `text`.
#[derive(Clone, PartialEq)]
pub struct ImportCandidate {
    pub text: String,
    pub pinned: bool,
    pub copy_count: u32,
    /// Original creation time if known; clamped to
    /// `0..=now` at apply time, like exchange import.
    pub created_unix: Option<i64>,
}

/// Hand-written `Debug`: candidate text is clipboard
/// content and must not ride a `{:?}` into logs.
impl std::fmt::Debug for ImportCandidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportCandidate")
            .field("text_bytes", &self.text.len())
            .field("pinned", &self.pinned)
            .field("copy_count", &self.copy_count)
            .field("created_unix", &self.created_unix)
            .finish()
    }
}

impl ImportCandidate {
    pub fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            pinned: false,
            copy_count: 0,
            created_unix: None,
        }
    }
}

/// What to do with near duplicates (same normal form, or
/// similarity at/above the policy threshold).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NearDuplicateAction {
    /// Do not import; the existing entry stands.
    Skip,
    /// Import anyway as a separate entry.
    Import,
    /// Do not import the text, but merge its pin/copy
    /// metadata into the existing entry.
    MergeMetadata,
}

/// Policy for [`plan_import_conflicts`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ImportConflictPolicy {
    pub near_duplicates: NearDuplicateAction,
    /// Similarity threshold, `0.5..=1.0`; anything else
    /// (including non-finite) is refused, not clamped or
    /// defaulted.
    pub similarity_threshold: f64,
}

impl Default for ImportConflictPolicy {
    fn default() -> Self {
        Self {
            near_duplicates: NearDuplicateAction::Skip,
            similarity_threshold: crate::insights::DEFAULT_SIMILARITY_THRESHOLD,
        }
    }
}

/// Classification of one candidate. Carries indexes and
/// existing entry ids only — never candidate text — so a
/// plan can be shown/logged without leaking a refused
/// sensitive candidate.
#[derive(Clone, Debug, PartialEq)]
pub enum ConflictKind {
    /// No conflict; will be added.
    New,
    /// Exact text already in history. `existing_id` is
    /// `None` when the match is an effective-sensitive
    /// entry: its id is withheld so the plan cannot be
    /// used to confirm a secret's presence, and no
    /// metadata is merged into it.
    ExactDuplicate { existing_id: Option<u64> },
    /// Near duplicate of a non-sensitive entry.
    NearDuplicate { existing_id: u64, similarity: f64 },
    /// Same text (exact or normalised) as an earlier
    /// candidate in this batch.
    DuplicateInBatch { first_index: usize },
    /// Sensitive-looking candidate: refused before any
    /// duplicate check, so the plan cannot confirm it is
    /// already in history.
    SensitiveRefused,
    /// Empty or oversized candidate.
    Invalid { reason: String },
}

/// What applying the plan will do with one candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlannedAction {
    Add,
    Skip,
    MergeMetadata,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PlannedCandidate {
    pub index: usize,
    pub kind: ConflictKind,
    pub action: PlannedAction,
}

/// A dry-run import plan: classifications, counts, and
/// the bounds the analysis actually covered.
#[derive(Clone, Debug, PartialEq)]
pub struct ImportPlan {
    pub candidates: Vec<PlannedCandidate>,
    pub policy: ImportConflictPolicy,
    /// Non-sensitive history entries compared against.
    pub examined: usize,
    /// History entries past the analysis cap, not compared
    /// (a candidate matching only one of those plans as
    /// `New`; apply still dedupes exactly).
    pub unexamined: usize,
}

impl ImportPlan {
    fn count(&self, pred: impl Fn(&ConflictKind) -> bool) -> usize {
        self.candidates.iter().filter(|c| pred(&c.kind)).count()
    }
    pub fn new_count(&self) -> usize {
        self.count(|k| matches!(k, ConflictKind::New))
    }
    pub fn exact_duplicates(&self) -> usize {
        self.count(|k| matches!(k, ConflictKind::ExactDuplicate { .. }))
    }
    pub fn near_duplicates(&self) -> usize {
        self.count(|k| matches!(k, ConflictKind::NearDuplicate { .. }))
    }
    pub fn sensitive_refused(&self) -> usize {
        self.count(|k| matches!(k, ConflictKind::SensitiveRefused))
    }
    pub fn invalid(&self) -> usize {
        self.count(|k| matches!(k, ConflictKind::Invalid { .. }))
    }
    /// Content-free one-line summary for status/audit.
    pub fn summary(&self) -> String {
        format!(
            "import plan: {} new, {} exact duplicate{}, {} near duplicate{}, \
             {} in-batch duplicate{}, {} sensitive refused, {} invalid",
            self.new_count(),
            self.exact_duplicates(),
            if self.exact_duplicates() == 1 {
                ""
            } else {
                "s"
            },
            self.near_duplicates(),
            if self.near_duplicates() == 1 { "" } else { "s" },
            self.count(|k| matches!(k, ConflictKind::DuplicateInBatch { .. })),
            if self.count(|k| matches!(k, ConflictKind::DuplicateInBatch { .. })) == 1 {
                ""
            } else {
                "s"
            },
            self.sensitive_refused(),
            self.invalid(),
        )
    }
}

/// Classify `candidates` against `history` without
/// mutating anything. Sensitive candidates are refused
/// before any duplicate check; sensitive history entries
/// are never near-matched (similarity would be a content
/// oracle) and exact matches against them withhold the
/// id. Bounded: at most [`MAX_PLAN_CANDIDATES`]
/// candidates and [`MAX_ANALYSIS_ENTRIES`] history
/// entries are compared.
pub fn plan_import_conflicts(
    history: &History,
    candidates: &[ImportCandidate],
    policy: ImportConflictPolicy,
) -> Result<ImportPlan, String> {
    if candidates.len() > MAX_PLAN_CANDIDATES {
        return Err(format!(
            "{} candidates; the limit is {MAX_PLAN_CANDIDATES}",
            candidates.len()
        ));
    }
    if !policy.similarity_threshold.is_finite()
        || !(0.5..=1.0).contains(&policy.similarity_threshold)
    {
        return Err("similarity threshold must be within 0.5..=1.0".into());
    }
    let threshold = policy.similarity_threshold;
    // Non-sensitive history view for near matching, capped.
    let mut examined_entries: Vec<&Entry> = Vec::new();
    let mut unexamined = 0usize;
    for entry in &history.entries {
        if entry.is_sensitive() {
            continue;
        }
        if examined_entries.len() >= MAX_ANALYSIS_ENTRIES {
            unexamined += 1;
        } else {
            examined_entries.push(entry);
        }
    }
    let examined = examined_entries.len();
    let normalised: Vec<String> = examined_entries
        .iter()
        .map(|e| normalize_for_dedupe(&e.text))
        .collect();

    let mut planned: Vec<PlannedCandidate> = Vec::with_capacity(candidates.len());
    // First index per exact text / normal form in batch.
    let mut batch_exact: HashMap<&str, usize> = HashMap::new();
    let mut batch_normalised: HashMap<String, usize> = HashMap::new();

    for (index, candidate) in candidates.iter().enumerate() {
        let (kind, action) = classify_candidate(
            history,
            &examined_entries,
            &normalised,
            candidate,
            policy.near_duplicates,
            threshold,
            &batch_exact,
            &batch_normalised,
        );
        // Only candidates that could land anchor the batch
        // maps; a refused/invalid first copy must not make
        // a later good copy a "duplicate".
        if matches!(
            kind,
            ConflictKind::New
                | ConflictKind::ExactDuplicate { .. }
                | ConflictKind::NearDuplicate { .. }
        ) {
            batch_exact.entry(candidate.text.as_str()).or_insert(index);
            batch_normalised
                .entry(normalize_for_dedupe(&candidate.text))
                .or_insert(index);
        }
        planned.push(PlannedCandidate {
            index,
            kind,
            action,
        });
    }
    Ok(ImportPlan {
        candidates: planned,
        policy: ImportConflictPolicy {
            similarity_threshold: threshold,
            ..policy
        },
        examined,
        unexamined,
    })
}

#[allow(clippy::too_many_arguments)]
fn classify_candidate(
    history: &History,
    examined: &[&Entry],
    normalised: &[String],
    candidate: &ImportCandidate,
    near_action: NearDuplicateAction,
    threshold: f64,
    batch_exact: &HashMap<&str, usize>,
    batch_normalised: &HashMap<String, usize>,
) -> (ConflictKind, PlannedAction) {
    if candidate.text.trim().is_empty() {
        return (
            ConflictKind::Invalid {
                reason: "empty text".into(),
            },
            PlannedAction::Skip,
        );
    }
    if candidate.text.len() > MAX_ENTRY_BYTES {
        return (
            ConflictKind::Invalid {
                reason: format!(
                    "{} bytes; the limit is {MAX_ENTRY_BYTES}",
                    candidate.text.len()
                ),
            },
            PlannedAction::Skip,
        );
    }
    if looks_sensitive(&candidate.text) {
        return (ConflictKind::SensitiveRefused, PlannedAction::Skip);
    }
    if let Some(existing) = history.entries.iter().find(|e| e.text == candidate.text) {
        if existing.is_sensitive() {
            return (
                ConflictKind::ExactDuplicate { existing_id: None },
                PlannedAction::Skip,
            );
        }
        return (
            ConflictKind::ExactDuplicate {
                existing_id: Some(existing.id),
            },
            PlannedAction::MergeMetadata,
        );
    }
    if let Some(&first) = batch_exact.get(candidate.text.as_str()) {
        return (
            ConflictKind::DuplicateInBatch { first_index: first },
            PlannedAction::Skip,
        );
    }
    let candidate_normalised = normalize_for_dedupe(&candidate.text);
    // Normalised-identical against history is a near
    // duplicate with similarity 1.0; otherwise the best
    // similarity at/above threshold wins.
    let mut best: Option<(u64, f64)> = None;
    for (entry, entry_normalised) in examined.iter().zip(normalised) {
        let score = if *entry_normalised == candidate_normalised {
            1.0
        } else {
            similarity_score(&candidate.text, &entry.text)
        };
        if score >= threshold && best.map(|(_, s)| score > s).unwrap_or(true) {
            best = Some((entry.id, score));
            if score >= 1.0 {
                break;
            }
        }
    }
    if let Some((existing_id, similarity)) = best {
        let action = match near_action {
            NearDuplicateAction::Skip => PlannedAction::Skip,
            NearDuplicateAction::Import => PlannedAction::Add,
            NearDuplicateAction::MergeMetadata => PlannedAction::MergeMetadata,
        };
        return (
            ConflictKind::NearDuplicate {
                existing_id,
                similarity,
            },
            action,
        );
    }
    if let Some(&first) = batch_normalised.get(&candidate_normalised) {
        return (
            ConflictKind::DuplicateInBatch { first_index: first },
            PlannedAction::Skip,
        );
    }
    (ConflictKind::New, PlannedAction::Add)
}

/// Outcome of [`apply_import_plan`]. Counts only; no
/// candidate text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImportApplyReport {
    pub added: usize,
    pub metadata_merged: usize,
    pub skipped: usize,
    /// Candidates whose plan no longer matched reality at
    /// apply time (history changed between plan and
    /// apply) and were reclassified on the spot.
    pub reclassified: usize,
    /// Pre-existing entries the history cap evicted while
    /// applying the plan.
    pub evicted_existing: usize,
}

/// Apply a plan built by [`plan_import_conflicts`].
/// `candidates` must be the same slice the plan was built
/// from (length-checked). Every candidate is re-validated
/// against the history as it stands now: a candidate that
/// became sensitive-looking or an exact duplicate since
/// planning is refused/merged, never blindly added, and
/// metadata merges never unpin and never lower a copy
/// count. Candidates apply oldest-first (reverse order,
/// matching exchange import) so `add` leaves the first
/// candidate newest.
pub fn apply_import_plan(
    history: &mut History,
    candidates: &[ImportCandidate],
    plan: &ImportPlan,
    now_unix: i64,
) -> Result<ImportApplyReport, String> {
    if candidates.len() != plan.candidates.len() {
        return Err(format!(
            "plan covers {} candidates but {} were supplied",
            plan.candidates.len(),
            candidates.len()
        ));
    }
    // A forged or stale plan must be refused whole,
    // before anything is applied: an out-of-range index
    // panicked, and a duplicate index applied one
    // candidate twice while ignoring another.
    {
        let mut seen = vec![false; candidates.len()];
        for planned in &plan.candidates {
            match seen.get_mut(planned.index) {
                Some(slot) if !*slot => *slot = true,
                _ => {
                    return Err(format!(
                        "plan candidate index {} is duplicated or out of range",
                        planned.index
                    ));
                }
            }
        }
    }
    let mut report = ImportApplyReport::default();
    let pre_existing_ids: std::collections::HashSet<u64> =
        history.entries.iter().map(|e| e.id).collect();
    let mut added_ids: Vec<u64> = Vec::new();
    for planned in plan.candidates.iter().rev() {
        let candidate = &candidates[planned.index];
        // Re-validate: the plan is advice, not authority.
        if candidate.text.trim().is_empty()
            || candidate.text.len() > MAX_ENTRY_BYTES
            || looks_sensitive(&candidate.text)
        {
            if !matches!(
                planned.kind,
                ConflictKind::Invalid { .. } | ConflictKind::SensitiveRefused
            ) {
                report.reclassified += 1;
            }
            report.skipped += 1;
            continue;
        }
        match planned.action {
            PlannedAction::Skip => report.skipped += 1,
            PlannedAction::MergeMetadata => {
                let target_id = match planned.kind {
                    ConflictKind::ExactDuplicate { existing_id } => existing_id,
                    ConflictKind::NearDuplicate { existing_id, .. } => Some(existing_id),
                    _ => None,
                };
                // Resolve by id, but only merge into a
                // still-non-sensitive entry that actually
                // duplicates the candidate: a forged plan
                // must not merge metadata (pin, copy count)
                // into an arbitrary unrelated entry.
                if !plan.policy.similarity_threshold.is_finite()
                    || !(0.5..=1.0).contains(&plan.policy.similarity_threshold)
                {
                    return Err("similarity threshold must be within 0.5..=1.0".into());
                }
                let threshold = plan.policy.similarity_threshold;
                let merged = target_id
                    .and_then(|id| history.entries.iter_mut().find(|e| e.id == id))
                    .filter(|e| !e.is_sensitive())
                    .filter(|e| {
                        e.text == candidate.text
                            || similarity_score(&candidate.text, &e.text) >= threshold
                    })
                    .map(|e| {
                        e.pinned |= candidate.pinned;
                        e.copy_count = e.copy_count.max(candidate.copy_count);
                    })
                    .is_some();
                if merged {
                    report.metadata_merged += 1;
                } else {
                    report.reclassified += 1;
                    report.skipped += 1;
                }
            }
            PlannedAction::Add => {
                // History may have gained this exact text
                // since planning (or an earlier candidate
                // in this apply added it).
                if let Some(existing) = history
                    .entries
                    .iter_mut()
                    .find(|e| e.text == candidate.text)
                {
                    if existing.is_sensitive() {
                        report.reclassified += 1;
                        report.skipped += 1;
                    } else {
                        existing.pinned |= candidate.pinned;
                        existing.copy_count = existing.copy_count.max(candidate.copy_count);
                        report.reclassified += 1;
                        report.metadata_merged += 1;
                    }
                    continue;
                }
                let created = match candidate.created_unix {
                    Some(t) if t >= 0 && t <= now_unix => t,
                    _ => now_unix,
                };
                match history.add(&candidate.text, Source::Manual, created) {
                    AddOutcome::Added(id) => {
                        if history.get(id).is_none() {
                            // Cap evicted it at once (all-pinned
                            // history); count only what landed.
                            report.skipped += 1;
                            continue;
                        }
                        if let Some(e) = history.entries.iter_mut().find(|e| e.id == id) {
                            e.pinned = candidate.pinned;
                            e.copy_count = candidate.copy_count;
                        }
                        added_ids.push(id);
                        report.added += 1;
                    }
                    AddOutcome::Deduped(_) => {
                        report.reclassified += 1;
                        report.skipped += 1;
                    }
                    AddOutcome::Rejected(_) => report.skipped += 1,
                }
            }
        }
    }
    // Later candidates can evict earlier ones (and
    // pre-existing entries) under the cap.
    let retained = added_ids
        .iter()
        .filter(|id| history.get(**id).is_some())
        .count();
    report.skipped += report.added - retained;
    report.added = retained;
    report.evicted_existing = pre_existing_ids
        .iter()
        .filter(|id| history.get(**id).is_none())
        .count();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Source;

    fn entry(text: &str) -> Entry {
        Entry {
            id: 1,
            text: text.to_string(),
            kind: crate::model::classify(text),
            pinned: false,
            created_unix: 100,
            source: Source::Manual,
            sensitive: false,
            copy_count: 0,
        }
    }

    fn history_with(texts: &[&str]) -> History {
        let mut h = History::new(200);
        for (i, t) in texts.iter().enumerate() {
            h.add(t, Source::Manual, 100 + i as i64);
        }
        h
    }

    // ---- redaction ----

    #[test]
    fn redact_masks_each_category() {
        let text = "mail alice@example.com or call +1 (555) 010-2030, \
                    host 192.168.1.20 and 2001:db8::1, see \
                    https://example.com/page?utm_source=x&id=9#frag, \
                    file /home/alice/notes.txt id \
                    550e8400-e29b-41d4-a716-446655440000 hash \
                    da39a3ee5e6b4b0d3255bfef95601890afd80709";
        let report = redact_text(text, RedactionPolicy::default()).unwrap();
        for gone in [
            "alice@example.com",
            "555",
            "192.168.1.20",
            "2001:db8::1",
            "utm_source",
            "/home/alice/",
            "550e8400",
            "da39a3ee",
        ] {
            assert!(
                !report.text.contains(gone),
                "{gone} survived: {}",
                report.text
            );
        }
        // Non-sensitive structure survives.
        assert!(report.text.contains("https://example.com/page"));
        assert!(report.text.contains("/home/[home-path-user]/notes.txt"));
        assert_eq!(report.count(RedactionCategory::Email), 1);
        assert_eq!(report.count(RedactionCategory::Phone), 1);
        assert_eq!(report.count(RedactionCategory::UrlQuery), 1);
        assert!(report.summary().contains("email×1"));
    }

    #[test]
    fn redact_styles_partial_and_fingerprint() {
        let partial = RedactionPolicy {
            style: MaskStyle::Partial,
            ..RedactionPolicy::default()
        };
        let report = redact_text("mail alice@example.com end", partial).unwrap();
        assert!(report.text.contains("a***om"), "{}", report.text);
        let finger = RedactionPolicy {
            style: MaskStyle::Fingerprint,
            ..RedactionPolicy::default()
        };
        let a = redact_text("alice@example.com and alice@example.com", finger).unwrap();
        let masks: Vec<&str> = a.text.split_whitespace().collect();
        assert_eq!(masks[0], masks[2], "equal values mask equally");
        assert!(masks[0].starts_with("[email:"));
    }

    #[test]
    fn redact_policy_toggles_and_non_targets() {
        let policy = RedactionPolicy {
            email: false,
            ..RedactionPolicy::default()
        };
        let report = redact_text("alice@example.com on 2026-12-18, order 1234567", policy).unwrap();
        assert!(report.text.contains("alice@example.com"));
        assert!(report.text.contains("2026-12-18"), "dates are not phones");
        assert!(
            report.text.contains("1234567"),
            "bare numbers are not phones"
        );
        assert_eq!(report.total(), 0);
        assert_eq!(report.summary(), "nothing to redact");
        // Invalid IPv4 octets and short hex are left alone.
        let report = redact_text("999.1.1.1 and abc123", RedactionPolicy::default()).unwrap();
        assert_eq!(report.total(), 0);
    }

    #[test]
    fn redact_refuses_sensitive_and_oversized() {
        let secret = "api_key = hunter2hunter2hunter2";
        assert!(redact_text(secret, RedactionPolicy::default()).is_err());
        let mut flagged = entry("perfectly ordinary words here");
        flagged.sensitive = true;
        assert!(redact_entry(&flagged, RedactionPolicy::default()).is_err());
        let big = "x".repeat(MAX_ENTRY_BYTES + 1);
        assert!(redact_text(&big, RedactionPolicy::default()).is_err());
    }

    #[test]
    fn redact_windows_home_path_and_multibyte_safety() {
        let report = redact_text(
            "héllo C:\\Users\\alice\\doc.txt ünïcode alice@example.com",
            RedactionPolicy::default(),
        )
        .unwrap();
        assert!(report.text.contains("C:\\Users\\[home-path-user]\\doc.txt"));
        assert!(report.text.contains("héllo"));
        assert!(!report.text.contains("alice@example.com"));
        // Hostile multibyte runs must not panic.
        let hostile = "🔥".repeat(500) + " alice@example.com " + &"é".repeat(500);
        assert!(redact_text(&hostile, RedactionPolicy::default()).is_ok());
    }

    #[test]
    fn redact_overlap_is_one_mask() {
        // Phone run containing dotted groups: one span.
        let report = redact_text("call 555.010.2030 now", RedactionPolicy::default()).unwrap();
        assert_eq!(report.total(), 1);
        assert_eq!(report.count(RedactionCategory::Phone), 1);
    }

    // ---- templates ----

    #[test]
    fn template_expands_values_defaults_and_builtins() {
        let h = history_with(&["release notes draft"]);
        let out = expand_template(
            "Hi {{name}}, on {{date}}: {{entry:1}} ({{missing|n/a}})",
            &[("name", "Alice")],
            &h,
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(out, "Hi Alice, on 2023-11-14: release notes draft (n/a)");
        let vars = template_variables("{{b}} {{a|x}} {{b}} {{date}}").unwrap();
        assert_eq!(vars.len(), 3);
        assert_eq!(vars[0].name, "b");
        assert_eq!(vars[1].default.as_deref(), Some("x"));
        assert!(vars[2].builtin);
    }

    #[test]
    fn template_escape_and_no_reexpansion() {
        let h = History::new(10);
        let out =
            expand_template("\\{{name\\}} = {{name}}", &[("name", "{{date}}")], &h, 0).unwrap();
        assert_eq!(out, "{{name}} = {{date}}", "values are never re-expanded");
    }

    #[test]
    fn template_errors_are_honest() {
        let h = History::new(10);
        assert!(expand_template("{{nope}}", &[], &h, 0)
            .unwrap_err()
            .contains("nope"));
        assert!(expand_template("{{unclosed", &[], &h, 0).is_err());
        assert!(expand_template("stray }} here", &[], &h, 0).is_err());
        assert!(expand_template("{{ }}", &[], &h, 0).is_err());
        assert!(expand_template("{{bad name!}}", &[], &h, 0).is_err());
        // Missing and sensitive entry refs: same message.
        let mut h = history_with(&["ordinary text"]);
        h.entries[0].sensitive = true;
        let sensitive_err = expand_template("{{entry:1}}", &[], &h, 0).unwrap_err();
        let missing_err = expand_template("{{entry:99}}", &[], &h, 0).unwrap_err();
        assert_eq!(
            sensitive_err.replace("entry:1", "entry:N"),
            missing_err.replace("entry:99", "entry:N")
        );
    }

    #[test]
    fn template_refuses_sensitive_output_and_overflow() {
        let h = History::new(10);
        let secret = "api_key = hunter2hunter2hunter2";
        assert!(expand_template("{{v}}", &[("v", secret)], &h, 0).is_err());
        let big = "y".repeat(MAX_ENTRY_BYTES);
        assert!(expand_template("{{v}}{{v}}", &[("v", &big)], &h, 0).is_err());
        // Built-ins cannot be shadowed by caller values.
        let out = expand_template("{{date}}", &[("date", "1999-01-01")], &h, 0).unwrap();
        assert_eq!(out, "1970-01-01");
        let out = expand_template("{{datetime}} {{time}}", &[], &h, 0).unwrap();
        assert_eq!(out, "1970-01-01T00:00:00Z 00:00:00 UTC");
    }

    // ---- negotiation ----

    #[test]
    fn negotiate_picks_rich_for_url_and_code() {
        let url = entry("https://example.com/page");
        let caps = TargetCaps {
            markdown: true,
            html: true,
            ..TargetCaps::default()
        };
        let payload = negotiate_format(&url, caps).unwrap();
        assert_eq!(payload.format, ShareFormat::Markdown);
        assert_eq!(
            payload.body,
            "[https://example.com/page](https://example.com/page)"
        );
        let code = entry("fn main() { println!(\"```\"); }");
        assert_eq!(code.kind, EntryKind::Code);
        let payload = negotiate_format(&code, caps).unwrap();
        assert_eq!(payload.format, ShareFormat::Markdown);
        assert!(
            payload.body.starts_with("````\n"),
            "fence outruns content: {}",
            payload.body
        );
    }

    #[test]
    fn negotiate_plain_preference_and_html_escaping() {
        let text = entry("<b>not bold</b> & friends");
        let caps = TargetCaps {
            html: true,
            prefer_rich: false,
            ..TargetCaps::default()
        };
        let payload = negotiate_format(&text, caps).unwrap();
        assert_eq!(payload.format, ShareFormat::Plain);
        let caps = TargetCaps {
            plain: false,
            html: true,
            ..TargetCaps::default()
        };
        let payload = negotiate_format(&text, caps).unwrap();
        assert_eq!(payload.format, ShareFormat::Html);
        assert!(payload.body.contains("&lt;b&gt;"));
        assert!(!payload.body.contains("<b>not"));
        // A refused higher preference is named in rejected.
        let url = entry("https://example.com/page");
        let payload = negotiate_format(&url, caps).unwrap();
        assert_eq!(payload.format, ShareFormat::Html);
        assert!(payload
            .rejected
            .iter()
            .any(|(f, _)| *f == ShareFormat::Markdown));
    }

    #[test]
    fn negotiate_truncates_on_char_boundary_and_reports() {
        let text = entry(&"é".repeat(100));
        let caps = TargetCaps {
            max_bytes: Some(51),
            ..TargetCaps::default()
        };
        let payload = negotiate_format(&text, caps).unwrap();
        assert!(payload.truncated);
        assert!(payload.body.len() <= 51);
        assert!(payload.body.ends_with("[truncated]"));
        assert!(payload.notes.iter().any(|n| n.contains("truncated")));
        // Budget too small for even the marker: honest error.
        let caps = TargetCaps {
            max_bytes: Some(4),
            ..TargetCaps::default()
        };
        assert!(negotiate_format(&text, caps).is_err());
        // Nothing accepted at all.
        let caps = TargetCaps {
            plain: false,
            ..TargetCaps::default()
        };
        let err = negotiate_format(&text, caps).unwrap_err();
        assert!(err.contains("no acceptable format"), "{err}");
    }

    #[test]
    fn negotiate_refuses_sensitive_and_renders_rtf() {
        let mut secret = entry("ordinary looking words");
        secret.sensitive = true;
        assert!(negotiate_format(&secret, TargetCaps::default()).is_err());
        let text = entry("hello world");
        let caps = TargetCaps {
            plain: false,
            rtf: true,
            ..TargetCaps::default()
        };
        let payload = negotiate_format(&text, caps).unwrap();
        assert_eq!(payload.format, ShareFormat::Rtf);
        assert_eq!(payload.format.mime(), "text/rtf");
        assert!(payload.body.contains("hello world"));
    }

    // ---- import-conflict planning ----

    #[test]
    fn plan_classifies_every_kind_without_echoing_text() {
        let h = history_with(&["the quick brown fox jumps", "exact match text"]);
        let secret = "api_key = hunter2hunter2hunter2";
        let candidates = vec![
            ImportCandidate::new("brand new entry"),
            ImportCandidate::new("exact match text"),
            ImportCandidate::new("The quick brown fox jumps!"),
            ImportCandidate::new("brand new entry"),
            ImportCandidate::new(secret),
            ImportCandidate::new("   "),
        ];
        let plan = plan_import_conflicts(&h, &candidates, ImportConflictPolicy::default()).unwrap();
        assert!(matches!(plan.candidates[0].kind, ConflictKind::New));
        assert!(matches!(
            plan.candidates[1].kind,
            ConflictKind::ExactDuplicate {
                existing_id: Some(_)
            }
        ));
        assert_eq!(plan.candidates[1].action, PlannedAction::MergeMetadata);
        assert!(matches!(
            plan.candidates[2].kind,
            ConflictKind::NearDuplicate { .. }
        ));
        assert_eq!(plan.candidates[2].action, PlannedAction::Skip);
        assert!(matches!(
            plan.candidates[3].kind,
            ConflictKind::DuplicateInBatch { first_index: 0 }
        ));
        assert!(matches!(
            plan.candidates[4].kind,
            ConflictKind::SensitiveRefused
        ));
        assert!(matches!(
            plan.candidates[5].kind,
            ConflictKind::Invalid { .. }
        ));
        assert!(!format!("{plan:?}").contains("hunter2"));
        assert!(plan.summary().contains("1 sensitive refused"));
    }

    #[test]
    fn plan_near_duplicate_policies() {
        let h = history_with(&["the quick brown fox jumps"]);
        let candidates = vec![ImportCandidate::new("The quick brown fox jumps!")];
        for (action, expected) in [
            (NearDuplicateAction::Skip, PlannedAction::Skip),
            (NearDuplicateAction::Import, PlannedAction::Add),
            (
                NearDuplicateAction::MergeMetadata,
                PlannedAction::MergeMetadata,
            ),
        ] {
            let plan = plan_import_conflicts(
                &h,
                &candidates,
                ImportConflictPolicy {
                    near_duplicates: action,
                    ..ImportConflictPolicy::default()
                },
            )
            .unwrap();
            assert_eq!(plan.candidates[0].action, expected);
        }
    }

    #[test]
    fn plan_withholds_sensitive_exact_match_id() {
        let mut h = history_with(&["innocuous looking text"]);
        h.entries[0].sensitive = true;
        let candidates = vec![ImportCandidate::new("innocuous looking text")];
        let plan = plan_import_conflicts(&h, &candidates, ImportConflictPolicy::default()).unwrap();
        assert!(matches!(
            plan.candidates[0].kind,
            ConflictKind::ExactDuplicate { existing_id: None }
        ));
        assert_eq!(plan.candidates[0].action, PlannedAction::Skip);
        assert_eq!(plan.examined, 0, "sensitive entries are not near-matched");
    }

    #[test]
    fn apply_adds_merges_and_never_unpins() {
        let mut h = history_with(&["exact match text"]);
        let existing_id = h.entries[0].id;
        let mut dup = ImportCandidate::new("exact match text");
        dup.pinned = true;
        dup.copy_count = 7;
        let mut fresh = ImportCandidate::new("fresh import");
        fresh.pinned = true;
        let candidates = vec![fresh, dup];
        let plan = plan_import_conflicts(&h, &candidates, ImportConflictPolicy::default()).unwrap();
        let report = apply_import_plan(&mut h, &candidates, &plan, 500).unwrap();
        assert_eq!(report.added, 1);
        assert_eq!(report.metadata_merged, 1);
        let merged = h.get(existing_id).unwrap();
        assert!(merged.pinned);
        assert_eq!(merged.copy_count, 7);
        // First candidate ends newest.
        assert_eq!(h.entries[0].text, "fresh import");
        assert!(h.entries[0].pinned);
    }

    #[test]
    fn apply_revalidates_against_changed_history() {
        let mut h = history_with(&["seed entry"]);
        let candidates = vec![ImportCandidate::new("soon to exist")];
        let plan = plan_import_conflicts(&h, &candidates, ImportConflictPolicy::default()).unwrap();
        // History gains the text between plan and apply.
        h.add("soon to exist", Source::Manual, 200);
        let report = apply_import_plan(&mut h, &candidates, &plan, 500).unwrap();
        assert_eq!(report.added, 0);
        assert_eq!(report.metadata_merged, 1);
        assert_eq!(report.reclassified, 1);
        assert_eq!(
            h.entries
                .iter()
                .filter(|e| e.text == "soon to exist")
                .count(),
            1
        );
        // Length mismatch is an error, not a partial apply.
        assert!(apply_import_plan(&mut h, &[], &plan, 500).is_err());
        // Candidate cap.
        let many: Vec<ImportCandidate> = (0..=MAX_PLAN_CANDIDATES)
            .map(|i| ImportCandidate::new(format!("entry {i}")))
            .collect();
        assert!(plan_import_conflicts(&h, &many, ImportConflictPolicy::default()).is_err());
    }
}
