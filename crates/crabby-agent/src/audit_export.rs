//! Audit log filtering, summary, timeline, and export
//! (JSON / CSV) with secret redaction.
//!
//! The audit trail already avoids recording secrets at the
//! source (sensitive/host-only actions record outcome codes,
//! search actions record lengths, tokens are stored hashed).
//! Export is still a *new* disclosure surface — a file the
//! operator may attach to a bug report or hand to an auditor —
//! so export redacts defensively on the way out:
//!
//! - confirmation/session token strings (`ct_…`, `sess_…`),
//!   bearer credentials, and `key=value` / `"key": "value"`
//!   secrets (password, token, api_key, secret, authorization,
//!   cookie, …) are replaced, wherever they appear in detail
//!   or actor text;
//! - details of sensitive / host-confirmation-only actions
//!   are forced to outcome-code shape (defense in depth: an
//!   older or buggier writer may have recorded more);
//! - home-directory paths are shortened to `~/…` by default;
//! - CSV cells are RFC 4180 quoted *and* spreadsheet
//!   formula-injection neutralised (leading `= + - @` etc.).
//!
//! Redaction is on by default and must be explicitly opted
//! out of ([`ExportOptions::redact_secrets`]); the export
//! envelope states which mode produced it. Export never
//! mutates the log, and exporting a persistent log file
//! verifies its hash chain ([`export_audit_file`]) so a
//! tampered trail is refused, not laundered into a clean CSV.
//! Loading a persistent log is bounded and streaming
//! ([`MAX_AUDIT_LOG_BYTES`]): entries are streamed line by
//! line from a regular-file handle, then the chain is
//! verified by foundation's streaming
//! `verify_file_with_limit` (O(1) memory, cap enforced inside
//! the scan) and cross-checked against what was read. A
//! non-regular or oversized log (or anchor) is refused
//! whole, never truncated into a partial trail presented as
//! complete. Only the parsed entries and the export string
//! accumulate, both proportional to the capped segment.

use std::collections::BTreeMap;
use std::path::Path;

use crate::bus::{AuditEntry, AuditOutcome, Registry};
use crate::json::Json;

/// Which entries an export / viewer shows. All fields are
/// conjunctive; empty means "everything".
#[derive(Clone, Debug, Default)]
pub struct AuditFilter {
    /// Case-insensitive substring over actor, action, outcome
    /// label, and detail.
    pub query: String,
    pub actor: Option<String>,
    /// App prefix (`files` matches `files.copy`).
    pub app: Option<String>,
    /// Exact action id.
    pub action: Option<String>,
    /// Allowed outcomes; empty = all.
    pub outcomes: Vec<AuditOutcome>,
    pub since_unix: Option<i64>,
    pub until_unix: Option<i64>,
    pub min_seq: Option<u64>,
    pub max_seq: Option<u64>,
}

impl AuditFilter {
    pub fn matches(&self, entry: &AuditEntry) -> bool {
        let needle = self.query.to_lowercase();
        self.matches_with_needle(entry, &needle)
    }

    fn matches_with_needle(&self, entry: &AuditEntry, needle: &str) -> bool {
        if let Some(actor) = &self.actor {
            if &entry.actor != actor {
                return false;
            }
        }
        if let Some(app) = &self.app {
            let entry_app = entry.action_id.split('.').next().unwrap_or("");
            if entry_app != app {
                return false;
            }
        }
        if let Some(action) = &self.action {
            if &entry.action_id != action {
                return false;
            }
        }
        if !self.outcomes.is_empty() && !self.outcomes.contains(&entry.outcome) {
            return false;
        }
        if self.since_unix.is_some_and(|since| entry.unix_time < since) {
            return false;
        }
        if self.until_unix.is_some_and(|until| entry.unix_time > until) {
            return false;
        }
        if self.min_seq.is_some_and(|min| entry.seq < min) {
            return false;
        }
        if self.max_seq.is_some_and(|max| entry.seq > max) {
            return false;
        }
        if !needle.is_empty() {
            let haystack = format!(
                "{} {} {} {}",
                entry.actor,
                entry.action_id,
                entry.outcome.label(),
                entry.detail
            )
            .to_lowercase();
            if !haystack.contains(needle) {
                return false;
            }
        }
        true
    }

    pub fn apply<'a>(&self, entries: &'a [AuditEntry]) -> Vec<&'a AuditEntry> {
        // Lowercase the needle once, not per entry.
        let needle = self.query.to_lowercase();
        entries
            .iter()
            .filter(|e| self.matches_with_needle(e, &needle))
            .collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFormat {
    Json,
    Csv,
}

impl ExportFormat {
    pub fn label(self) -> &'static str {
        match self {
            ExportFormat::Json => "json",
            ExportFormat::Csv => "csv",
        }
    }
    pub fn parse(s: &str) -> Option<ExportFormat> {
        match s.to_ascii_lowercase().as_str() {
            "json" => Some(ExportFormat::Json),
            "csv" => Some(ExportFormat::Csv),
            _ => None,
        }
    }
    pub fn extension(self) -> &'static str {
        self.label()
    }
}

#[derive(Clone, Debug)]
pub struct ExportOptions {
    /// Replace token/secret-shaped substrings. Default on;
    /// turning it off is an explicit operator decision and is
    /// recorded in the export envelope.
    pub redact_secrets: bool,
    /// Shorten `/home/<user>/…`, `/Users/<user>/…`, and
    /// `C:\Users\<user>\…` to `~/…`. Default on.
    pub redact_home_paths: bool,
    /// Include the hash-chain hash per entry (lets an auditor
    /// verify against the `.head` anchor). Default on: a hash
    /// is a commitment, not a secret.
    pub include_hash: bool,
    /// Include undo ids. Default on (opaque, already spent or
    /// host-gated); turn off for the most conservative export.
    pub include_undo_id: bool,
    /// Action ids whose detail must be forced to outcome-code
    /// shape (sensitive / host-confirmation-only actions).
    pub sensitive_actions: Vec<String>,
}

impl Default for ExportOptions {
    fn default() -> Self {
        ExportOptions {
            redact_secrets: true,
            redact_home_paths: true,
            include_hash: true,
            include_undo_id: true,
            sensitive_actions: Vec::new(),
        }
    }
}

const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "token",
    "confirmation_token",
    "_confirmation_token",
    "access_token",
    "access-token",
    "refresh_token",
    "refresh-token",
    "id_token",
    "id-token",
    "auth_token",
    "auth-token",
    "api_key",
    "api-key",
    "x-api-key",
    "apikey",
    "secret",
    "client_secret",
    "client-secret",
    "authorization",
    "auth",
    "cookie",
    "session",
    "session_id",
    "session-id",
    "private_key",
    "private-key",
    "access_key",
    "access-key",
    "credential",
    "credentials",
    "bearer",
    "pass",
    "privatekey",
    "clientsecret",
    "accesskey",
    "secretkey",
    // CamelCase squashes (the scan lowercases first, so
    // `accessToken` arrives as `accesstoken`) and spaced
    // prose forms: neither carried a separator the
    // underscore/hyphen forms above could match.
    "accesstoken",
    "authtoken",
    "refreshtoken",
    "idtoken",
    "sessionid",
    "apitoken",
    "api_token",
    "api-token",
    "api key",
    "access key",
    "secret key",
    "private key",
];

fn is_token_char(c: char) -> bool {
    // Value characters for an unquoted secret. Deliberately
    // wider than base64: a password like `p@ss!word#1` must
    // redact whole, not leave a suffix behind. Delimiters
    // that end a value in prose/URLs (`&`, `;`, `,`, brackets,
    // quotes, whitespace) are excluded.
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            '_' | '-' | '.' | '+' | '/' | '=' | '@' | ':' | '!' | '#' | '$' | '%' | '^' | '*' | '~'
        )
}

/// Replace URL userinfo (`scheme://user:password@host`): the
/// password is a credential even though no sensitive key
/// names it.
fn redact_url_userinfo(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let Some(idx) = rest.find("://") else {
            out.push_str(rest);
            break;
        };
        let authority_start = idx + 3;
        let authority = &rest[authority_start..];
        let authority_len = authority
            .find(|c: char| c == '/' || c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>'))
            .unwrap_or(authority.len());
        let authority = &authority[..authority_len];
        match authority.rfind('@') {
            Some(at) if authority[..at].contains(':') => {
                out.push_str(&rest[..authority_start]);
                out.push_str("[redacted]@");
                rest = &rest[authority_start + at + 1..];
            }
            _ => {
                out.push_str(&rest[..authority_start]);
                rest = &rest[authority_start..];
            }
        }
    }
    out
}

/// Replace cloud access-key ids (`AKIA…`/`ASIA…` + 16 chars)
/// and JWT-shaped strings (`eyJ….….…`), which carry no
/// sensitive key name to key off.
fn redact_credential_shapes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < text.len() {
        let rest = &text[i..];
        // Byte check, not a str slice: multibyte chars after
        // the prefix can put byte 20 inside a char, and
        // slicing there panicked on hostile detail text.
        let aws = (rest.starts_with("AKIA") || rest.starts_with("ASIA"))
            && rest.len() >= 20
            && rest.as_bytes()[4..20]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
        if aws {
            // A longer alphanumeric run is one credential,
            // not a canonical 20-char id plus a leaked suffix.
            let run_len = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric())
                .map(char::len_utf8)
                .sum::<usize>();
            out.push_str("[redacted]");
            i += run_len.max(20);
            continue;
        }
        if rest.starts_with("eyJ") {
            let body_len = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                .map(char::len_utf8)
                .sum::<usize>();
            let body = &rest[..body_len];
            // A sentence-final period is punctuation, not a
            // fourth segment: judge (and consume) the token
            // without its trailing dots.
            let token = body.trim_end_matches('.');
            if token.len() >= 40
                && token.matches('.').count() == 2
                && token.split('.').all(|seg| !seg.is_empty())
            {
                out.push_str("[redacted]");
                i += token.len();
                continue;
            }
        }
        let c = rest.chars().next().unwrap_or(' ');
        out.push(c);
        i += c.len_utf8();
        let _ = bytes;
    }
    out
}

/// Replace PEM private-key blocks whole: the base64 body
/// carries no sensitive key name for [`redact_key_values`]
/// to key off, and a torn block (no END line, truncated
/// detail) still redacts to end of text. Certificates are
/// public material and survive.
fn redact_pem_private_keys(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let Some(begin) = rest.find("-----BEGIN ") else {
            out.push_str(rest);
            break;
        };
        // Header is `-----BEGIN <label>-----`: the closing
        // dashes are the next `-----` after the prefix.
        let Some(rel) = rest[begin + 11..].find("-----") else {
            out.push_str(rest);
            break;
        };
        let header_end = begin + 11 + rel + 5;
        let header = &rest[begin..header_end];
        if !header.contains("PRIVATE KEY") {
            out.push_str(&rest[..header_end]);
            rest = &rest[header_end..];
            continue;
        }
        out.push_str(&rest[..begin]);
        out.push_str("[redacted]");
        // Consume through the matching END line if present;
        // an unterminated block consumes the rest (the body
        // is the secret either way).
        match rest[header_end..].find("-----END ") {
            Some(rel) => {
                let end_start = header_end + rel;
                match rest[end_start + 9..].find("-----") {
                    Some(rel2) => rest = &rest[end_start + 9 + rel2 + 5..],
                    None => rest = "",
                }
            }
            None => rest = "",
        }
    }
    out
}

/// Replace provider token shapes that carry no key name:
/// GitHub (`ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`/`github_pat_`),
/// Slack (`xoxb-` etc.), GitLab (`glpat-`), OpenAI project
/// keys (`sk-proj-`). A minimum body length keeps ordinary
/// words sharing a prefix intact.
fn redact_provider_tokens(text: &str) -> String {
    const PREFIXES: &[(&str, usize)] = &[
        ("github_pat_", 20),
        ("ghp_", 20),
        ("gho_", 20),
        ("ghu_", 20),
        ("ghs_", 20),
        ("ghr_", 20),
        ("glpat-", 20),
        ("sk-proj-", 20),
        ("xoxb-", 10),
        ("xoxa-", 10),
        ("xoxp-", 10),
        ("xoxr-", 10),
        ("xoxs-", 10),
    ];
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        let rest = &text[i..];
        let hit = PREFIXES.iter().find(|(prefix, min_body)| {
            rest.starts_with(prefix)
                && rest[prefix.len()..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                    .count()
                    >= *min_body
        });
        if let Some((prefix, _)) = hit {
            let body_len: usize = rest[prefix.len()..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                .map(char::len_utf8)
                .sum();
            out.push_str("[redacted]");
            i += prefix.len() + body_len;
            continue;
        }
        let c = rest.chars().next().unwrap_or(' ');
        out.push(c);
        i += c.len_utf8();
    }
    out
}

/// Replace `ct_<hex…>` / `sess_<hex…>` token strings.
fn redact_prefixed_tokens(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let found = ["ct_", "sess_"]
            .iter()
            .filter_map(|prefix| rest.find(prefix).map(|i| (i, *prefix)))
            .min_by_key(|(i, _)| *i);
        let Some((idx, prefix)) = found else {
            out.push_str(rest);
            break;
        };
        // Require a plausible token body so ordinary words
        // containing the prefix survive.
        let after = &rest[idx + prefix.len()..];
        let body_len = after
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .map(char::len_utf8)
            .sum::<usize>();
        if body_len < 16 {
            out.push_str(&rest[..idx + prefix.len()]);
            rest = after;
            continue;
        }
        out.push_str(&rest[..idx]);
        out.push_str(prefix);
        out.push_str("[redacted]");
        rest = &after[body_len..];
    }
    out
}

/// Replace values of sensitive `key=value`, `key: value`, and
/// `"key": "value"` pairs, plus `Bearer <credential>`.
fn redact_key_values(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for key in SENSITIVE_KEYS {
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(key) {
            let key_start = search_from + rel;
            let key_end = key_start + key.len();
            search_from = key_end;
            // Word-boundary-ish: preceding char must not extend
            // the key name (so `tokenizer=` survives).
            if key_start > 0 {
                let prev = text[..key_start].chars().next_back().unwrap_or(' ');
                if prev.is_ascii_alphanumeric() || prev == '_' {
                    // Still allow quoted JSON keys: `"token"`.
                    if prev != '"' {
                        continue;
                    }
                }
            }
            let mut i = key_end;
            let bytes = text.as_bytes();
            // Optional closing quote (JSON / single-quoted),
            // spaces, separator.
            if matches!(bytes.get(i), Some(b'"') | Some(b'\'')) {
                i += 1;
            }
            let spaces_start = i;
            while bytes.get(i).is_some_and(|b| *b == b' ' || *b == b'\t') {
                i += 1;
            }
            // Whitespace alone separates key and value only
            // for `Bearer <credential>` and flag style
            // (`--password value`, the argv shape audit details
            // actually carry). Bare prose (`token expired`)
            // keeps its next word.
            let flag_style = key_start >= 1 && bytes[key_start - 1] == b'-';
            if *key == "bearer" || flag_style {
                if i == spaces_start && !matches!(bytes.get(i), Some(b'=') | Some(b':')) {
                    continue;
                }
                if matches!(bytes.get(i), Some(b'=') | Some(b':')) {
                    i += 1;
                    while bytes.get(i).is_some_and(|b| *b == b' ' || *b == b'\t') {
                        i += 1;
                    }
                }
            } else {
                match bytes.get(i) {
                    Some(b'=') | Some(b':') => i += 1,
                    _ => continue,
                }
                while bytes.get(i).is_some_and(|b| *b == b' ' || *b == b'\t') {
                    i += 1;
                }
            }
            // Value: quoted string, or run of token chars.
            let value_start = i;
            let mut value_end = if matches!(bytes.get(i), Some(b'"') | Some(b'\'')) {
                let quote = bytes[i];
                let mut j = i + 1;
                while j < bytes.len() && bytes[j] != quote {
                    if bytes[j] == b'\\' {
                        j += 1;
                    }
                    j += 1;
                }
                (j + 1).min(bytes.len())
            } else {
                let mut j = i;
                while j < bytes.len() {
                    let c = text[j..].chars().next().unwrap_or(' ');
                    if is_token_char(c) {
                        j += c.len_utf8();
                    } else {
                        break;
                    }
                }
                j
            };
            // `Authorization: Basic <credential>` /
            // `Authorization: Bearer <credential>`: the scheme
            // word is not the secret; extend over the
            // credential that follows it.
            if *key == "authorization" && value_end > value_start {
                let scheme = &lower[value_start..value_end];
                if scheme == "basic" || scheme == "bearer" {
                    let mut j = value_end;
                    while bytes.get(j).is_some_and(|b| *b == b' ' || *b == b'\t') {
                        j += 1;
                    }
                    let cred_start = j;
                    while j < bytes.len() {
                        let c = text[j..].chars().next().unwrap_or(' ');
                        if is_token_char(c) {
                            j += c.len_utf8();
                        } else {
                            break;
                        }
                    }
                    if j > cred_start {
                        value_end = j;
                    }
                }
            }
            if value_end > value_start {
                spans.push((value_start, value_end));
            }
        }
    }
    if spans.is_empty() {
        return text.to_string();
    }
    spans.sort_unstable();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for (start, end) in spans {
        if start < cursor {
            continue; // overlapping span already redacted
        }
        out.push_str(&text[cursor..start]);
        out.push_str("[redacted]");
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    out
}

fn redact_home_paths(text: &str) -> String {
    // Single pass: reformatting/lowercasing the whole string
    // per occurrence made many-home-path detail quadratic.
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < text.len() {
        let rest = &text[i..];
        let unix_prefix = ["/home/", "/Users/"]
            .iter()
            .find(|p| rest.starts_with(**p))
            .map(|p| p.len());
        // Windows C:\\Users\\<user>\\ or C:/Users/<user>/ (any drive).
        let windows_prefix = {
            let b = &bytes[i..];
            let shape = b.len() >= 9
                && b[0].is_ascii_alphabetic()
                && b[1] == b':'
                && matches!(b[2], b'\\' | b'/')
                && b[3..8].eq_ignore_ascii_case(b"users")
                && matches!(b[8], b'\\' | b'/');
            shape.then_some(9)
        };
        if let Some(prefix_len) = unix_prefix.or(windows_prefix) {
            let after = &rest[prefix_len..];
            let user_len = after
                .chars()
                .take_while(|c| {
                    *c != '/' && *c != '\\' && !c.is_whitespace() && !matches!(c, '"' | '\'' | ',')
                })
                .map(char::len_utf8)
                .sum::<usize>();
            if user_len > 0 {
                out.push('~');
                i += prefix_len + user_len;
                continue;
            }
        }
        let c = rest.chars().next().unwrap_or(' ');
        out.push(c);
        i += c.len_utf8();
    }
    out
}

/// Redact one free-text field for export/display.
pub fn redact_text(text: &str, options: &ExportOptions) -> String {
    let mut out = text.to_string();
    if options.redact_secrets {
        out = redact_pem_private_keys(&out);
        out = redact_provider_tokens(&out);
        out = redact_prefixed_tokens(&out);
        out = redact_url_userinfo(&out);
        out = redact_credential_shapes(&out);
        out = redact_key_values(&out);
    }
    if options.redact_home_paths {
        out = redact_home_paths(&out);
    }
    out
}

/// Detail as it may leave the host: sensitive/host-only
/// actions keep only outcome-code-shaped detail.
pub fn export_detail(entry: &AuditEntry, options: &ExportOptions) -> String {
    if options
        .sensitive_actions
        .iter()
        .any(|a| a == &entry.action_id)
    {
        // Exact outcome-code token only (`ok`,
        // `permission_denied`): arbitrary lowercase words
        // are prose, and prose can carry a bare
        // `password <value>` no key=value scan can see.
        // No trim repair either: a padded code is not the
        // writer's shape.
        let detail = entry.detail.as_str();
        let code_shaped = !detail.is_empty()
            && detail.len() <= 64
            && detail
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_lowercase())
            && detail
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
        if !code_shaped {
            return "[redacted: sensitive action detail]".into();
        }
    }
    redact_text(&entry.detail, options)
}

/// Undo ids / hashes export only in their canonical writer
/// shapes (`undo_<32 lowercase hex>`, 64 lowercase hex).
/// Anything else in those fields is foreign text riding an
/// opaque-id column and must not bypass redaction. An
/// explicit redact opt-out still exports raw, as recorded
/// in the envelope.
fn export_undo_id(entry: &AuditEntry, options: &ExportOptions) -> Option<String> {
    entry.undo_id.as_ref().map(|id| {
        let canonical = id.strip_prefix("undo_").is_some_and(|hex| {
            hex.len() == 32
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
        if canonical || !options.redact_secrets {
            id.clone()
        } else {
            "[redacted]".into()
        }
    })
}

fn export_hash(entry: &AuditEntry, options: &ExportOptions) -> Option<String> {
    entry.hash.as_ref().map(|hash| {
        let canonical = hash.len() == 64
            && hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if canonical || !options.redact_secrets {
            hash.clone()
        } else {
            "[redacted]".into()
        }
    })
}

fn entry_json(entry: &AuditEntry, options: &ExportOptions) -> Json {
    let mut pairs = vec![
        ("seq", Json::Num(entry.seq as f64)),
        ("unix_time", Json::Num(entry.unix_time as f64)),
        ("actor", Json::s(redact_text(&entry.actor, options))),
        ("action", Json::s(redact_text(&entry.action_id, options))),
        ("outcome", Json::s(entry.outcome.label())),
        ("detail", Json::s(export_detail(entry, options))),
    ];
    if options.include_undo_id {
        pairs.push((
            "undo_id",
            export_undo_id(entry, options)
                .map(Json::s)
                .unwrap_or(Json::Null),
        ));
    }
    if options.include_hash {
        pairs.push((
            "hash",
            export_hash(entry, options)
                .map(Json::s)
                .unwrap_or(Json::Null),
        ));
    }
    Json::obj(pairs)
}

/// Pretty-print a [`Json`] value (2-space indent). The bus
/// Json type only serializes compactly; export files are for
/// humans and auditors.
pub fn pretty_json(value: &Json) -> String {
    fn write(value: &Json, indent: usize, out: &mut String) {
        if indent > 128 {
            // Programmatically deep value: compact form is
            // iterative and cannot stack-overflow.
            out.push_str(&value.to_string_compact());
            return;
        }
        match value {
            Json::Arr(items) if !items.is_empty() => {
                out.push_str("[\n");
                for (i, item) in items.iter().enumerate() {
                    out.push_str(&"  ".repeat(indent + 1));
                    write(item, indent + 1, out);
                    if i + 1 < items.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&"  ".repeat(indent));
                out.push(']');
            }
            Json::Obj(map) if !map.is_empty() => {
                out.push_str("{\n");
                for (i, (key, item)) in map.iter().enumerate() {
                    out.push_str(&"  ".repeat(indent + 1));
                    out.push_str(&Json::s(key).to_string_compact());
                    out.push_str(": ");
                    write(item, indent + 1, out);
                    if i + 1 < map.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&"  ".repeat(indent));
                out.push('}');
            }
            other => out.push_str(&other.to_string_compact()),
        }
    }
    let mut out = String::new();
    write(value, 0, &mut out);
    out.push('\n');
    out
}

/// Aggregate counts for the viewer header / export envelope.
#[derive(Clone, Debug, Default)]
pub struct AuditSummary {
    pub total: usize,
    pub completed: usize,
    pub denied: usize,
    pub dry_run: usize,
    pub failed: usize,
    pub approved: usize,
    pub first_unix: Option<i64>,
    pub last_unix: Option<i64>,
    /// (app, count) descending by count, then name.
    pub by_app: Vec<(String, usize)>,
    pub by_actor: Vec<(String, usize)>,
}

impl AuditSummary {
    pub fn denied_rate(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            self.denied as f64 / self.total as f64
        }
    }
    pub fn to_json(&self) -> Json {
        let pairs = |v: &[(String, usize)]| {
            Json::Arr(
                v.iter()
                    .map(|(k, n)| {
                        Json::obj(vec![("name", Json::s(k)), ("count", Json::Num(*n as f64))])
                    })
                    .collect(),
            )
        };
        Json::obj(vec![
            ("total", Json::Num(self.total as f64)),
            ("completed", Json::Num(self.completed as f64)),
            ("denied", Json::Num(self.denied as f64)),
            ("dry_run", Json::Num(self.dry_run as f64)),
            ("failed", Json::Num(self.failed as f64)),
            ("approved", Json::Num(self.approved as f64)),
            (
                "first_unix",
                self.first_unix
                    .map(|t| Json::Num(t as f64))
                    .unwrap_or(Json::Null),
            ),
            (
                "last_unix",
                self.last_unix
                    .map(|t| Json::Num(t as f64))
                    .unwrap_or(Json::Null),
            ),
            ("by_app", pairs(&self.by_app)),
            ("by_actor", pairs(&self.by_actor)),
        ])
    }
}

pub fn summarize<'a>(entries: impl Iterator<Item = &'a AuditEntry>) -> AuditSummary {
    let mut summary = AuditSummary::default();
    let mut by_app: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_actor: BTreeMap<String, usize> = BTreeMap::new();
    for entry in entries {
        summary.total += 1;
        match entry.outcome {
            AuditOutcome::Completed => summary.completed += 1,
            AuditOutcome::Denied => summary.denied += 1,
            AuditOutcome::DryRun => summary.dry_run += 1,
            AuditOutcome::Failed => summary.failed += 1,
            AuditOutcome::Approved => summary.approved += 1,
        }
        summary.first_unix = Some(
            summary
                .first_unix
                .map_or(entry.unix_time, |t| t.min(entry.unix_time)),
        );
        summary.last_unix = Some(
            summary
                .last_unix
                .map_or(entry.unix_time, |t| t.max(entry.unix_time)),
        );
        *by_app
            .entry(entry.action_id.split('.').next().unwrap_or("").to_string())
            .or_default() += 1;
        *by_actor.entry(entry.actor.clone()).or_default() += 1;
    }
    let sorted = |map: BTreeMap<String, usize>| {
        let mut v: Vec<(String, usize)> = map.into_iter().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        v
    };
    summary.by_app = sorted(by_app);
    summary.by_actor = sorted(by_actor);
    summary
}

/// One timeline bucket for the viewer chart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimelineBucket {
    pub start_unix: i64,
    pub total: usize,
    pub denied: usize,
    pub failed: usize,
}

/// Bucket entries into at most `max_buckets` equal-width time
/// buckets spanning the entries' range (empty buckets kept,
/// so gaps are visible). Pure; no clock access.
pub fn timeline<'a>(
    entries: impl Iterator<Item = &'a AuditEntry> + Clone,
    max_buckets: usize,
) -> Vec<TimelineBucket> {
    // Cap the caller's cap: it sizes the bucket vec, so a
    // huge value must not become a huge allocation. 10k
    // buckets is far beyond any viewer chart.
    let max_buckets = max_buckets.clamp(1, 10_000);
    let mut first: Option<i64> = None;
    let mut last: Option<i64> = None;
    for entry in entries.clone() {
        first = Some(first.map_or(entry.unix_time, |t| t.min(entry.unix_time)));
        last = Some(last.map_or(entry.unix_time, |t| t.max(entry.unix_time)));
    }
    let (Some(first), Some(last)) = (first, last) else {
        return Vec::new();
    };
    // i128 span/start math: stored timestamps can sit at i64
    // extremes, where last - first (and start alignment)
    // overflow i64 — panic in debug, wrap in release.
    let span = (i128::from(last) - i128::from(first)).max(0) as u128;
    // Width: smallest "nice" width keeping bucket count bounded.
    let width: i64 = [60, 300, 900, 3600, 6 * 3600, 86400, 7 * 86400]
        .into_iter()
        .find(|w| span / (*w as u128) < max_buckets as u128)
        .unwrap_or(30 * 86400);
    let width128 = i128::from(width);
    let start = i128::from(first).div_euclid(width128) * width128;
    let count =
        (((i128::from(last) - start) / width128) + 1).clamp(1, max_buckets as i128) as usize;
    let mut buckets: Vec<TimelineBucket> = (0..count)
        .map(|i| TimelineBucket {
            start_unix: (start + i as i128 * width128)
                .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64,
            total: 0,
            denied: 0,
            failed: 0,
        })
        .collect();
    for entry in entries {
        let idx =
            (((i128::from(entry.unix_time) - start) / width128).max(0) as usize).min(count - 1);
        buckets[idx].total += 1;
        match entry.outcome {
            AuditOutcome::Denied => buckets[idx].denied += 1,
            AuditOutcome::Failed => buckets[idx].failed += 1,
            _ => {}
        }
    }
    buckets
}

/// Export filtered entries as a JSON envelope (pretty) or CSV.
pub fn export_entries(
    entries: &[AuditEntry],
    filter: &AuditFilter,
    format: ExportFormat,
    options: &ExportOptions,
    exported_at_unix: i64,
) -> String {
    let selected = filter.apply(entries);
    match format {
        ExportFormat::Json => {
            let envelope = Json::obj(vec![
                ("format", Json::s("crabby-agent-audit-export/v1")),
                ("exported_at_unix", Json::Num(exported_at_unix as f64)),
                ("redacted", Json::Bool(options.redact_secrets)),
                ("home_paths_redacted", Json::Bool(options.redact_home_paths)),
                ("entries_total", Json::Num(entries.len() as f64)),
                ("entries_exported", Json::Num(selected.len() as f64)),
                ("summary", {
                    // Summary names are entry fields too: an
                    // actor/action carrying a credential shape
                    // must not bypass per-entry redaction here.
                    let mut summary = summarize(selected.iter().copied());
                    let redact_names = |names: Vec<(String, usize)>| {
                        let mut merged: BTreeMap<String, usize> = BTreeMap::new();
                        for (name, count) in names {
                            *merged.entry(redact_text(&name, options)).or_default() += count;
                        }
                        let mut v: Vec<(String, usize)> = merged.into_iter().collect();
                        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                        v
                    };
                    summary.by_actor = redact_names(summary.by_actor);
                    summary.by_app = redact_names(summary.by_app);
                    summary.to_json()
                }),
                (
                    "entries",
                    Json::Arr(selected.iter().map(|e| entry_json(e, options)).collect()),
                ),
            ]);
            pretty_json(&envelope)
        }
        ExportFormat::Csv => export_csv(&selected, options),
    }
}

fn csv_cell(raw: &str) -> String {
    // Spreadsheet formula injection: a cell starting with
    // = + - @ (or tab/CR before them) executes as a formula
    // in Excel/Sheets. Audit detail is agent-influenced, so
    // neutralise with a leading apostrophe.
    // Unicode spaces/BOM/zero-width before a formula char are
    // stripped by some spreadsheet importers too.
    let trimmed = raw.trim_start_matches(|c: char| {
        c.is_whitespace()
            || (c as u32 & 0xffff) >= 0xfffe
            || matches!(
                c,
                '\u{00ad}'
                    | '\u{034f}'
                    | '\u{061c}'
                    | '\u{115f}'
                    | '\u{1160}'
                    | '\u{17b4}'
                    | '\u{17b5}'
                    | '\u{180b}'..='\u{180f}'
                    | '\u{200b}'..='\u{200f}'
                    | '\u{2028}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}'
                    | '\u{2800}'
                    | '\u{3164}'
                    | '\u{fe00}'..='\u{fe0f}'
                    | '\u{feff}'
                    | '\u{ffa0}'
                    | '\u{fff9}'..='\u{fffc}'
                    | '\u{1bca0}'..='\u{1bca3}'
                    | '\u{1d173}'..='\u{1d17a}'
                    | '\u{e0000}'..='\u{e007f}'
                    | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
            )
    });
    let guarded = if trimmed.starts_with(['=', '+', '-', '@', '|', '%']) {
        format!("'{raw}")
    } else {
        raw.to_string()
    };
    if guarded.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

fn export_csv(selected: &[&AuditEntry], options: &ExportOptions) -> String {
    let mut out = String::from("seq,unix_time,actor,action,outcome,detail,undo_id,hash\r\n");
    for entry in selected {
        let undo = if options.include_undo_id {
            export_undo_id(entry, options).unwrap_or_default()
        } else {
            String::new()
        };
        let hash = if options.include_hash {
            export_hash(entry, options).unwrap_or_default()
        } else {
            String::new()
        };
        let cells = [
            entry.seq.to_string(),
            entry.unix_time.to_string(),
            redact_text(&entry.actor, options),
            redact_text(&entry.action_id, options),
            entry.outcome.label().to_string(),
            export_detail(entry, options),
            undo,
            hash,
        ];
        out.push_str(
            &cells
                .iter()
                .map(|c| csv_cell(c))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push_str("\r\n");
    }
    out
}

/// Largest persistent audit log segment [`load_audit_file`]
/// will load: twice `foundation::audit::DEFAULT_MAX_BYTES`
/// (the 16 MiB rotation segment), leaving headroom for a
/// segment written under a somewhat larger rotation cap.
/// Anything bigger is refused whole — never truncated into a
/// partial trail presented as complete. A log grown past
/// this (rotation disabled, or a planted file) must be
/// exported per rotated segment instead.
pub const MAX_AUDIT_LOG_BYTES: u64 = 32 * 1024 * 1024;

/// Largest single stored line accepted while streaming:
/// foundation's stored-line cap, shared so the parse pass
/// and the verification scan refuse the same lines. The
/// writer caps stored fields (actor/action 256 B, outcome
/// 64 B, detail 2048 B) and JSON escaping expands a byte to
/// at most 6, so a genuine line stays far under this; a
/// longer line is foreign bytes, refused rather than held.
const MAX_AUDIT_LINE_BYTES: usize = foundation::audit::MAX_STORED_LINE_BYTES;

/// The `.head` anchor is one tiny JSON object (~110 bytes).
/// It is size-checked before verification so a planted huge
/// or non-regular anchor is refused early with an
/// export-specific message; foundation enforces the same
/// bound (shared constant) inside its bounded anchor read.
const MAX_AUDIT_ANCHOR_BYTES: u64 = foundation::audit::MAX_ANCHOR_BYTES;

/// Open the log for export: regular file only (never a
/// symlink, FIFO, device, or directory), at most
/// [`MAX_AUDIT_LOG_BYTES`], checked from metadata before
/// opening and again on the opened handle, so an oversized
/// or swapped-in file is refused before either pass reads
/// it; the verification pass re-enforces the same cap inside
/// its scan for a file swapped in after this open.
/// `O_NOFOLLOW | O_NONBLOCK` on Unix closes the
/// check-then-open race for the final component; on
/// non-Unix the metadata checks are the documented best
/// effort (same house pattern as the prefs/store readers).
fn open_audit_log_bounded(path: &Path) -> Result<std::fs::File, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("read audit log {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "audit log {} is not a regular file — refusing to export",
            path.display()
        ));
    }
    if meta.len() > MAX_AUDIT_LOG_BYTES {
        return Err(format!(
            "audit log {} is {} bytes, exceeds the {MAX_AUDIT_LOG_BYTES}-byte \
             export limit — refusing to load it whole or present a partial \
             trail as complete; export a rotated segment instead",
            path.display(),
            meta.len()
        ));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW | O_NONBLOCK raw values (no libc dep):
        // Linux/Android vs macOS/BSD, as in foundation::audit.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o400000 | 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0100 | 0x0004;
        options.custom_flags(flags);
    }
    let file = options
        .open(path)
        .map_err(|e| format!("read audit log {}: {e}", path.display()))?;
    match file.metadata() {
        Ok(m) if m.is_file() && m.len() <= MAX_AUDIT_LOG_BYTES => Ok(file),
        Ok(m) if m.is_file() => Err(format!(
            "audit log {} grew to {} bytes, exceeds the {MAX_AUDIT_LOG_BYTES}-byte \
             export limit — refusing to export",
            path.display(),
            m.len()
        )),
        _ => Err(format!(
            "audit log {} is not a regular file — refusing to export",
            path.display()
        )),
    }
}

/// Refuse a present-but-implausible anchor (non-regular or
/// oversized) before verification reads it. A missing anchor
/// is left to verification, which knows whether the segment
/// may legitimately have none (empty log). An anchor swapped
/// in after this check is still refused by foundation's own
/// bounded, non-regular-refusing anchor read.
fn check_anchor_bounded(anchor: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(anchor) {
        Ok(meta) if !meta.is_file() => Err(format!(
            "audit anchor {} is not a regular file — refusing to export",
            anchor.display()
        )),
        Ok(meta) if meta.len() > MAX_AUDIT_ANCHOR_BYTES => Err(format!(
            "audit anchor {} is {} bytes, exceeds the {MAX_AUDIT_ANCHOR_BYTES}-byte \
             limit for an anchor — refusing to export",
            anchor.display(),
            meta.len()
        )),
        _ => Ok(()),
    }
}

/// The streamed entries must match the segment verification
/// vouched for: same count, same first/head seq, same head
/// hash (which commits to the whole chain). Verification
/// runs *after* the streaming read, so an append, edit, or
/// swap landing mid-load is either seen by the verification
/// scan itself (chain/anchor/cap refusal) or caught here as
/// a count/head mismatch — never silently exported
/// unverified; the operator retries. Honest limit: this is
/// a head/count cross-check between two passes, not a
/// single-pass proof; a mutation reverted before the
/// verification pass, leaving count and head intact, is
/// outside what it can see.
fn check_matches_verified(
    entries: &[AuditEntry],
    report: &foundation::audit::VerifyReport,
    path: &Path,
) -> Result<(), String> {
    let head_matches = match entries.last() {
        None => report.entries == 0 && report.head_seq == 0,
        Some(last) => {
            entries.len() as u64 == report.entries
                && last.seq == report.head_seq
                && entries.first().is_some_and(|f| f.seq == report.first_seq)
                && last.hash.as_deref() == Some(foundation::audit::to_hex(&report.head).as_str())
        }
    };
    if head_matches {
        Ok(())
    } else {
        Err(format!(
            "audit log {} changed during export (verified {} entries to seq {}, \
             read {} entries) — refusing to export an unverified trail; retry",
            path.display(),
            report.entries,
            report.head_seq,
            entries.len()
        ))
    }
}

/// Parse a persistent audit log file (hash-chained JSONL as
/// written by `foundation::audit`) into entries. The file is
/// size/type-checked, entries are streamed line by line
/// under total and per-line caps (cap+1 proof: oversize is
/// refused, never truncated), and the chain is then verified
/// with foundation's streaming `verify_file_with_limit`
/// under the same total cap — O(1) memory regardless of
/// segment size, and a file grown or swapped past the cap
/// after the pre-checks is refused whole inside the scan,
/// not scanned unbounded. Verifying after the read (rather
/// than before) means a mid-load edit is seen by the scan;
/// the head/count cross-check then ties the entries read to
/// the segment verified. A corrupt, truncated, or oversized
/// log is refused rather than exported. Read-only: the file
/// is never modified.
pub fn load_audit_file(path: &Path) -> Result<Vec<AuditEntry>, String> {
    load_audit_file_inner(path, &|| {})
}

/// `mid_load_hook` runs once between the two passes over the
/// log; it is a test seam for a concurrent writer striking
/// mid-load, and a no-op in production.
fn load_audit_file_inner(path: &Path, mid_load_hook: &dyn Fn()) -> Result<Vec<AuditEntry>, String> {
    let file = open_audit_log_bounded(path)?;
    let anchor = foundation::audit::anchor_path_for(path);
    check_anchor_bounded(&anchor)?;
    let entries = parse_audit_stream(file, MAX_AUDIT_LOG_BYTES, MAX_AUDIT_LINE_BYTES, path)?;
    mid_load_hook();
    let report =
        foundation::audit::verify_file_with_limit(path, Some(&anchor), MAX_AUDIT_LOG_BYTES)
            .map_err(|e| format!("audit log {} failed verification: {e}", path.display()))?;
    check_matches_verified(&entries, &report, path)?;
    Ok(entries)
}

/// Stream-parse stored audit lines from `reader`, refusing
/// past `max_bytes` total or `max_line_bytes` per line. The
/// whole log text is never held in memory; only the parsed
/// entries (bounded by the byte cap) accumulate.
fn parse_audit_stream(
    reader: impl std::io::Read,
    max_bytes: u64,
    max_line_bytes: usize,
    path: &Path,
) -> Result<Vec<AuditEntry>, String> {
    use std::io::{BufRead, Read};
    let mut reader = std::io::BufReader::new(reader);
    let mut entries = Vec::new();
    let mut total: u64 = 0;
    let mut raw_line: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    loop {
        raw_line.clear();
        // cap+1 per line: read at most one byte past the line
        // limit so an oversized line is proven from bytes
        // actually read without ever holding it whole, and
        // the running total below proves the byte cap the
        // same way for a file that grows mid-read. Oversize
        // is refused, never truncated into a parseable prefix.
        let read = (&mut reader)
            .take((max_line_bytes as u64).saturating_add(1))
            .read_until(b'\n', &mut raw_line)
            .map_err(|e| format!("read audit log {}: {e}", path.display()))?;
        if read == 0 {
            break;
        }
        i += 1;
        total += read as u64;
        if total > max_bytes {
            return Err(format!(
                "audit log {} exceeds the {max_bytes}-byte export limit while \
                 reading — refusing to present a partial trail as complete",
                path.display()
            ));
        }
        if raw_line.len() > max_line_bytes {
            return Err(format!(
                "audit log line {i} is {} bytes, exceeds the {max_line_bytes}-byte \
                 stored-line limit — refusing to export",
                raw_line.len()
            ));
        }
        let line = std::str::from_utf8(&raw_line)
            .map_err(|_| format!("audit log line {i}: not valid UTF-8"))?;
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let value = Json::parse(line).map_err(|e| format!("audit log line {}: {e}", i))?;
        // Strict fields: the hash chain proves these bytes are
        // the ones written, but a missing/mistyped field must
        // refuse the export, not silently become seq 0 / empty
        // actor in an auditor's copy. Sequence must also be
        // strictly increasing across the file.
        let field_err =
            |field: &str| format!("audit log line {}: missing or mistyped field {field:?}", i);
        let seq = value
            .get("seq")
            .and_then(Json::as_u64)
            .filter(|seq| *seq >= 1)
            .ok_or_else(|| field_err("seq"))?;
        if entries
            .last()
            .is_some_and(|prev: &AuditEntry| seq <= prev.seq)
        {
            return Err(format!("audit log line {}: seq {seq} is not increasing", i));
        }
        let unix_time = value
            .get("ts")
            .and_then(Json::as_i64)
            .ok_or_else(|| field_err("ts"))?;
        let actor = value
            .get("actor")
            .and_then(Json::as_str)
            .ok_or_else(|| field_err("actor"))?
            .to_string();
        let action_id = value
            .get("action")
            .and_then(Json::as_str)
            .filter(|action| !action.is_empty())
            .ok_or_else(|| field_err("action"))?
            .to_string();
        let hash = value
            .get("hash")
            .and_then(Json::as_str)
            .filter(|hash| hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()))
            .ok_or_else(|| field_err("hash"))?
            .to_string();
        let outcome_label = value.get("outcome").and_then(Json::as_str).unwrap_or("");
        let outcome = match outcome_label {
            "completed" => AuditOutcome::Completed,
            "denied" => AuditOutcome::Denied,
            "dry_run" => AuditOutcome::DryRun,
            "failed" => AuditOutcome::Failed,
            "approved" => AuditOutcome::Approved,
            other => return Err(format!("audit log line {}: unknown outcome {other:?}", i)),
        };
        // Persistent detail carries "[undo_id=…]" suffixes
        // (see Registry::record); split it back out so export
        // columns stay clean.
        let raw_detail = value
            .get("detail")
            .and_then(Json::as_str)
            .ok_or_else(|| field_err("detail"))?;
        let (detail, undo_id) = match raw_detail.rsplit_once(" [undo_id=") {
            Some((head, tail)) if tail.ends_with(']') => (
                head.to_string(),
                Some(tail.trim_end_matches(']').to_string()),
            ),
            _ => (raw_detail.to_string(), None),
        };
        entries.push(AuditEntry {
            seq,
            unix_time,
            actor,
            action_id,
            outcome,
            detail,
            undo_id,
            hash: Some(hash),
        });
    }
    Ok(entries)
}

/// Load (stream + verify) and export a persistent audit log.
pub fn export_audit_file(
    path: &Path,
    filter: &AuditFilter,
    format: ExportFormat,
    options: &ExportOptions,
    exported_at_unix: i64,
) -> Result<String, String> {
    let entries = load_audit_file(path)?;
    Ok(export_entries(
        &entries,
        filter,
        format,
        options,
        exported_at_unix,
    ))
}

impl Registry {
    /// Export this registry's in-memory audit ring, with
    /// sensitive/host-only action details forced to
    /// outcome-code shape. Pure read; the log is untouched.
    pub fn export_audit(
        &self,
        filter: &AuditFilter,
        format: ExportFormat,
        options: &ExportOptions,
        exported_at_unix: i64,
    ) -> String {
        let mut options = options.clone();
        if options.sensitive_actions.is_empty() {
            options.sensitive_actions = self
                .descriptors()
                .into_iter()
                .filter(|(d, _, _)| d.sensitive || d.host_confirmation_only)
                .map(|(d, _, _)| d.id)
                .collect();
        }
        export_entries(self.audit_log(), filter, format, &options, exported_at_unix)
    }

    /// Summary over the in-memory audit ring (filtered).
    pub fn audit_summary(&self, filter: &AuditFilter) -> AuditSummary {
        summarize(self.audit_log().iter().filter(|e| filter.matches(e)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redacted(text: &str) -> String {
        redact_text(text, &ExportOptions::default())
    }

    #[test]
    fn proof69_csv_unicode_ws_formula_and_unicode_filter() {
        for cell in [
            "\u{feff}=2+2",
            "\u{00a0}=2+2",
            "\u{200b}@SUM(A1)",
            "\u{2028}+2+2",
        ] {
            let out = csv_cell(cell);
            assert!(out.starts_with('\''), "{cell:?} -> {out:?}");
        }
        let entry = AuditEntry {
            seq: 1,
            unix_time: 1,
            actor: "\u{00c4}gent".into(),
            action_id: "files.list".into(),
            outcome: AuditOutcome::Completed,
            detail: "ok".into(),
            undo_id: None,
            hash: None,
        };
        let filter = AuditFilter {
            query: "\u{00e4}gent".into(),
            ..Default::default()
        };
        assert!(filter.matches(&entry), "unicode case-insensitive query");
    }

    #[test]
    fn redacts_flag_style_and_hyphenated_secrets() {
        for (input, leaked) in [
            ("run --password hunter2secret now", "hunter2secret"),
            ("run --api-key=sk-live-abcdef", "sk-live-abcdef"),
            ("x-api-key: abcdef123456", "abcdef123456"),
            ("access-token=tok-abcdef", "tok-abcdef"),
            ("'password': 'single-quoted-secret'", "single-quoted-secret"),
            ("password = spaced-secret", "spaced-secret"),
            (
                "https://example.com/?token=query-secret&next=/home",
                "query-secret",
            ),
        ] {
            let out = redacted(input);
            assert!(!out.contains(leaked), "{input} -> {out}");
            assert!(out.contains("[redacted]"), "{input} -> {out}");
        }
        // Bare prose keeps its next word.
        assert_eq!(
            redacted("token expired yesterday"),
            "token expired yesterday"
        );
    }

    #[test]
    fn redacts_auth_schemes_userinfo_and_credential_shapes() {
        for (input, leaked) in [
            ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("Authorization: Bearer abcdef123456", "abcdef123456"),
            ("clone https://user:p4ssw0rd@example.com/repo", "p4ssw0rd"),
            ("key AKIAIOSFODNN7EXAMPLE end", "AKIAIOSFODNN7EXAMPLE"),
        ] {
            let out = redacted(input);
            assert!(!out.contains(leaked), "{input} -> {out}");
        }
        let jwt = format!(
            "jwt eyJ{}.eyJ{}.{}",
            "a".repeat(20),
            "b".repeat(20),
            "c".repeat(10)
        );
        assert!(!redacted(&jwt).contains("eyJ"));
        // A URL without a password keeps its authority.
        assert!(redacted("see https://example.com/docs").contains("example.com/docs"));
    }

    #[test]
    fn redacts_punctuation_passwords_whole() {
        let out = redacted("password=p@ss!word#1 done");
        assert!(!out.contains("p@ss"), "{out}");
        assert!(!out.contains("word#1"), "{out}");
        assert!(out.ends_with("done"), "{out}");
    }

    #[test]
    fn proof60_redacts_pem_blocks_and_provider_tokens() {
        // A PEM private-key block carries no sensitive key
        // name; its base64 body must not survive export.
        let pem = "key -----BEGIN PRIVATE KEY-----\nMIIBVAIBADANBgkqhkiG9w0BAQEFAA==\n-----END PRIVATE KEY----- done";
        let out = redacted(pem);
        assert!(!out.contains("MIIBVAIBADAN"), "{out}");
        assert!(out.contains("[redacted]"), "{out}");
        assert!(out.ends_with("done"), "{out}");
        // Unterminated PEM (torn detail) still redacts the body.
        let torn = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAsecretbody";
        assert!(!redacted(torn).contains("AAAAsecretbody"));
        // Provider token shapes with no key name.
        for (input, leaked) in [
            ("tok ghp_0123456789abcdefghijABCDEFGHIJ end", "ghp_0123"),
            (
                "tok github_pat_11ABCDEFG0aBcDeFgHiJkLmNoPqRsTuV end",
                "github_pat_11",
            ),
            ("tok xoxb-1234567890-abcdefghijkl end", "xoxb-1234"),
            ("tok glpat-0123456789abcdefghij end", "glpat-0123"),
        ] {
            let out = redacted(input);
            assert!(!out.contains(leaked), "{input} -> {out}");
            assert!(out.ends_with("end"), "{input} -> {out}");
        }
        // Ordinary words sharing a prefix survive.
        assert_eq!(redacted("ghp_short word"), "ghp_short word");
    }

    #[test]
    fn credential_shape_scan_survives_multibyte_after_prefix() {
        // "AKIA" + 3-byte chars: byte 20 falls inside a char,
        // so slicing rest[4..20] panicked on hostile detail.
        let input = format!("key AKIA{} end", "€".repeat(6));
        assert_eq!(redacted(&input), input);
        let input = format!("key ASIA{} end", "😀".repeat(5));
        assert_eq!(redacted(&input), input);
    }

    #[test]
    fn timeline_survives_extreme_timestamps() {
        // Stored audit ts values at i64 extremes overflowed
        // last - first (panic in debug, wrap in release).
        let mk = |ts: i64| AuditEntry {
            seq: 1,
            unix_time: ts,
            actor: "a".into(),
            action_id: "x.y".into(),
            outcome: AuditOutcome::Completed,
            detail: String::new(),
            undo_id: None,
            hash: None,
        };
        let entries = [mk(i64::MIN), mk(0), mk(i64::MAX)];
        let buckets = timeline(entries.iter(), 24);
        assert!(!buckets.is_empty() && buckets.len() <= 24);
        assert_eq!(buckets.iter().map(|b| b.total).sum::<usize>(), 3);
        // A huge caller-supplied cap must not size the vec.
        let buckets = timeline(entries.iter(), usize::MAX);
        assert!(buckets.len() <= 10_000);
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "crabby-audit-export-{tag}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A real chained log + anchor with two entries.
    fn write_valid_log(dir: &Path) -> std::path::PathBuf {
        use foundation::audit::{AuditConfig, AuditRecord, PersistentAuditLog};
        let path = dir.join("audit.jsonl");
        let mut log = PersistentAuditLog::open(
            path.clone(),
            AuditConfig {
                fsync: false,
                ..AuditConfig::default()
            },
        )
        .unwrap();
        for (action, detail) in [("files.list", "listed €"), ("files.copy", "copied")] {
            log.append(AuditRecord {
                unix_time: 1_700_000_000,
                actor: "tester",
                action,
                outcome: "completed",
                detail,
            })
            .unwrap();
        }
        drop(log);
        path
    }

    #[test]
    fn oversized_audit_log_refused_by_size_not_loaded() {
        // Regression: load_audit_file once handed the whole
        // file to an unbounded verify and then read it whole
        // again — a planted multi-GB "audit log" was loaded
        // into memory twice before any refusal. An oversized
        // log must be refused from its metadata up front (and
        // again inside the streaming verification scan if it
        // grows or is swapped in mid-load).
        let dir = temp_dir("oversized");
        let path = dir.join("audit.jsonl");
        let file = std::fs::File::create(&path).unwrap();
        // Sparse: one byte past the export cap.
        file.set_len(MAX_AUDIT_LOG_BYTES + 1).unwrap();
        drop(file);
        let err = load_audit_file(&path).unwrap_err();
        assert!(err.contains("exceeds"), "{err}");
        assert!(err.contains("partial"), "{err}");
        // Export refuses the same way, no partial CSV/JSON.
        assert!(export_audit_file(
            &path,
            &AuditFilter::default(),
            ExportFormat::Csv,
            &ExportOptions::default(),
            0,
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn valid_log_streams_and_matches_verified_head() {
        let dir = temp_dir("valid");
        let path = write_valid_log(&dir);
        let entries = load_audit_file(&path).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].detail, "listed €");
        assert_eq!(entries[1].seq, 2);
        assert!(entries.iter().all(|e| e.hash.is_some()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_regular_audit_log_refused_without_blocking() {
        let dir = temp_dir("nonregular");
        // Directory.
        let err = load_audit_file(&dir).unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
        #[cfg(unix)]
        {
            // Symlink to a genuine log: refused, not followed.
            let real = write_valid_log(&dir);
            let link = dir.join("link.jsonl");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            let err = load_audit_file(&link).unwrap_err();
            assert!(err.contains("not a regular file"), "{err}");
            // FIFO: refused from metadata; opening it for read
            // would block forever waiting for a writer.
            let fifo = dir.join("fifo.jsonl");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .expect("mkfifo available on unix test hosts");
            assert!(status.success());
            let err = load_audit_file(&fifo).unwrap_err();
            assert!(err.contains("not a regular file"), "{err}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversized_anchor_refused_before_verify() {
        let dir = temp_dir("anchor");
        let path = write_valid_log(&dir);
        let anchor = foundation::audit::anchor_path_for(&path);
        // Pad the anchor past its cap: refused by size up
        // front (foundation's bounded anchor read enforces
        // the same cap for a mid-load swap).
        let mut text = std::fs::read_to_string(&anchor).unwrap();
        text.push_str(&" ".repeat(MAX_AUDIT_ANCHOR_BYTES as usize));
        std::fs::write(&anchor, text).unwrap();
        let err = load_audit_file(&path).unwrap_err();
        assert!(err.contains("anchor") && err.contains("exceeds"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stream_caps_refuse_total_and_line_oversize() {
        let path = Path::new("audit.jsonl");
        // Total cap: cap+1 proof from bytes actually read.
        let data = vec![b'x'; 2048];
        let err = parse_audit_stream(&data[..], 1024, 4096, path).unwrap_err();
        assert!(err.contains("exceeds") && err.contains("partial"), "{err}");
        // Per-line cap, well under the total cap.
        let mut line = vec![b'x'; 500];
        line.push(b'\n');
        let err = parse_audit_stream(&line[..], 1 << 20, 128, path).unwrap_err();
        assert!(err.contains("stored-line limit"), "{err}");
        // Non-UTF-8 line refused with its line number.
        let err = parse_audit_stream(&b"\xff\xfe\n"[..], 1 << 20, 128, path).unwrap_err();
        assert!(err.contains("line 1") && err.contains("UTF-8"), "{err}");
    }

    #[test]
    fn changed_during_export_refused() {
        // Entries read before verification must match the
        // verified count/head exactly; an appended entry in
        // the read→verify window is refused, not exported
        // unverified.
        let dir = temp_dir("changed");
        let path = write_valid_log(&dir);
        let entries = load_audit_file(&path).unwrap();
        let anchor = foundation::audit::anchor_path_for(&path);
        let report =
            foundation::audit::verify_file_with_limit(&path, Some(&anchor), MAX_AUDIT_LOG_BYTES)
                .unwrap();
        assert!(check_matches_verified(&entries, &report, &path).is_ok());
        let mut extra = entries.clone();
        let mut appended = entries[1].clone();
        appended.seq = 3;
        extra.push(appended);
        let err = check_matches_verified(&extra, &report, &path).unwrap_err();
        assert!(err.contains("changed during export"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mid_load_middle_edit_refused() {
        // A same-length edit to a non-head entry landing
        // mid-load preserves count, first/head seq, and the
        // stored head hash, so a head-only cross-check cannot
        // see it. The exported entries must still be the
        // verified ones: the edit must be refused, never
        // exported as if the chain had vouched for it.
        let dir = temp_dir("mid-edit");
        let path = write_valid_log(&dir);
        let hook_path = path.clone();
        let err = load_audit_file_inner(&path, &move || {
            let text = std::fs::read_to_string(&hook_path).unwrap();
            assert!(text.contains("listed"));
            std::fs::write(&hook_path, text.replacen("listed", "forged", 1)).unwrap();
        })
        .unwrap_err();
        assert!(err.contains("failed verification"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn mid_load_oversize_swap_refused_by_verification_limit() {
        // The pre-checks bound the file as opened, but the
        // path can be swapped for an oversized file mid-load.
        // Verification itself must enforce the export cap
        // (streaming, refused whole from metadata/bytes read),
        // not scan an unbounded replacement.
        let dir = temp_dir("mid-swap");
        let path = write_valid_log(&dir);
        let hook_dir = dir.clone();
        let hook_path = path.clone();
        let err = load_audit_file_inner(&path, &move || {
            let big = hook_dir.join("big.jsonl");
            let file = std::fs::File::create(&big).unwrap();
            file.set_len(MAX_AUDIT_LOG_BYTES + 1).unwrap();
            drop(file);
            std::fs::rename(&big, &hook_path).unwrap();
        })
        .unwrap_err();
        assert!(
            err.contains("verification limit") && err.contains("partial"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn redacts_every_home_path_occurrence() {
        let out =
            redacted(r"copy C:\Users\alice\a.txt to D:\Users\bob\b.txt and C:/Users/carol/c.txt");
        assert!(!out.contains("alice"), "{out}");
        assert!(!out.contains("bob"), "{out}");
        assert!(!out.contains("carol"), "{out}");
        assert_eq!(
            out.matches("~/").count() + out.matches("~\\").count(),
            3,
            "{out}"
        );
    }
    #[test]
    fn proof99_csv_cell_guards_formula_after_extended_format_chars() {
        for c in [
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{17b5}',
            '\u{180b}',
            '\u{202e}',
            '\u{2065}',
            '\u{2800}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fff9}',
            '\u{fffc}',
            '\u{1bca0}',
            '\u{e0041}',
        ] {
            let cell = format!("{c}=2+2");
            let out = csv_cell(&cell);
            assert!(out.starts_with('\''), "U+{:04X}: {out:?}", c as u32);
        }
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
            assert!(
                csv_cell(&format!("{c}=1")).starts_with('\''),
                "{c:?} formula guard bypassed"
            );
        }
    }
}

#[cfg(test)]
mod proof169_tests {
    use super::*;

    fn redacted(text: &str) -> String {
        redact_text(text, &ExportOptions::default())
    }

    fn entry(detail: &str) -> AuditEntry {
        AuditEntry {
            seq: 1,
            unix_time: 1,
            actor: "agent".into(),
            action_id: "terminal.execute".into(),
            outcome: AuditOutcome::Denied,
            detail: detail.into(),
            undo_id: None,
            hash: None,
        }
    }

    #[test]
    fn proof169_sensitive_detail_is_exact_outcome_code_only() {
        let options = ExportOptions {
            sensitive_actions: vec!["terminal.execute".into()],
            ..Default::default()
        };
        // Arbitrary lowercase words are not an outcome code:
        // a bare sensitive key followed by its value leaked.
        for detail in [
            "denied password hunter2secret",
            "password hunter2secret",
            " ok",
            "ok ",
            "denied (permission)",
            "search-like (detail 12 chars)",
        ] {
            assert_eq!(
                export_detail(&entry(detail), &options),
                "[redacted: sensitive action detail]",
                "{detail:?}"
            );
        }
        for detail in ["ok", "permission_denied", "not_available"] {
            assert_eq!(export_detail(&entry(detail), &options), detail);
        }
    }

    #[test]
    fn proof169_camelcase_and_spaced_secret_keys_redact() {
        for (input, leaked) in [
            ("accessToken=tok-secret-1", "tok-secret-1"),
            ("authToken: tok-secret-2", "tok-secret-2"),
            ("refreshToken=tok-secret-3", "tok-secret-3"),
            ("sessionId=tok-secret-4", "tok-secret-4"),
            ("apiToken=tok-secret-5", "tok-secret-5"),
            ("api key=tok-secret-6", "tok-secret-6"),
            ("\"accessToken\": \"tok-secret-7\"", "tok-secret-7"),
        ] {
            let out = redacted(input);
            assert!(!out.contains(leaked), "{input} -> {out}");
        }
    }

    #[test]
    fn proof169_jwt_sentence_period_and_long_aws_run_redact_whole() {
        let jwt = format!(
            "jwt eyJ{}.eyJ{}.{} end",
            "a".repeat(20),
            "b".repeat(20),
            "c".repeat(10)
        );
        let jwt = jwt.replace(" end", ".");
        let out = redacted(&jwt);
        assert!(!out.contains("eyJ"), "{out}");
        assert!(!out.contains(&"c".repeat(10)), "{out}");
        // Longer than the canonical 20-char AWS id: the whole
        // alphanumeric run is the credential, not a 20 prefix.
        let out = redacted("key AKIAIOSFODNN7EXAMPLEEXTRA end");
        assert!(!out.contains("EXAMPLEEXTRA"), "{out}");
        assert!(!out.contains("AKIA"), "{out}");
    }

    #[test]
    fn proof169_noncanonical_undo_and_hash_do_not_export_raw() {
        let mut e = entry("ok");
        e.undo_id = Some("undo_hunter2secret".into());
        e.hash = Some("hunter2secret".into());
        for format in [ExportFormat::Json, ExportFormat::Csv] {
            let out = export_entries(
                &[e.clone()],
                &AuditFilter::default(),
                format,
                &ExportOptions::default(),
                0,
            );
            assert!(!out.contains("hunter2secret"), "{format:?}: {out}");
        }
        // Canonical undo id / hash still export.
        e.undo_id = Some(format!("undo_{}", "a".repeat(32)));
        e.hash = Some("b".repeat(64));
        let out = export_entries(
            &[e],
            &AuditFilter::default(),
            ExportFormat::Json,
            &ExportOptions::default(),
            0,
        );
        assert!(out.contains(&format!("undo_{}", "a".repeat(32))), "{out}");
        assert!(out.contains(&"b".repeat(64)), "{out}");
    }
}
