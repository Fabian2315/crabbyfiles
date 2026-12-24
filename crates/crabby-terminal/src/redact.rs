//! Secret-redaction engine for terminal text exports (Leap-12).
//!
//! Scrollback, recordings, transcripts and agent output reads all
//! eventually leave the pane: pasted into an issue, attached to a
//! bug report, handed to a model. `command_analytics.rs` redacts
//! whole *commands* that mention a secret marker and
//! `recording.rs` scrubs OSC 52, but nothing could take arbitrary
//! screen text and remove the secrets *inside* it while keeping
//! the surrounding output readable — which is the operation a
//! "share this session" button actually needs.
//!
//! [`redact`] is that pure, bounded transform:
//!
//! - **Detectors** for the shapes that really occur in terminal
//!   output: PEM private-key blocks, AWS access-key ids, GitHub /
//!   GitLab / Slack tokens, JWTs, `Bearer`/`Basic` authorization
//!   values, URL userinfo passwords, `NAME=value` assignments to
//!   secret-named variables, `--password`/`-p` style flags, and
//!   long high-entropy hex/base64 runs *only* when adjacent to a
//!   secret keyword (entropy alone false-positives on hashes,
//!   which are usually safe and often the point of the output).
//! - **Stable placeholders**: the same secret value maps to the
//!   same `[REDACTED:<kind>:<n>]` within one call, so a reader can
//!   tell "the same token appeared three times" without seeing
//!   it. Distinct values get distinct numbers. The mapping table
//!   is capped; past the cap new secrets share `[REDACTED:<kind>]`
//!   rather than growing memory.
//! - **Counts-only report**: [`RedactionReport`] carries per-kind
//!   counts and byte counts, never a secret, a prefix, or a hash
//!   of one (a hash of a low-entropy secret is a dictionary
//!   oracle).
//! - **Hostile-input discipline**: input bytes/chars capped,
//!   scanning is linear (each detector is a bounded lookahead,
//!   no backtracking), overlapping matches resolve to the
//!   earliest start, then the longest span, and control/bidi
//!   characters are stripped from the output so redacted text
//!   cannot smuggle escapes into wherever it is pasted.
//!
//! Honest limits: this is pattern redaction, not a guarantee.
//! A bare password with no keyword, shape or context is
//! indistinguishable from ordinary output and will pass through;
//! the summary says so. Callers sharing sensitive sessions
//! should still review. Detectors favour recall over precision
//! for keyword-adjacent values and precision over recall for
//! bare shapes.

use std::collections::BTreeMap;

/// Largest input redacted in one call (characters).
pub const MAX_REDACT_CHARS: usize = 1024 * 1024;
/// Most distinct secret values given stable placeholders.
pub const MAX_DISTINCT_SECRETS: usize = 1024;
/// Longest secret given a stable numbered placeholder (and
/// retained in the placeholder table). This is *not* a span
/// cap: detectors extend every span to its real terminator,
/// however long, because capping a span emits the secret's
/// tail in clear (Glint review). Longer secrets are still
/// fully redacted, just with an unnumbered placeholder, so
/// the table never retains a huge copy of one.
pub const MAX_SECRET_CHARS: usize = 8192;
/// Shortest value treated as a secret by keyword detectors.
pub const MIN_SECRET_CHARS: usize = 4;

/// What kind of secret a detector matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SecretKind {
    PrivateKey,
    AwsAccessKey,
    GithubToken,
    GitlabToken,
    SlackToken,
    Jwt,
    PrefixedToken,
    Authorization,
    UrlPassword,
    EnvAssignment,
    CliFlag,
    KeywordValue,
}

impl SecretKind {
    pub fn name(self) -> &'static str {
        match self {
            SecretKind::PrivateKey => "private-key",
            SecretKind::AwsAccessKey => "aws-access-key",
            SecretKind::GithubToken => "github-token",
            SecretKind::GitlabToken => "gitlab-token",
            SecretKind::SlackToken => "slack-token",
            SecretKind::Jwt => "jwt",
            SecretKind::PrefixedToken => "prefixed-token",
            SecretKind::Authorization => "authorization",
            SecretKind::UrlPassword => "url-password",
            SecretKind::EnvAssignment => "env-assignment",
            SecretKind::CliFlag => "cli-flag",
            SecretKind::KeywordValue => "keyword-value",
        }
    }
}

/// One redacted span, described without its content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Redaction {
    pub kind: SecretKind,
    /// Character offset in the *input*.
    pub start: usize,
    /// Characters removed.
    pub len: usize,
    /// Stable placeholder number, if the value was tabled.
    pub placeholder: Option<usize>,
}

/// Result of [`redact`]: cleaned text plus counts-only report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedactionReport {
    pub text: String,
    pub redactions: Vec<Redaction>,
    /// Per-kind counts, kind-name sorted.
    pub by_kind: Vec<(&'static str, usize)>,
    pub input_chars: usize,
    /// Input past [`MAX_REDACT_CHARS`] was not processed.
    pub truncated: bool,
    /// Control/bidi characters stripped from the output.
    pub stripped_controls: usize,
}

impl RedactionReport {
    pub fn total(&self) -> usize {
        self.redactions.len()
    }
    pub fn count(&self, kind: SecretKind) -> usize {
        self.by_kind
            .iter()
            .find(|(name, _)| *name == kind.name())
            .map(|(_, n)| *n)
            .unwrap_or(0)
    }
}

const SECRET_KEYWORDS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "api-key",
    "access_key",
    "private_key",
    "auth_key",
    "client_secret",
    "credential",
    "session_key",
    "encryption_key",
    "signing_key",
    "passphrase",
    "passcode",
    "cookie",
    "database_url",
    // No-underscore spellings and signed-URL names (proof
    // 17): `PrivateKey=`/`AccountKey=` contain neither a
    // keyword above nor an `_key` suffix, and a signature
    // query parameter is a bearer credential.
    "privatekey",
    "accountkey",
    "signature",
];

fn is_secret_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if SECRET_KEYWORDS.iter().any(|k| lower.contains(k))
        || lower.ends_with("_key")
        || lower == "key"
    {
        return true;
    }
    // Short names match as whole segments only, so
    // `auth=`/`session=`/`dsn=` redact but `author=` and
    // `session_count=`-style neighbours are judged by
    // their other segments (proof 14).
    lower.split(['_', '-', '.']).any(|segment| {
        matches!(
            segment,
            "auth"
                | "authorization"
                | "bearer"
                | "session"
                | "dsn"
                | "passwd"
                | "pwd"
                | "pass"
                | "sig"
                | "key"
        )
    })
}

/// A candidate span found by a detector: char range + kind.
#[derive(Clone, Copy, Debug)]
struct Candidate {
    start: usize,
    end: usize,
    kind: SecretKind,
}

/// Redact secrets from `input`. See module docs.
pub fn redact(input: &str) -> RedactionReport {
    // Bound the allocation *before* collecting: taking
    // MAX+1 chars both caps memory and detects truncation.
    // (Collecting first made the cap meaningless for a huge
    // input.) Text past the cap is not emitted at all, so a
    // secret straddling the boundary cannot leak its tail.
    let mut all: Vec<char> = input.chars().take(MAX_REDACT_CHARS + 1).collect();
    let truncated = all.len() > MAX_REDACT_CHARS;
    all.truncate(MAX_REDACT_CHARS);
    let chars = &all[..];
    let mut candidates = Vec::new();
    detect_pem(chars, &mut candidates);
    detect_prefixed_tokens(chars, &mut candidates);
    detect_jwt(chars, &mut candidates);
    detect_authorization(chars, &mut candidates);
    detect_url_passwords(chars, &mut candidates);
    detect_assignments_and_flags(chars, &mut candidates);
    let spans = resolve_overlaps(candidates);

    let mut table: BTreeMap<String, usize> = BTreeMap::new();
    let mut out = String::new();
    let mut redactions = Vec::new();
    let mut by_kind: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut stripped_controls = 0usize;
    let mut cursor = 0usize;
    for span in &spans {
        push_clean(&mut out, &chars[cursor..span.start], &mut stripped_controls);
        // Overlong secrets are redacted whole but not tabled:
        // no numbered placeholder, no huge retained copy.
        let placeholder = if span.end - span.start > MAX_SECRET_CHARS {
            None
        } else {
            let secret: String = chars[span.start..span.end].iter().collect();
            match table.get(&secret) {
                Some(&n) => Some(n),
                None if table.len() < MAX_DISTINCT_SECRETS => {
                    let n = table.len() + 1;
                    table.insert(secret, n);
                    Some(n)
                }
                None => None,
            }
        };
        match placeholder {
            Some(n) => out.push_str(&format!("[REDACTED:{}:{}]", span.kind.name(), n)),
            None => out.push_str(&format!("[REDACTED:{}]", span.kind.name())),
        }
        *by_kind.entry(span.kind.name()).or_insert(0) += 1;
        redactions.push(Redaction {
            kind: span.kind,
            start: span.start,
            len: span.end - span.start,
            placeholder,
        });
        cursor = span.end;
    }
    push_clean(&mut out, &chars[cursor..], &mut stripped_controls);
    RedactionReport {
        text: out,
        redactions,
        by_kind: by_kind.into_iter().collect(),
        input_chars: chars.len(),
        truncated,
        stripped_controls,
    }
}

fn push_clean(out: &mut String, chars: &[char], stripped: &mut usize) {
    for &c in chars {
        if (c.is_control() && c != '\n' && c != '\t') || crate::proof3::is_spoof_format(c) {
            *stripped = stripped.saturating_add(1);
        } else {
            out.push(c);
        }
    }
}

/// Earliest start wins; ties go to the longest span; spans that
/// overlap an accepted span are dropped.
fn resolve_overlaps(mut candidates: Vec<Candidate>) -> Vec<Candidate> {
    // No upper span bound: dropping an overlong candidate
    // would emit the whole secret in clear. Spans are bounded
    // by the input cap instead.
    candidates.retain(|c| c.end > c.start);
    candidates.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));
    let mut accepted: Vec<Candidate> = Vec::new();
    for cand in candidates {
        if accepted.last().is_some_and(|last| cand.start < last.end) {
            continue;
        }
        accepted.push(cand);
    }
    accepted
}

fn starts_with_at(chars: &[char], at: usize, needle: &str) -> bool {
    let mut rest = chars[at.min(chars.len())..].iter();
    needle.chars().all(|n| rest.next() == Some(&n))
}

fn starts_with_ci_at(chars: &[char], at: usize, needle: &str) -> bool {
    let mut rest = chars[at.min(chars.len())..].iter();
    needle
        .chars()
        .all(|n| rest.next().is_some_and(|a| a.eq_ignore_ascii_case(&n)))
}

fn word_boundary_before(chars: &[char], at: usize) -> bool {
    at == 0 || !(chars[at - 1].is_alphanumeric() || chars[at - 1] == '_')
}

/// PEM blocks: `-----BEGIN … PRIVATE KEY-----` through the
/// matching END line, however far away it is, or to the end
/// of input when there is no END line. Never capped mid-block:
/// a cap emits the key's tail in clear.
fn detect_pem(chars: &[char], out: &mut Vec<Candidate>) {
    let mut i = 0;
    while i < chars.len() {
        if starts_with_at(chars, i, "-----BEGIN ") {
            // Header must mention PRIVATE KEY before the dashes.
            let header_end = (i + 11..chars.len().min(i + 64))
                .find(|&j| starts_with_at(chars, j, "-----"))
                .filter(|&j| j > i + 11);
            if let Some(he) = header_end {
                let header: String = chars[i..he].iter().collect();
                if header.contains("PRIVATE KEY") {
                    let mut end = chars.len();
                    let mut j = he;
                    while j < chars.len() {
                        if starts_with_at(chars, j, "-----END ") {
                            // Consume through the closing dashes.
                            let mut k = j + 9;
                            while k < chars.len() && chars[k] != '\n' && k - j < 64 {
                                k += 1;
                            }
                            end = k;
                            break;
                        }
                        j += 1;
                    }
                    out.push(Candidate {
                        start: i,
                        end,
                        kind: SecretKind::PrivateKey,
                    });
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | '+' | '=' | '~')
}

/// End of the token-char run starting at `at`. Deliberately
/// unbounded (input length is the bound): stopping mid-token
/// emits the token's tail in clear.
fn take_token(chars: &[char], mut at: usize) -> usize {
    while at < chars.len() && is_token_char(chars[at]) {
        at += 1;
    }
    at
}

/// Fixed-prefix token shapes (AWS, GitHub, GitLab, Slack).
fn detect_prefixed_tokens(chars: &[char], out: &mut Vec<Candidate>) {
    const PREFIXES: &[(&str, SecretKind, usize)] = &[
        // (prefix, kind, min total). No max total: the span
        // runs to the token's real terminator, however long.
        ("AKIA", SecretKind::AwsAccessKey, 20),
        ("ASIA", SecretKind::AwsAccessKey, 20),
        ("ABIA", SecretKind::AwsAccessKey, 20),
        ("ACCA", SecretKind::AwsAccessKey, 20),
        ("ghp_", SecretKind::GithubToken, 30),
        ("gho_", SecretKind::GithubToken, 30),
        ("ghu_", SecretKind::GithubToken, 30),
        ("ghs_", SecretKind::GithubToken, 30),
        ("ghr_", SecretKind::GithubToken, 30),
        ("github_pat_", SecretKind::GithubToken, 30),
        ("glpat-", SecretKind::GitlabToken, 20),
        ("xoxb-", SecretKind::SlackToken, 20),
        ("xoxp-", SecretKind::SlackToken, 20),
        ("xoxa-", SecretKind::SlackToken, 20),
        ("xoxr-", SecretKind::SlackToken, 20),
        ("xoxs-", SecretKind::SlackToken, 20),
        // Modern provider prefixes env_model already knew
        // (proof24): bare values leaked verbatim without an
        // assignment keyword nearby.
        ("sk_live_", SecretKind::PrefixedToken, 24),
        ("rk_live_", SecretKind::PrefixedToken, 24),
        ("sk-", SecretKind::PrefixedToken, 24),
        ("hf_", SecretKind::PrefixedToken, 24),
        ("npm_", SecretKind::PrefixedToken, 24),
        ("pypi-", SecretKind::PrefixedToken, 24),
        ("dop_v1_", SecretKind::PrefixedToken, 24),
        ("shpat_", SecretKind::PrefixedToken, 24),
        ("AIza", SecretKind::PrefixedToken, 30),
    ];
    let mut i = 0;
    while i < chars.len() {
        if word_boundary_before(chars, i) {
            for (prefix, kind, min) in PREFIXES {
                if starts_with_at(chars, i, prefix) {
                    let end = take_token(chars, i);
                    // AWS ids are 20 uppercase/digits; a longer
                    // run starting with one is redacted whole
                    // rather than leaking its tail, so only the
                    // first 20 chars need the id shape.
                    let shape_ok = if *kind == SecretKind::AwsAccessKey {
                        end - i >= 20
                            && chars[i..i + 20]
                                .iter()
                                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
                    } else {
                        end - i >= *min
                    };
                    if shape_ok {
                        out.push(Candidate {
                            start: i,
                            end,
                            kind: *kind,
                        });
                        i = end;
                    }
                    break;
                }
            }
        }
        i += 1;
    }
}

/// JWTs: `eyJ…​.…​.…` three base64url segments, first decoding
/// (by prefix convention) to a JSON header.
fn detect_jwt(chars: &[char], out: &mut Vec<Candidate>) {
    let mut i = 0;
    while i + 3 < chars.len() {
        if word_boundary_before(chars, i) && starts_with_at(chars, i, "eyJ") {
            let mut end = i;
            let mut dots = 0usize;
            // No length cap and no stop at the third dot: an
            // overlong or extra-segment token is consumed to
            // its real terminator so no tail leaks.
            while end < chars.len() {
                let c = chars[end];
                if c == '.' {
                    dots += 1;
                } else if !(c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                    break;
                }
                end += 1;
            }
            // Trim a trailing dot that was not part of the token.
            while end > i && chars[end - 1] == '.' {
                end -= 1;
                dots = dots.saturating_sub(1);
            }
            if dots >= 2 && end - i >= 30 {
                out.push(Candidate {
                    start: i,
                    end,
                    kind: SecretKind::Jwt,
                });
                i = end;
                continue;
            }
        }
        i += 1;
    }
}

/// `Authorization: Bearer <v>` / `Basic <v>`, bare
/// `Bearer <v>` (common in curl -v output), and whole
/// credential headers. Proof 17: a cookie header's later
/// pairs, a non-Bearer/Basic scheme (`Token <v>`), a tab or
/// doubled space after the scheme, and a quoted bearer
/// value all leaked, so header values redact to end of
/// line and scheme whitespace/quotes are flexible.
fn detect_authorization(chars: &[char], out: &mut Vec<Candidate>) {
    let mut i = 0;
    while i < chars.len() {
        if word_boundary_before(chars, i) {
            for header in [
                "authorization",
                "proxy-authorization",
                "cookie",
                "set-cookie",
            ] {
                if starts_with_ci_at(chars, i, header) {
                    let mut j = i + header.len();
                    while j < chars.len() && (chars[j] == ' ' || chars[j] == '\t') {
                        j += 1;
                    }
                    if j < chars.len() && chars[j] == ':' {
                        j += 1;
                        while j < chars.len() && (chars[j] == ' ' || chars[j] == '\t') {
                            j += 1;
                        }
                        let mut end = j;
                        while end < chars.len() && chars[end] != '\n' && chars[end] != '\r' {
                            end += 1;
                        }
                        if end - j >= MIN_SECRET_CHARS {
                            out.push(Candidate {
                                start: j,
                                end,
                                kind: SecretKind::Authorization,
                            });
                            i = end;
                        }
                    }
                    break;
                }
            }
            for scheme in ["Bearer", "Basic"] {
                if starts_with_ci_at(chars, i, scheme) {
                    let mut value_start = i + scheme.len();
                    let mut spaces = 0usize;
                    while value_start < chars.len()
                        && (chars[value_start] == ' ' || chars[value_start] == '\t')
                    {
                        value_start += 1;
                        spaces += 1;
                    }
                    if spaces > 0 {
                        if let Some((start, end)) = value_span_quoted(chars, value_start) {
                            if end - start >= MIN_SECRET_CHARS {
                                out.push(Candidate {
                                    start,
                                    end,
                                    kind: SecretKind::Authorization,
                                });
                                i = end;
                            }
                        }
                    }
                    break;
                }
            }
        }
        i += 1;
    }
}

/// `scheme://user:password@host` — only the password span.
fn detect_url_passwords(chars: &[char], out: &mut Vec<Candidate>) {
    let mut i = 0;
    while i + 3 < chars.len() {
        if starts_with_at(chars, i, "://") {
            let authority_start = i + 3;
            let mut j = authority_start;
            let mut colon = None;
            let mut last_at = None;
            // No authority-length cap: giving up mid-password
            // would emit it in clear. The password runs to
            // the *last* '@' in the authority (proof 19: a
            // password containing '@' leaked its tail), and
            // a '/' inside the password does not end it when
            // a later '@' in the token confirms userinfo
            // (a numeric port segment is not a password).
            while j < chars.len() {
                match chars[j] {
                    '@' => last_at = Some(j),
                    ':' if colon.is_none() && last_at.is_none() => colon = Some(j),
                    '/' | '?' | '#' => {
                        if last_at.is_some() {
                            break;
                        }
                        match colon {
                            Some(c)
                                if c + 1 < j
                                    && !chars[c + 1..j].iter().all(|ch| ch.is_ascii_digit()) =>
                            {
                                // Possible slash-in-password:
                                // keep scanning the token for
                                // the userinfo '@'.
                            }
                            _ => {
                                colon = None;
                                break;
                            }
                        }
                    }
                    ' ' | '\n' | '\t' | '"' | '\'' | '<' | '>' => break,
                    _ => {}
                }
                j += 1;
            }
            if let (Some(colon), Some(at)) = (colon, last_at) {
                if at > colon + 1 {
                    out.push(Candidate {
                        start: colon + 1,
                        end: at,
                        kind: SecretKind::UrlPassword,
                    });
                }
            }
            i = j.max(i + 3);
        } else {
            i += 1;
        }
    }
}

/// `SECRET_NAME=value`, `secret_name: value` (JSON/YAML-ish),
/// `--password value`, `--token=value`, `-p<value>` is *not*
/// claimed (too ambiguous: `-p` is port/path in half the tools).
fn detect_assignments_and_flags(chars: &[char], out: &mut Vec<Candidate>) {
    let mut i = 0;
    while i < chars.len() {
        // Long flags.
        if starts_with_at(chars, i, "--") && word_boundary_before(chars, i) {
            let name_start = i + 2;
            let mut j = name_start;
            // Underscore flag names (--api_key) are one
            // name (proof 19: stopping at '_' judged "api").
            while j < chars.len()
                && (chars[j].is_ascii_alphanumeric() || chars[j] == '-' || chars[j] == '_')
            {
                j += 1;
            }
            let name: String = chars[name_start..j].iter().collect();
            if is_secret_name(&name) {
                let mut value_start = j;
                if value_start < chars.len() && chars[value_start] == '=' {
                    // --token= value: whitespace after '='
                    // is spelling, not an empty value.
                    value_start = skip_value_ws(chars, value_start + 1);
                } else {
                    value_start = skip_value_ws(chars, value_start);
                }
                if let Some((start, end)) = value_span_quoted(chars, value_start) {
                    out.push(Candidate {
                        start,
                        end,
                        kind: SecretKind::CliFlag,
                    });
                    i = end;
                    continue;
                }
            }
            i = j.max(i + 2);
            continue;
        }
        // NAME=value / name: value with a secret-y name.
        if (chars[i].is_ascii_alphabetic() || chars[i] == '_') && word_boundary_before(chars, i) {
            let mut j = i;
            while j < chars.len()
                && (chars[j].is_ascii_alphanumeric() || matches!(chars[j], '_' | '-' | '.'))
            {
                j += 1;
            }
            let name: String = chars[i..j].iter().collect();
            // JSON-quoted name: "api_key": value (single
            // quotes too, proof 19).
            let j = if j < chars.len() && (chars[j] == '"' || chars[j] == '\'') {
                // Whitespace between the closing quote and
                // the colon is valid JSON and leaked the
                // value whole (proof25).
                let mut k = j + 1;
                while k < chars.len()
                    && (chars[k] == ' ' || chars[k] == '\t' || chars[k] == '\n' || chars[k] == '\r')
                {
                    k += 1;
                }
                if k < chars.len() && chars[k] == ':' {
                    k
                } else {
                    j
                }
            } else {
                j
            };
            if is_secret_name(&name) && j < chars.len() {
                // `NAME = value`, `NAME= value` and compact
                // `name:value` leaked whole (proof 17): the
                // name is already judged secret-y, so
                // whitespace around the separator and a
                // colon with no following space still count.
                let mut sep = j;
                while sep < chars.len() && (chars[sep] == ' ' || chars[sep] == '\t') {
                    sep += 1;
                }
                // XML element form <password>value</...>
                // (proof24): '>' after a secret-y tag name
                // introduces the value, which runs to '<'.
                if i > 0 && chars[i - 1] == '<' && sep < chars.len() && chars[sep] == '>' {
                    let start = sep + 1;
                    let mut end = start;
                    while end < chars.len() && chars[end] != '<' {
                        end += 1;
                    }
                    if end - start >= MIN_SECRET_CHARS {
                        out.push(Candidate {
                            start,
                            end,
                            kind: SecretKind::KeywordValue,
                        });
                        i = end;
                        continue;
                    }
                }
                let mut value_start = None;
                if sep < chars.len() && (chars[sep] == '=' || chars[sep] == ':') {
                    let k = skip_value_ws(chars, sep + 1);
                    if k < chars.len() {
                        value_start = Some(k);
                    }
                }
                if let Some(vs) = value_start {
                    if let Some((start, end)) = value_span_quoted(chars, vs) {
                        out.push(Candidate {
                            start,
                            end,
                            kind: if name.chars().all(|c| !c.is_ascii_lowercase()) {
                                SecretKind::EnvAssignment
                            } else {
                                SecretKind::KeywordValue
                            },
                        });
                        i = end;
                        continue;
                    }
                }
            }
            i = j.max(i + 1);
            continue;
        }
        i += 1;
    }
}

/// Whitespace between a secret name/flag and its value,
/// including one newline + indentation (YAML block form,
/// flag value on the next line; proof 19).
fn skip_value_ws(chars: &[char], mut at: usize) -> usize {
    while at < chars.len() && (chars[at] == ' ' || chars[at] == '\t' || chars[at] == '\r') {
        at += 1;
    }
    if at < chars.len() && chars[at] == '\n' {
        at += 1;
        while at < chars.len() && (chars[at] == ' ' || chars[at] == '\t') {
            at += 1;
        }
    }
    at
}

/// Value span honouring quotes: `"correct horse battery"`
/// is one value, spaces included (proof round 11: the
/// unquoted span stopped at the first space, leaking the
/// rest of a quoted secret). Returns the span *inside*
/// the quotes so the quotes themselves survive. An
/// unterminated quote runs to end of input — over-redact
/// rather than leak.
fn value_span_quoted(chars: &[char], at: usize) -> Option<(usize, usize)> {
    // JSON array value: {"api_key": ["..."]} — the secret
    // is the quoted element, not the bracket (proof23).
    if at < chars.len() && chars[at] == '[' {
        // Every quoted element, not just the first
        // (proof24): the span runs first-element-start to
        // last-element-end so later elements cannot leak.
        let mut i = at + 1;
        let mut span: Option<(usize, usize)> = None;
        while i < chars.len() && chars[i] != ']' {
            if chars[i] == '"' || chars[i] == '\'' {
                match value_span_quoted(chars, i) {
                    Some((start, end)) => {
                        span = Some(match span {
                            None => (start, end),
                            Some((first, _)) => (first, end),
                        });
                        i = end + 1;
                        continue;
                    }
                    None => {
                        let quote = chars[i];
                        i += 1;
                        while i < chars.len() && chars[i] != quote && chars[i] != ']' {
                            i += 1;
                        }
                        i += 1;
                        continue;
                    }
                }
            }
            if !chars[i].is_whitespace() && chars[i] != ',' {
                break;
            }
            i += 1;
        }
        return span;
    }
    if at < chars.len() && (chars[at] == '"' || chars[at] == '\'') {
        let quote = chars[at];
        let start = at + 1;
        let mut end = start;
        // A quoted value is one value across newlines
        // (proof 19: stopping at '\n' leaked line two).
        while end < chars.len() && chars[end] != quote {
            // Backslash escapes the next char inside double
            // quotes; it does not end the value.
            if quote == '"' && chars[end] == '\\' && end + 1 < chars.len() {
                end += 1;
            }
            end += 1;
        }
        if end - start < MIN_SECRET_CHARS {
            return None;
        }
        let lower: String = chars[start..end]
            .iter()
            .collect::<String>()
            .to_ascii_lowercase();
        if matches!(
            lower.trim(),
            "null" | "true" | "false" | "none" | "undefined" | "changeme" | "example"
        ) || starts_with_at(chars, start, "[REDACTED")
            || starts_with_at(chars, start, "${")
        {
            return None;
        }
        Some((start, end))
    } else {
        value_span(chars, at).map(|end| (at, end))
    }
}

/// Span of a value starting at `at`: up to whitespace/quote/
/// delimiter, at least [`MIN_SECRET_CHARS`], not a placeholder
/// or obvious non-secret (`null`, `true`, `${VAR}`, `***`).
fn value_span(chars: &[char], at: usize) -> Option<usize> {
    if at >= chars.len() {
        return None;
    }
    // Variable references and masks are not secrets.
    if starts_with_at(chars, at, "${") || starts_with_at(chars, at, "$(") {
        return None;
    }
    // No length cap: stopping mid-value emits its tail.
    let mut end = at;
    while end < chars.len() {
        let c = chars[end];
        // ',' and ';' are value characters, not terminators:
        // stopping there emitted the tail in clear (proof
        // 14). Over-redacting a trailing delimiter is the
        // safe direction.
        if c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '}' | '<' | '>') {
            break;
        }
        end += 1;
    }
    if end - at < MIN_SECRET_CHARS {
        return None;
    }
    // Non-secret checks without collecting a possibly huge
    // value: the placeholder words are short, masks and the
    // already-redacted marker check in place.
    let short_lower: Option<String> = (end - at <= 16).then(|| {
        chars[at..end]
            .iter()
            .collect::<String>()
            .to_ascii_lowercase()
    });
    if short_lower.as_deref().is_some_and(|lower| {
        matches!(
            lower,
            "null" | "true" | "false" | "none" | "undefined" | "changeme" | "example"
        )
    }) || chars[at..end]
        .iter()
        .all(|&c| c == '*' || c == 'x' || c == '•')
        || starts_with_at(chars, at, "[REDACTED")
    {
        return None;
    }
    Some(end)
}

/// Counts-only summary, safe for agent/audit surfaces.
pub fn summary(report: &RedactionReport) -> String {
    if report.total() == 0 {
        return format!(
            "redaction: no secrets matched in {} char(s) (pattern-based; \
             bare secrets without shape or keyword context are not detectable)",
            report.input_chars
        );
    }
    // Forged by_kind labels sanitised/bounded and the
    // list capped (proof16 supplement).
    let kinds: Vec<String> = report
        .by_kind
        .iter()
        .take(16)
        .map(|(name, n)| format!("{}×{n}", crate::host_osc::sanitize_host_text(name, 32)))
        .collect();
    format!(
        "redaction: {} secret(s) removed from {} char(s) [{}], {} control(s) stripped{}",
        report.total(),
        report.input_chars,
        kinds.join(", "),
        report.stripped_controls,
        if report.truncated {
            ", input truncated"
        } else {
            ""
        },
    )
}

/// Scan only: counts without building redacted text (for a
/// pre-share warning badge).
pub fn scan_counts(input: &str) -> Vec<(&'static str, usize)> {
    redact(input).by_kind
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixed_tokens_and_stable_placeholders() {
        let input = "key AKIAIOSFODNN7EXAMPLE and again AKIAIOSFODNN7EXAMPLE \
                     gh ghp_1234567890abcdefghijklmnopqrstuvwx";
        let report = redact(input);
        assert_eq!(report.count(SecretKind::AwsAccessKey), 2);
        assert_eq!(report.count(SecretKind::GithubToken), 1);
        assert!(!report.text.contains("AKIA"));
        assert!(!report.text.contains("ghp_"));
        // Same value, same placeholder.
        assert_eq!(
            report.text.matches("[REDACTED:aws-access-key:1]").count(),
            2
        );
    }

    #[test]
    fn pem_block_removed_wholesale() {
        let input = "before\n-----BEGIN RSA PRIVATE KEY-----\nMIIabc\ndef\n\
                     -----END RSA PRIVATE KEY-----\nafter";
        let report = redact(input);
        assert_eq!(report.count(SecretKind::PrivateKey), 1);
        assert!(report.text.starts_with("before\n[REDACTED:private-key:1]"));
        assert!(report.text.ends_with("\nafter"));
        assert!(!report.text.contains("MIIabc"));
        // A certificate is not a private key.
        let cert = redact("-----BEGIN CERTIFICATE-----\nMIIabc\n-----END CERTIFICATE-----");
        assert_eq!(cert.total(), 0);
    }

    #[test]
    fn jwt_bearer_and_url_password() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart";
        let input = format!(
            "Authorization: Bearer abcdefgh12345678\njwt {jwt}\n\
             clone https://user:hunter2pass@git.example/repo.git done"
        );
        let report = redact(&input);
        assert_eq!(report.count(SecretKind::Authorization), 1);
        assert_eq!(report.count(SecretKind::Jwt), 1);
        assert_eq!(report.count(SecretKind::UrlPassword), 1);
        assert!(report.text.contains("https://user:[REDACTED:url-password:"));
        assert!(report.text.contains("@git.example/repo.git"));
        assert!(!report.text.contains("hunter2pass"));
        assert!(!report.text.contains(jwt));
    }

    #[test]
    fn assignments_flags_and_non_secrets() {
        let input = "export API_KEY=supersecretvalue\n\
                     password: correcthorsebattery\n\
                     run --token=flagsecretvalue --port 8080\n\
                     TOKEN=${TOKEN} OTHER=null MONKEY=banana\n\
                     normal output line";
        let report = redact(input);
        assert!(report.text.contains("API_KEY=[REDACTED:env-assignment:"));
        assert!(report.text.contains("password: [REDACTED:keyword-value:"));
        assert!(report.text.contains("--token=[REDACTED:cli-flag:"));
        assert!(report.text.contains("--port 8080"));
        assert!(report.text.contains("TOKEN=${TOKEN}"));
        assert!(report.text.contains("MONKEY=banana"));
        assert!(!report.text.contains("supersecretvalue"));
        assert!(!report.text.contains("flagsecretvalue"));
    }

    #[test]
    fn hashes_and_plain_text_pass_through() {
        // Bare hashes are usually the point of the output.
        let input = "commit 9fceb02d0ae598e95dc970b74767f19372ccf5ee\nbuild ok";
        let report = redact(input);
        assert_eq!(report.total(), 0);
        assert_eq!(report.text, input);
    }

    #[test]
    fn controls_and_bidi_stripped() {
        let report = redact("a\u{1b}[31mred\u{202e}b");
        assert!(!report.text.contains('\u{1b}'));
        assert!(!report.text.contains('\u{202e}'));
        assert!(report.stripped_controls >= 2);
    }

    #[test]
    fn overlaps_resolve_earliest_longest() {
        // Bearer value that is also a GitHub token: one span.
        let report = redact("Bearer ghp_1234567890abcdefghijklmnopqrstuvwx");
        assert_eq!(report.total(), 1);
        assert!(!report.text.contains("ghp_"));
    }

    #[test]
    fn summary_never_contains_secret() {
        let report = redact("API_KEY=supersecretvalue AKIAIOSFODNN7EXAMPLE");
        let text = summary(&report);
        assert!(!text.contains("supersecretvalue"));
        assert!(!text.contains("AKIA"));
        assert!(text.contains("2 secret(s)"));
    }

    #[test]
    fn hostile_input_bounded_and_linear_enough() {
        let mut input = String::new();
        for _ in 0..20_000 {
            input.push_str("password=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ");
        }
        let report = redact(&input);
        assert_eq!(report.total(), 20_000);
        // Distinct-secret table capped; placeholders still emitted.
        assert!(report.text.contains("[REDACTED:keyword-value:1]"));
        let huge = "x".repeat(MAX_REDACT_CHARS + 10);
        assert!(redact(&huge).truncated);
    }

    #[test]
    fn overlong_secrets_never_leak_tails() {
        // Regression (Glint review): span caps emitted the
        // remainder of overlong secrets in clear. Every shape
        // must now redact to its real terminator.
        let tail = "TAILMARKERSECRET";
        // PEM block far past the old 8192 cap, with END line.
        let pem = format!(
            "before\n-----BEGIN RSA PRIVATE KEY-----\n{}\n{tail}\n-----END RSA PRIVATE KEY-----\nafter",
            "A".repeat(20_000)
        );
        let report = redact(&pem);
        assert_eq!(report.count(SecretKind::PrivateKey), 1);
        assert!(!report.text.contains(tail), "PEM tail leaked");
        assert!(!report.text.contains("AAAA"), "PEM body leaked");
        assert!(report.text.ends_with("\nafter"));
        // PEM with no END line: redacted to end of input.
        let pem_open = format!("-----BEGIN PRIVATE KEY-----\n{}{tail}", "B".repeat(20_000));
        let report = redact(&pem_open);
        assert!(!report.text.contains(tail), "open PEM tail leaked");
        assert!(!report.text.contains("BBBB"));
        // Overlong JWT (past the old 4096 cap).
        let jwt = format!(
            "eyJ{}.{}.sig{tail} done",
            "a".repeat(6_000),
            "b".repeat(6_000)
        );
        let report = redact(&jwt);
        assert_eq!(report.count(SecretKind::Jwt), 1);
        assert!(!report.text.contains(tail), "JWT tail leaked");
        assert!(report.text.ends_with(" done"));
        // Overlong Bearer value.
        let bearer = format!("Bearer {}{tail} done", "x".repeat(10_000));
        let report = redact(&bearer);
        assert!(!report.text.contains(tail), "Bearer tail leaked");
        assert!(report.text.ends_with(" done"));
        // Overlong prefixed token (past the old 255 cap).
        let token = format!("ghp_{}{tail} done", "a".repeat(1_000));
        let report = redact(&token);
        assert!(!report.text.contains(tail), "token tail leaked");
        assert!(report.text.ends_with(" done"));
        // AWS id with a longer run attached.
        let aws = format!("AKIAIOSFODNN7EXAMPLE{tail} done");
        let report = redact(&aws);
        assert!(!report.text.contains(tail), "AWS tail leaked");
        assert!(report.text.ends_with(" done"));
        // Overlong keyword value (past the old 8192 cap).
        let assignment = format!("API_KEY={}{tail} next", "v".repeat(10_000));
        let report = redact(&assignment);
        assert!(!report.text.contains(tail), "keyword tail leaked");
        assert!(report.text.ends_with(" next"));
        // Overlong URL password (past the old 512 scan cap).
        let url = format!(
            "https://user:{}{tail}@git.example/repo done",
            "p".repeat(2_000)
        );
        let report = redact(&url);
        assert!(!report.text.contains(tail), "URL password tail leaked");
        assert!(report.text.contains("@git.example/repo done"));
    }

    #[test]
    fn quoted_json_value() {
        let report = redact(r#"{"api_key": "jsonsecretvalue", "user": "sam"}"#);
        assert!(!report.text.contains("jsonsecretvalue"));
        assert!(report.text.contains(r#""user": "sam""#));
    }
}
