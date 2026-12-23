//! Host-owned security primitives shared by every facade: bounded
//! hostile-input validation, audit redaction, grant narrowing, a
//! single-use plan-bound confirmation state machine, and stateful
//! quota admission.
//!
//! Design rules:
//! - Nothing here trusts a caller-asserted boolean as approval.
//!   Approval is a state transition on a host-owned
//!   [`ConfirmationRecord`], bound to one session and one plan
//!   digest, expiring, and consumed exactly once.
//! - Every check fails closed: malformed ids, expired grants,
//!   exhausted quotas, mismatched digests, and oversized text are
//!   denials, never "best effort" passes.
//! - Text that reaches an audit sink or a human prompt is bounded
//!   and redacted first; truncation is always labelled so nobody
//!   mistakes a cut value for the whole value.
//!
//! This module deliberately contains no hash function: plan digests
//! are computed by the host with its audited hash implementation
//! over [`Plan::canonical_bytes`], and stored here as opaque bytes.

use crate::{AgentError, AgentPermissions, AuditEntry, PermissionLevel, Plan, SessionQuota};
use std::path::Path;

/// Bounds for agent-influenced text. Generous for real labels,
/// small enough that a hostile caller cannot grow host memory or
/// an audit file without limit through one field.
pub const MAX_ACTOR_BYTES: usize = 128;
pub const MAX_ACTION_ID_BYTES: usize = 256;
pub const MAX_AUDIT_DETAIL_BYTES: usize = 2_048;
pub const MAX_AUDIT_PATHS: usize = 64;
pub const MAX_AUDIT_PATH_BYTES: usize = 1_024;
pub const MAX_PLAN_PATHS: usize = 256;
pub const MAX_PLAN_PATH_BYTES: usize = 4_096;
pub const MAX_PLAN_TEXT_BYTES: usize = 8_192;
/// Largest text the redactor will scan; beyond this the value is
/// truncated (labelled) before scanning, never scanned unbounded.
pub const MAX_REDACT_SCAN_BYTES: usize = 65_536;

/// Confirmation token lifetime bounds, matching the host policy in
/// `crabby-agent` so facades cannot mint longer-lived approvals.
pub const MIN_CONFIRMATION_TTL_SECS: i64 = 5;
pub const MAX_CONFIRMATION_TTL_SECS: i64 = 600;

// ----------------------------------------------------------------
// Bounded text
// ----------------------------------------------------------------

/// Truncate `text` to at most `max_bytes` on a char boundary.
/// Returns the (possibly shortened) text and whether anything was
/// cut. When cut, a labelled marker with the exact original byte
/// count is appended *inside* the budget, so the result never
/// exceeds `max_bytes` and truncation is idempotent: re-truncating
/// a stored audit line (hash-chain re-serialization) is a no-op
/// instead of stacking a second marker with a different total.
pub fn truncate_labelled(text: &str, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text.to_string(), false);
    }
    let marker = format!("... [TRUNCATED: {} bytes total]", text.len());
    if marker.len() >= max_bytes {
        // Budget too small for prefix + marker: emit as much of
        // the marker as fits (still labelled, still idempotent).
        let mut cut = max_bytes;
        while cut > 0 && !marker.is_char_boundary(cut) {
            cut -= 1;
        }
        return (marker[..cut].to_string(), true);
    }
    let mut cut = max_bytes - marker.len();
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    (format!("{}{marker}", &text[..cut]), true)
}

/// Invisible format characters that can impersonate, hide, or
/// reorder text in a prompt, audit row, or actor label: soft
/// hyphen, grapheme joiner, Arabic letter mark, Hangul/Khmer
/// fillers, Mongolian variation selectors, zero-width and bidi
/// controls, line/paragraph separators, word joiners and
/// invisible operators, variation selectors, braille blank
/// (renders as a space), Hangul filler, BOM, halfwidth filler,
/// interlinear annotation anchors, object replacement, shorthand
/// format controls, musical notation format controls, and the
/// tag/variation-selector supplement planes. This is the one
/// canonical list: prompt escaping, actor validation, CLI
/// parsing, and audit rendering all consult it, because the
/// hand-copied lists they used before had drifted apart and
/// each surface let a different subset through raw.
pub fn is_invisible_format_char(c: char) -> bool {
    // Noncharacters (every plane's *FFFE/*FFFF) and the
    // unassigned specials render as nothing/replacement and
    // must not ride raw into prompts or audit rows either.
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(
        c,
        '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{fdd0}'..='\u{fdef}'
            | '\u{fff0}'..='\u{fff8}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{fffc}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e007f}'
            | '\u{e0100}'..='\u{e01ef}'
        )
}

/// Validate agent-influenced text: bounded, no control characters
/// (including DEL and the line/paragraph separators that forge
/// extra prompt or log lines). Returns the text unchanged on
/// success so callers can use it inline.
pub fn validate_bounded_text<'a>(
    field: &str,
    text: &'a str,
    max_bytes: usize,
) -> Result<&'a str, AgentError> {
    if text.len() > max_bytes {
        return Err(AgentError::LimitExceeded {
            reason: format!("{field} exceeds {max_bytes} bytes"),
        });
    }
    if text.chars().any(|c| {
        c.is_control()
            || is_invisible_format_char(c)
            // Unicode spaces impersonate the ASCII space in a
            // prompt/audit row (the host display list escapes
            // them); bounded text must not vouch for them raw.
            || (c.is_whitespace() && c != ' ')
    }) {
        return Err(AgentError::InvalidInput {
            reason: format!("{field} contains control characters"),
        });
    }
    Ok(text)
}

/// Validate an actor/session label: non-empty, bounded, printable,
/// no whitespace padding that could visually impersonate another
/// actor in a prompt or audit row.
pub fn validate_actor_id(actor: &str) -> Result<&str, AgentError> {
    let actor = validate_bounded_text("actor", actor, MAX_ACTOR_BYTES)?;
    if actor.is_empty()
        || actor.trim() != actor
        || actor.contains("  ")
        || actor.chars().any(|c| c.is_whitespace() && c != ' ')
    {
        return Err(AgentError::InvalidInput {
            reason: "actor must be non-empty without surrounding whitespace".into(),
        });
    }
    Ok(actor)
}

/// Validate a dotted action id (`files.copy`): lowercase ASCII
/// segments of `[a-z0-9_-]` joined by single dots. Wildcards are
/// grant syntax, never action ids, and are rejected here so a
/// caller cannot smuggle a grant pattern in as an action name.
pub fn validate_action_id(action: &str) -> Result<&str, AgentError> {
    if action.is_empty() || action.len() > MAX_ACTION_ID_BYTES {
        return Err(AgentError::InvalidInput {
            reason: "action id empty or too long".into(),
        });
    }
    let valid = action.split('.').all(|segment| {
        // Segments start and end alphanumeric: `-files.copy`,
        // `files._copy`, `files.copy-` are flag/option-shaped
        // spellings, never catalog ids.
        !segment.is_empty()
            && segment
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
            && segment
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && segment
                .bytes()
                .last()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    });
    if !valid {
        return Err(AgentError::InvalidInput {
            reason: format!("malformed action id: {}", truncate_labelled(action, 64).0),
        });
    }
    Ok(action)
}

/// Validate a grant pattern: `*`, `readonly`, an exact action id,
/// or `app.*`. Anything else (partial wildcards like `files.c*`,
/// empty segments, uppercase, whitespace) is rejected so a grant
/// can never silently mean more than the operator typed.
pub fn validate_grant_pattern(pattern: &str) -> Result<&str, AgentError> {
    match pattern {
        "*" | "readonly" => return Ok(pattern),
        _ => {}
    }
    if let Some(app) = pattern.strip_suffix(".*") {
        // Single-segment app wildcard only.
        if !app.contains('.') {
            validate_action_id(app)?;
            return Ok(pattern);
        }
        return Err(AgentError::InvalidInput {
            reason: format!(
                "grant wildcard must be app.*: {}",
                truncate_labelled(pattern, 64).0
            ),
        });
    }
    validate_action_id(pattern)
}

/// Does `pattern` grant `action_id`? Assumes a validated pattern;
/// unvalidated patterns simply match nothing beyond exact text.
/// `readonly` is a host-level class, not an action match, and
/// returns false here.
pub fn grant_pattern_matches(pattern: &str, action_id: &str) -> bool {
    // A malformed action id matches nothing, wildcard or not:
    // `files.*` must not authorize `files.***` or `files. copy`.
    if validate_action_id(action_id).is_err() || validate_grant_pattern(pattern).is_err() {
        return false;
    }
    if pattern == "readonly" {
        return false;
    }
    if pattern == "*" {
        return true;
    }
    if let Some(app) = pattern.strip_suffix(".*") {
        return action_id
            .strip_prefix(app)
            .is_some_and(|rest| rest.starts_with('.') && rest.len() > 1);
    }
    pattern == action_id
}

// ----------------------------------------------------------------
// Redaction
// ----------------------------------------------------------------

const REDACTED: &str = "[REDACTED]";

/// Keys whose `key=value` / `key: value` values are always secret,
/// matched case-insensitively as whole key tokens.
const SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "passphrase",
    "passcode",
    "seed_phrase",
    "mnemonic",
    "ssh_key",
    "signing_key",
    "encryption_key",
    "passwords",
    "secrets",
    "tokens",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "api-key",
    "auth",
    "authorization",
    "credential",
    "credentials",
    "private_key",
    "client_secret",
    "session",
    "cookie",
    "otp",
    "pin",
    "pass",
    "privatekey",
    "accesskey",
    "secretkey",
    "clientsecret",
    "accesstoken",
    "refreshtoken",
    "authtoken",
    "sessionid",
    "sessionkey",
    "masterkey",
    "dsn",
    "connectionstring",
];

/// Well-known credential prefixes; the whole token is redacted.
const SECRET_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "sk-",
    "sk_live_",
    "rk_live_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "AKIA",
    "ASIA",
    "AIza",
    "glpat-",
    "npm_",
    "pypi-",
    "dop_v1_",
    "shpat_",
    "hf_",
    "AGE-SECRET-KEY-",
    "ya29.",
    "whsec_",
    "sq0atp-",
    "r8_",
    "doo_v1_",
    "xoxe-",
    "xoxe.xoxp-",
];

fn is_token_char(c: char) -> bool {
    // `=` is deliberately excluded: it is the key/value separator
    // the redactor keys on (`password=...` must split there).
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | '+' | '~')
}

/// Fullwidth spellings (U+FF01..=U+FF5E) render as their ASCII
/// counterparts and some tools fold them; sensitive-name
/// detection already judges the folded spelling, and redaction
/// keys must not leak under the same disguise.
pub(crate) fn fold_fullwidth(c: char) -> char {
    if ('\u{ff01}'..='\u{ff5e}').contains(&c) {
        char::from_u32(c as u32 - 0xfee0).unwrap_or(c)
    } else {
        c
    }
}

/// Combining marks decorate the preceding letter without
/// changing the key or file name a human reads: judge the
/// spelling with them stripped, like invisible format chars.
pub(crate) fn is_combining_mark(c: char) -> bool {
    // Generic combining blocks plus the script-specific marks
    // (Hebrew points, Arabic vowel signs, Indic/Thai/Tibetan
    // vowel and tone marks, ...): a mark from any script
    // decorates the key/name letter without changing what a
    // human reads, so every script's marks are stripped before
    // judging, not only the Latin/Greek/Cyrillic ones.
    matches!(
        c,
        '\u{0300}'..='\u{036f}'
            | '\u{0483}'..='\u{0489}'
            | '\u{0591}'..='\u{05bd}'
            | '\u{05bf}'
            | '\u{05c1}'..='\u{05c2}'
            | '\u{05c4}'..='\u{05c7}'
            | '\u{0610}'..='\u{061a}'
            | '\u{064b}'..='\u{065f}'
            | '\u{0670}'
            | '\u{06d6}'..='\u{06dc}'
            | '\u{06df}'..='\u{06e4}'
            | '\u{06e7}'..='\u{06e8}'
            | '\u{06ea}'..='\u{06ed}'
            | '\u{0711}'
            | '\u{0730}'..='\u{074a}'
            | '\u{07a6}'..='\u{07b0}'
            | '\u{07eb}'..='\u{07f3}'
            | '\u{0816}'..='\u{0819}'
            | '\u{081b}'..='\u{0823}'
            | '\u{0825}'..='\u{0827}'
            | '\u{0829}'..='\u{082d}'
            | '\u{0859}'..='\u{085b}'
            | '\u{08d3}'..='\u{08e1}'
            | '\u{08e3}'..='\u{0902}'
            | '\u{093a}'
            | '\u{093c}'
            | '\u{0941}'..='\u{0948}'
            | '\u{094d}'
            | '\u{0951}'..='\u{0957}'
            | '\u{0962}'..='\u{0963}'
            | '\u{0981}'
            | '\u{09bc}'
            | '\u{09c1}'..='\u{09c4}'
            | '\u{09cd}'
            | '\u{09e2}'..='\u{09e3}'
            | '\u{0a01}'..='\u{0a02}'
            | '\u{0a3c}'
            | '\u{0a41}'..='\u{0a42}'
            | '\u{0a47}'..='\u{0a48}'
            | '\u{0a4b}'..='\u{0a4d}'
            | '\u{0a51}'
            | '\u{0a70}'..='\u{0a71}'
            | '\u{0a75}'
            | '\u{0a81}'..='\u{0a82}'
            | '\u{0abc}'
            | '\u{0ac1}'..='\u{0ac5}'
            | '\u{0ac7}'..='\u{0ac8}'
            | '\u{0acd}'
            | '\u{0ae2}'..='\u{0ae3}'
            | '\u{0b01}'
            | '\u{0b3c}'
            | '\u{0b3f}'
            | '\u{0b41}'..='\u{0b44}'
            | '\u{0b4d}'
            | '\u{0b56}'
            | '\u{0b62}'..='\u{0b63}'
            | '\u{0bc0}'
            | '\u{0bcd}'
            | '\u{0c3e}'..='\u{0c40}'
            | '\u{0c46}'..='\u{0c48}'
            | '\u{0c4a}'..='\u{0c4d}'
            | '\u{0c55}'..='\u{0c56}'
            | '\u{0c62}'..='\u{0c63}'
            | '\u{0c81}'
            | '\u{0cbc}'
            | '\u{0cbf}'
            | '\u{0cc6}'
            | '\u{0ccc}'..='\u{0ccd}'
            | '\u{0ce2}'..='\u{0ce3}'
            | '\u{0d01}'
            | '\u{0d41}'..='\u{0d44}'
            | '\u{0d4d}'
            | '\u{0d62}'..='\u{0d63}'
            | '\u{0e31}'
            | '\u{0e34}'..='\u{0e3a}'
            | '\u{0e47}'..='\u{0e4e}'
            | '\u{0eb1}'
            | '\u{0eb4}'..='\u{0eb9}'
            | '\u{0ebb}'..='\u{0ebc}'
            | '\u{0ec8}'..='\u{0ecd}'
            | '\u{0f18}'..='\u{0f19}'
            | '\u{0f35}'
            | '\u{0f37}'
            | '\u{0f39}'
            | '\u{0f71}'..='\u{0f7e}'
            | '\u{0f80}'..='\u{0f84}'
            | '\u{0f86}'..='\u{0f87}'
            | '\u{0f8d}'..='\u{0f97}'
            | '\u{0f99}'..='\u{0fbc}'
            | '\u{0fc6}'
            | '\u{102d}'..='\u{1030}'
            | '\u{1032}'..='\u{1037}'
            | '\u{1039}'..='\u{103a}'
            | '\u{103d}'..='\u{103e}'
            | '\u{1058}'..='\u{1059}'
            | '\u{105e}'..='\u{1060}'
            | '\u{1071}'..='\u{1074}'
            | '\u{1082}'
            | '\u{1085}'..='\u{1086}'
            | '\u{108d}'
            | '\u{109d}'
            | '\u{17b7}'..='\u{17bd}'
            | '\u{17c6}'
            | '\u{17c9}'..='\u{17d3}'
            | '\u{17dd}'
            | '\u{1885}'..='\u{1886}'
            | '\u{18a9}'
            | '\u{1ab0}'..='\u{1aff}'
            | '\u{1b00}'..='\u{1b03}'
            | '\u{1b34}'
            | '\u{1b36}'..='\u{1b3a}'
            | '\u{1b3c}'
            | '\u{1b42}'
            | '\u{1dc0}'..='\u{1dff}'
            | '\u{20d0}'..='\u{20ff}'
            | '\u{302e}'..='\u{302f}'
            | '\u{3099}'..='\u{309a}'
            | '\u{a66f}'..='\u{a672}'
            | '\u{a674}'..='\u{a67d}'
            | '\u{a69e}'..='\u{a69f}'
            | '\u{a6f0}'..='\u{a6f1}'
            | '\u{a802}'
            | '\u{a806}'
            | '\u{a80b}'
            | '\u{a825}'..='\u{a826}'
            | '\u{a8c4}'
            | '\u{a8e0}'..='\u{a8f1}'
            | '\u{a926}'..='\u{a92d}'
            | '\u{a947}'..='\u{a951}'
            | '\u{a980}'..='\u{a982}'
            | '\u{a9b3}'
            | '\u{a9b6}'..='\u{a9b9}'
            | '\u{a9bc}'
            | '\u{a9e5}'
            | '\u{aa29}'..='\u{aa2e}'
            | '\u{aa31}'..='\u{aa32}'
            | '\u{aa35}'..='\u{aa36}'
            | '\u{aa43}'
            | '\u{aa4c}'
            | '\u{aa7c}'
            | '\u{aab0}'
            | '\u{aab2}'..='\u{aab4}'
            | '\u{aab7}'..='\u{aab8}'
            | '\u{aabe}'..='\u{aabf}'
            | '\u{aac1}'
            | '\u{aaec}'..='\u{aaed}'
            | '\u{aaf6}'
            | '\u{abe5}'
            | '\u{abe8}'
            | '\u{abed}'
            | '\u{fb1e}'
            | '\u{fe20}'..='\u{fe2f}'
    )
}

/// Characters that may appear inside a redaction key token:
/// ASCII token chars, their fullwidth spellings (but not the
/// fullwidth separators, which fold to non-token chars),
/// invisible format chars, and combining marks.
fn is_key_token_char(c: char) -> bool {
    is_token_char(fold_fullwidth(c)) || is_invisible_format_char(c) || is_combining_mark(c)
}

/// Is this key naming a secret? Whole-token match, or any
/// `-`/`_`-separated segment (`my_password`, `aws_secret_access_key`,
/// `X-Api-Key` via its `api`+`key` segments is covered by the
/// explicit `api-key`/`api_key` entries). Conservative: a
/// `token_count=5` is redacted too, which is the safe direction
/// for an audit sink.
fn is_secret_key(key: &str) -> bool {
    // Compare segment sequences with `-`/`_` unified, so
    // multi-word keys match at segment boundaries anywhere in a
    // compound key: `x-api-key` contains `api-key`,
    // `my_client_secret_v2` contains `client_secret`.
    // Split camelCase too: accessToken/clientSecret/apiKeys
    // must not hide the secret word from segment matching.
    let mut normalized = String::with_capacity(key.len() + 4);
    let mut prev_lower = false;
    for c in key.chars() {
        if c.is_ascii_uppercase() && prev_lower {
            normalized.push('_');
        }
        prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        normalized.push(c.to_ascii_lowercase());
    }
    if !normalized.contains(['-', '_', '.']) {
        return SECRET_KEYS.contains(&normalized.as_str());
    }
    let segments: Vec<&str> = normalized.split(['-', '_', '.']).collect();
    SECRET_KEYS.iter().any(|secret| {
        if !secret.contains(['-', '_']) {
            return segments.contains(secret);
        }
        let secret_segments: Vec<&str> = secret.split(['-', '_']).collect();
        segments
            .windows(secret_segments.len())
            .any(|window| window == secret_segments.as_slice())
    })
}

/// Characters a secret *value* may contain. Broader than token
/// chars: `password=p@ss!word` must redact whole, not just `p`.
/// Stops at whitespace and structural delimiters so surrounding
/// prose/JSON survives.
fn is_secret_value_char(c: char) -> bool {
    // Unicode spaces are value characters, not separators:
    // `password=hunter\u{a0}2xyz` is one secret, and stopping
    // at the no-break space would leak its tail.
    (!c.is_whitespace() || is_unicode_space(c))
        && !c.is_control()
        && !matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '<' | '>')
}

/// Unicode space characters that impersonate the ASCII space
/// as a key/value separator (`password\u{a0}=...`).
fn is_unicode_space(c: char) -> bool {
    matches!(
        c,
        '\u{00a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}

/// Characters that may separate a secret key, its separator,
/// and its value in logged text.
fn is_sep_space(c: char) -> bool {
    matches!(c, ' ' | '\t') || is_unicode_space(c)
}

/// Consume one secret value at `chars[*i..]`, appending
/// `[REDACTED]` (preserving surrounding quotes) to `out`.
fn redact_value(chars: &[char], i: &mut usize, out: &mut String) {
    while *i < chars.len()
        && (matches!(chars[*i], ' ' | '\t' | '\n' | '\r') || is_unicode_space(chars[*i]))
    {
        out.push(chars[*i]);
        *i += 1;
    }
    if *i < chars.len() && (chars[*i] == '"' || chars[*i] == '\'') {
        let quote = chars[*i];
        out.push(quote);
        *i += 1;
        while *i < chars.len() && chars[*i] != quote {
            // Escaped quote inside a JSON string does not end it.
            if chars[*i] == '\\' && *i + 1 < chars.len() {
                *i += 1;
            }
            *i += 1;
        }
        out.push_str(REDACTED);
        if *i < chars.len() {
            out.push(quote);
            *i += 1;
        }
    } else {
        while *i < chars.len() && is_secret_value_char(chars[*i]) {
            *i += 1;
        }
        out.push_str(REDACTED);
    }
}

/// If the token at `chars[start..i]` opens an XML element
/// (`<password...>`, `<ns:password ...>`, fullwidth spellings
/// included), return the index just past the tag's `>` and
/// whether it self-closes. Attribute quoting is honoured, so
/// a `>` inside a quoted value does not end the tag early and
/// leak the element text after it.
fn xml_secret_tag_tail(chars: &[char], start: usize, i: usize) -> Option<(usize, bool)> {
    // Opening bracket directly before the name, or before a
    // `prefix:` namespace qualifier (`<ns:password>`).
    let opens = if start > 0 && fold_fullwidth(chars[start - 1]) == '<' {
        true
    } else if start >= 2 && fold_fullwidth(chars[start - 1]) == ':' {
        let mut j = start - 1;
        while j > 0 && is_key_token_char(chars[j - 1]) {
            j -= 1;
        }
        j > 0 && j < start - 1 && fold_fullwidth(chars[j - 1]) == '<'
    } else {
        false
    };
    if !opens {
        return None;
    }
    let mut j = i;
    let mut quote: Option<char> = None;
    while j < chars.len() {
        let folded = fold_fullwidth(chars[j]);
        match quote {
            Some(q) => {
                if folded == q {
                    quote = None;
                }
            }
            None => match folded {
                '"' | '\'' => quote = Some(folded),
                '>' => {
                    let self_closing = j > i && fold_fullwidth(chars[j - 1]) == '/';
                    return Some((j + 1, self_closing));
                }
                '<' => return None,
                _ => {}
            },
        }
        j += 1;
    }
    None
}

/// Emit an XML tag tail (` type="x">`, `>`, `/>`) with every
/// quoted attribute value replaced by `[REDACTED]`: on a
/// secret element the attribute is as secret-bearing as the
/// element text.
fn push_xml_tag_tail_redacted(tail: &[char], out: &mut String) {
    let mut j = 0;
    while j < tail.len() {
        let folded = fold_fullwidth(tail[j]);
        if folded == '"' || folded == '\'' {
            out.push(tail[j]);
            j += 1;
            while j < tail.len() && fold_fullwidth(tail[j]) != folded {
                j += 1;
            }
            out.push_str(REDACTED);
            if j < tail.len() {
                out.push(tail[j]);
                j += 1;
            }
        } else {
            out.push(tail[j]);
            j += 1;
        }
    }
}

/// Redact secrets and personal paths from text destined for an
/// audit sink, export, or agent-visible error. Conservative by
/// design: it would rather redact a long opaque token than leak a
/// credential. Handles `key=value` pairs, `Bearer`/`Basic` auth,
/// URL userinfo, PEM blocks, JWT-shaped tokens, known credential
/// prefixes, long hex/base64 runs, and home-directory paths
/// (`/home/<user>/...`, `/Users/<user>/...`, `C:\Users\<user>\...`
/// become `~/...`). Input is bounded before scanning.
pub fn redact_secrets(text: &str) -> String {
    let (bounded, truncated) = truncate_labelled(text, MAX_REDACT_SCAN_BYTES);
    // A secret straddling the scan cap would otherwise leak its
    // scanned prefix (too short to match a credential shape):
    // drop the partial trailing token before scanning. A quoted
    // secret cut mid-value is still consumed whole by the
    // key=value path below.
    let bounded = if truncated {
        match bounded.rfind("... [TRUNCATED:") {
            Some(marker_at) => {
                let head = &bounded[..marker_at];
                let keep = head.rfind(char::is_whitespace).unwrap_or(0);
                format!("{}{}", &head[..keep], &bounded[marker_at..])
            }
            None => bounded,
        }
    } else {
        bounded
    };
    let mut out = String::with_capacity(bounded.len());
    let chars: Vec<char> = bounded.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        // PEM block: redact through the END marker (or to the end).
        if starts_with(&chars, i, "-----BEGIN") {
            out.push_str(REDACTED);
            match find_subslice(&chars, i, "-----END") {
                Some(end) => {
                    let mut j = end + "-----END".len();
                    while j < chars.len() && chars[j] != '\n' {
                        j += 1;
                    }
                    i = j;
                }
                None => break,
            }
            continue;
        }
        // Word-ish token starting here?
        if fold_fullwidth(chars[i]).is_ascii_alphanumeric() || fold_fullwidth(chars[i]) == '_' {
            let start = i;
            while i < chars.len() {
                if is_key_token_char(chars[i]) {
                    i += 1;
                    continue;
                }
                // Percent-encoded key characters (`pass%77ord=`,
                // `api%5fkey=`) are the same key; encoded
                // separators (`%3d`) stay for the pct_sep path.
                if chars[i] == '%' && i + 2 < chars.len() {
                    let hex: String = chars[i + 1..i + 3].iter().collect();
                    if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                        let decoded = byte as char;
                        if decoded.is_ascii_alphanumeric() || matches!(decoded, '_' | '-' | '.') {
                            i += 3;
                            continue;
                        }
                    }
                }
                break;
            }
            let token: String = chars[start..i].iter().collect();
            // Key checks judge the cleaned spelling: format
            // characters stripped, percent-encoding decoded, so
            // `pass\u{200b}word=` cannot split past the list.
            let key_token: String = {
                let mut cleaned = String::with_capacity(token.len());
                let token_chars: Vec<char> = token.chars().collect();
                let mut j = 0;
                while j < token_chars.len() {
                    let c = token_chars[j];
                    if is_invisible_format_char(c) || is_combining_mark(c) {
                        j += 1;
                    } else if c == '%' && j + 2 < token_chars.len() {
                        let hex: String = token_chars[j + 1..j + 3].iter().collect();
                        match u8::from_str_radix(&hex, 16) {
                            Ok(byte) => {
                                cleaned.push(byte as char);
                                j += 3;
                            }
                            Err(_) => {
                                cleaned.push(c);
                                j += 1;
                            }
                        }
                    } else {
                        cleaned.push(fold_fullwidth(c));
                        j += 1;
                    }
                }
                cleaned
            };
            // key=value / key: value, including JSON spelling
            // `"password": "value"` (closing quote before the
            // separator) and compound keys (`my_password=`).
            let key = key_token.to_ascii_lowercase();
            // XML shape `<password>value</password>`: no =/:
            // separator. Fullwidth angle brackets / tag name,
            // attributes, spacing, and a namespace prefix are
            // the same element; quoted attribute values on a
            // secret element are secret-bearing too
            // (`<password value="..."/>`), so they redact with
            // the element text. A closing tag is not an opening
            // one and redacts nothing after it.
            if is_secret_key(&key_token) {
                if let Some((tail_end, self_closing)) = xml_secret_tag_tail(&chars, start, i) {
                    out.push_str(&token);
                    push_xml_tag_tail_redacted(&chars[i..tail_end], &mut out);
                    i = tail_end;
                    if !self_closing {
                        out.push_str(REDACTED);
                        while i < chars.len() && fold_fullwidth(chars[i]) != '<' {
                            i += 1;
                        }
                    }
                    continue;
                }
            }
            // Flag shape `--password value` (argv in audit details).
            if is_secret_key(&key_token)
                && start >= 2
                && fold_fullwidth(chars[start - 1]) == '-'
                && fold_fullwidth(chars[start - 2]) == '-'
                && i < chars.len()
                && (matches!(chars[i], ' ' | '\t' | '\n' | '\r') || is_unicode_space(chars[i]))
            {
                out.push_str(&token);
                redact_value(&chars, &mut i, &mut out);
                continue;
            }
            // Two-word key `api key = value` / `client secret: value`.
            if matches!(
                key.as_str(),
                "api" | "client" | "access" | "refresh" | "private" | "auth"
            ) && i < chars.len()
                && matches!(chars[i], ' ' | '\t')
            {
                let mut probe = i;
                while probe < chars.len() && is_sep_space(chars[probe]) {
                    probe += 1;
                }
                let wstart = probe;
                while probe < chars.len() && is_key_token_char(chars[probe]) {
                    probe += 1;
                }
                let second: String = chars[wstart..probe]
                    .iter()
                    .filter(|c| !is_invisible_format_char(**c) && !is_combining_mark(**c))
                    .map(|c| fold_fullwidth(*c))
                    .collect::<String>()
                    .to_ascii_lowercase();
                if matches!(second.as_str(), "key" | "secret" | "token") {
                    let mut sep_probe = probe;
                    while sep_probe < chars.len() && matches!(chars[sep_probe], ' ' | '\t') {
                        sep_probe += 1;
                    }
                    if sep_probe < chars.len()
                        && matches!(fold_fullwidth(chars[sep_probe]), '=' | ':')
                    {
                        out.extend(&chars[start..=sep_probe]);
                        i = sep_probe + 1;
                        redact_value(&chars, &mut i, &mut out);
                        continue;
                    }
                }
            }
            let mut sep_at = i;
            if sep_at < chars.len() && (chars[sep_at] == '"' || chars[sep_at] == '\'') {
                sep_at += 1;
            }
            // `password = value`, `"password" : "value"` and
            // `api_key\t:\tvalue` are the same assignment with
            // spacing; requiring the separator immediately after
            // the key leaked exactly those spellings.
            while sep_at < chars.len() && is_sep_space(chars[sep_at]) {
                sep_at += 1;
            }
            // Percent-encoded separator (`password%3Dvalue` in a
            // logged URL/form body) is the same assignment.
            let pct_sep = if sep_at + 2 < chars.len() && chars[sep_at] == '%' {
                let hex: String = chars[sep_at + 1..sep_at + 3]
                    .iter()
                    .collect::<String>()
                    .to_ascii_lowercase();
                match hex.as_str() {
                    "3d" => Some('='),
                    "3a" => Some(':'),
                    _ => None,
                }
            } else {
                None
            };
            let (sep, sep_len) = if sep_at + 1 < chars.len()
                && ((fold_fullwidth(chars[sep_at]) == ':'
                    && fold_fullwidth(chars[sep_at + 1]) == '=')
                    || (fold_fullwidth(chars[sep_at]) == '='
                        && fold_fullwidth(chars[sep_at + 1]) == '>'))
            {
                // `password := value` / `password => value` are
                // the same assignment in other config syntaxes.
                (Some(fold_fullwidth(chars[sep_at])), 2)
            } else if sep_at < chars.len() && matches!(fold_fullwidth(chars[sep_at]), '=' | ':') {
                (Some(fold_fullwidth(chars[sep_at])), 1)
            } else if let Some(c) = pct_sep {
                (Some(c), 3)
            } else {
                (None, 0)
            };
            if is_secret_key(&key_token) && sep.is_some() {
                out.push_str(&token);
                // Preserve a JSON closing quote, then the separator.
                out.extend(&chars[i..sep_at]);
                out.extend(&chars[sep_at..sep_at + sep_len]);
                i = sep_at + sep_len;
                // `Authorization: Bearer <credential>`: the scheme
                // word is not the secret; keep it visible and
                // redact the credential after it.
                let mut probe = i;
                while probe < chars.len() && is_sep_space(chars[probe]) {
                    probe += 1;
                }
                let scheme: String = chars[probe..]
                    .iter()
                    .take_while(|c| c.is_ascii_alphabetic())
                    .collect::<String>()
                    .to_ascii_lowercase();
                // Compound header names (`Proxy-Authorization`,
                // `my_cookie`) carry the same whole-line secret;
                // exact-key checks redacted only the scheme word
                // and leaked the credential after it.
                let header_segment =
                    |want: &str| key.split(['-', '_', '.']).any(|segment| segment == want);
                // Any secret key carrying a scheme word
                // (`auth: Bearer ...`, `token: Basic ...`):
                // redacting only the scheme would leak the
                // credential after it.
                if scheme == "bearer" || scheme == "basic" {
                    out.extend(&chars[i..probe + scheme.len()]);
                    i = probe + scheme.len();
                    redact_value(&chars, &mut i, &mut out);
                } else if header_segment("authorization")
                    || header_segment("cookie")
                    || header_segment("cookie2")
                {
                    // Whole header value: Digest response=,
                    // sessionid= after ';', Token/ApiKey schemes
                    // all leak under first-token redaction.
                    while i < chars.len() && matches!(chars[i], ' ' | '\t') {
                        out.push(chars[i]);
                        i += 1;
                    }
                    let mut j = i;
                    while j < chars.len() && chars[j] != '\n' {
                        j += 1;
                    }
                    if j > i {
                        out.push_str(REDACTED);
                    }
                    i = j;
                } else {
                    redact_value(&chars, &mut i, &mut out);
                }
                continue;
            }
            if (key == "bearer" || key == "basic")
                && i < chars.len()
                && (matches!(chars[i], ' ' | '\t' | '\n' | '\r' | ':')
                    || is_unicode_space(chars[i]))
                && chars[i..]
                    .iter()
                    .skip_while(|c| c.is_whitespace())
                    .next()
                    .is_some()
            {
                out.push_str(&token);
                if chars[i] == ':' {
                    out.push(':');
                    i += 1;
                }
                redact_value(&chars, &mut i, &mut out);
                continue;
            }
            if sep == Some(':') {
                // Bare userinfo `user:pass@host` with no scheme.
                let mut j = sep_at + 1;
                while j < chars.len()
                    && !matches!(chars[j], '@' | ' ' | '\t' | '\n' | '"' | '\'' | '/')
                {
                    j += 1;
                }
                if j < chars.len() && chars[j] == '@' && j > sep_at + 1 {
                    out.push_str(&token);
                    out.push(':');
                    out.push_str(REDACTED);
                    out.push('@');
                    i = j + 1;
                    continue;
                }
            }
            if token_is_secret(&key_token) {
                out.push_str(REDACTED);
            } else {
                out.push_str(&token);
            }
            continue;
        }
        // URL userinfo: scheme://user:pass@host
        if chars[i] == ':' && starts_with(&chars, i, "://") {
            out.push_str("://");
            i += 3;
            let user_start = i;
            while i < chars.len() && !matches!(chars[i], '@' | ' ' | '\t' | '\n' | '"' | '\'') {
                i += 1;
            }
            // Userinfo only if a ':' precedes the '@' (a password
            // may itself contain '/') or no path slash does;
            // otherwise this is an ordinary path containing '@'.
            let segment = &chars[user_start..i.min(chars.len())];
            let is_userinfo = i < chars.len()
                && chars[i] == '@'
                && i > user_start
                && (segment.contains(&':') || !segment.contains(&'/'));
            if is_userinfo {
                out.push_str(REDACTED);
                out.push('@');
                i += 1;
            } else {
                // Not userinfo; emit what we scanned.
                out.extend(&chars[user_start..i]);
            }
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    redact_home_paths(&out)
}

fn starts_with(chars: &[char], at: usize, pat: &str) -> bool {
    let mut rest = chars.get(at..).unwrap_or(&[]).iter();
    pat.chars().all(|p| rest.next() == Some(&p))
}

fn find_subslice(chars: &[char], from: usize, pat: &str) -> Option<usize> {
    if pat.is_empty() || from >= chars.len() {
        return None;
    }
    (from..chars.len()).find(|&at| starts_with(chars, at, pat))
}

fn token_is_secret(token: &str) -> bool {
    // The suite's own bearer shapes, bare (no key= prefix):
    // confirmation tokens ct_+64hex, undo ids undo_+32hex,
    // session ids sess_+32hex. Exact shape only, so ordinary
    // words containing those substrings (product_123456) are
    // untouched; lowercase hex has no uppercase, so the
    // generic long-base64 rule below never fires on them.
    for (prefix, hex_len) in [("ct_", 64), ("undo_", 32), ("sess_", 32)] {
        if let Some(rest) = token.strip_prefix(prefix) {
            if rest.len() == hex_len && rest.bytes().all(|b| b.is_ascii_hexdigit()) {
                return true;
            }
        }
    }
    if SECRET_PREFIXES.iter().any(|p| token.contains(p)) && token.len() > 8 {
        return true;
    }
    // JWT shape: three base64url segments, header starts eyJ.
    if token.starts_with("eyJ") && token.matches('.').count() == 2 && token.len() >= 30 {
        return true;
    }
    // Long hex (keys, hashes of secrets, session ids). 40+ hex
    // chars is never prose; audit hashes live in their own field.
    if token.len() >= 40 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    // Long base64/base64url with mixed case and digits.
    if token.len() >= 48
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'/' | b'='))
        && token.bytes().any(|b| b.is_ascii_lowercase())
        && token.bytes().any(|b| b.is_ascii_uppercase())
        && token.bytes().any(|b| b.is_ascii_digit())
    {
        return true;
    }
    false
}

fn redact_home_paths(text: &str) -> String {
    let mut out = text.to_string();
    for prefix in [
        "/var/home/",
        "/home/",
        "/Users/",
        "/users/",
        "\\Users\\",
        "\\users\\",
        "/root/",
    ] {
        // Scan with an offset so one malformed occurrence
        // (`/home//x`) cannot shield a later real home path.
        let mut from = 0;
        while let Some(rel) = out[from..].find(prefix) {
            let at = from + rel;
            if prefix == "/root/" {
                out.replace_range(at..at + prefix.len(), "~/");
                from = at + 2;
                continue;
            }
            let rest = &out[at + prefix.len()..];
            let sep = if prefix.contains('\\') { '\\' } else { '/' };
            // Collapse repeated separators: /home//alice must
            // not shield the username behind an empty segment.
            let trimmed = rest.trim_start_matches(sep);
            let extra = rest.len() - trimmed.len();
            let user_len = trimmed.find(sep).unwrap_or(trimmed.len());
            if user_len == 0 {
                from = at + prefix.len();
                continue;
            }
            out.replace_range(at..at + prefix.len() + extra + user_len, "~");
            from = at + 1;
        }
    }
    // ~alice/... names the user just as plainly.
    let mut out2 = String::with_capacity(out.len());
    let mut rest = out.as_str();
    while let Some(pos) = rest.find('~') {
        let after = &rest[pos + 1..];
        let user_len = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'))
            .unwrap_or(after.len());
        // `~alice`, `~alice:`, `~alice/x` all name the user;
        // `~5 minutes` (digit first) is prose, not a home dir.
        if user_len > 0
            && after
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && (user_len == after.len()
                || after[user_len..].starts_with(['/', ':', ' ', '\t', ',', ';', ')', ']']))
        {
            out2.push_str(&rest[..pos]);
            out2.push_str("~[REDACTED]");
            rest = &after[user_len..];
        } else {
            out2.push_str(&rest[..pos + 1]);
            rest = after;
        }
    }
    out2.push_str(rest);
    out2
}

/// Escape control/format characters visibly (`\\n`, `\\u{202e}`)
/// so a redacted audit line cannot forge extra log lines or
/// reorder text when an operator tails it in a terminal.
/// Idempotent: the escapes contain no control characters.
fn escape_audit_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || is_invisible_format_char(c) => {
                out.push_str(&format!("\\u{{{:x}}}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

impl AuditEntry {
    /// A copy safe to persist/export/show an agent: actor, target,
    /// detail, undo note, and paths are redacted and bounded, and
    /// the path list is capped with the overflow counted in the
    /// detail. The hash field is a chain commitment, not a secret,
    /// and is preserved.
    pub fn redacted(&self) -> AuditEntry {
        let mut paths: Vec<std::path::PathBuf> = self
            .paths
            .iter()
            .take(MAX_AUDIT_PATHS)
            .map(|p| {
                let shown = p.to_string_lossy();
                std::path::PathBuf::from(
                    truncate_labelled(
                        &escape_audit_text(&redact_secrets(&shown)),
                        MAX_AUDIT_PATH_BYTES,
                    )
                    .0,
                )
            })
            .collect();
        if self.paths.len() > MAX_AUDIT_PATHS {
            paths.push(std::path::PathBuf::from(format!(
                "[{} more paths omitted]",
                self.paths.len() - MAX_AUDIT_PATHS
            )));
        }
        AuditEntry {
            seq: self.seq,
            at_unix: self.at_unix,
            actor: truncate_labelled(
                &escape_audit_text(&redact_secrets(&self.actor)),
                MAX_ACTOR_BYTES,
            )
            .0,
            action: truncate_labelled(
                &escape_audit_text(&redact_secrets(&self.action)),
                MAX_ACTION_ID_BYTES,
            )
            .0,
            target: truncate_labelled(
                &escape_audit_text(&redact_secrets(&self.target)),
                MAX_AUDIT_PATH_BYTES,
            )
            .0,
            paths,
            outcome: self.outcome,
            // Outcome and ok must agree in anything persisted:
            // a denied/failed entry reading ok=true (or a
            // completed one reading false) is a false audit row.
            ok: matches!(self.outcome, crate::AuditOutcome::Completed)
                || (matches!(self.outcome, crate::AuditOutcome::DryRun) && self.ok),
            detail: truncate_labelled(
                &escape_audit_text(&redact_secrets(&self.detail)),
                MAX_AUDIT_DETAIL_BYTES,
            )
            .0,
            undo_note: truncate_labelled(
                &escape_audit_text(&redact_secrets(&self.undo_note)),
                MAX_AUDIT_DETAIL_BYTES,
            )
            .0,
            // A chain hash is short lowercase hex (facades
            // pin short digests); uppercase is not the
            // canonical spelling any producer emits, and an
            // all-zero value is the unhashed default, not a
            // commitment. Neither rides into a sink.
            hash: self.hash.clone().filter(|h| {
                h.len() <= 128
                    && !h.is_empty()
                    && h.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    && h.bytes().any(|b| b != b'0')
            }),
        }
    }

    /// Complete JSON object (all fields, including `target`, `ok`,
    /// and `undo_note`, which the historical [`AuditEntry::to_json`]
    /// omits), over the redacted/bounded copy. New sinks should use
    /// this; `to_json` stays byte-stable for existing hash chains.
    pub fn to_json_v2(&self) -> String {
        let e = self.redacted();
        let paths: Vec<String> = e
            .paths
            .iter()
            .map(|p| format!("\"{}\"", crate::json_escape(&p.to_string_lossy())))
            .collect();
        let hash = match &e.hash {
            Some(h) => format!("\"{}\"", crate::json_escape(h)),
            None => "null".to_string(),
        };
        format!(
            "{{\"seq\":{},\"unix_time\":{},\"actor\":\"{}\",\"kind\":\"{}\",\"target\":\"{}\",\"paths\":[{}],\"outcome\":\"{}\",\"ok\":{},\"detail\":\"{}\",\"undo_note\":\"{}\",\"hash\":{}}}",
            e.seq,
            e.at_unix,
            crate::json_escape(&e.actor),
            crate::json_escape(&e.action),
            crate::json_escape(&e.target),
            paths.join(","),
            e.outcome.label(),
            e.ok,
            crate::json_escape(&e.detail),
            crate::json_escape(&e.undo_note),
            hash,
        )
    }
}

// ----------------------------------------------------------------
// Plan canonical encoding (for host plan-digest binding)
// ----------------------------------------------------------------

/// Raw bytes of an `OsStr` for plan-digest binding: exact on
/// Unix, UTF-16LE code units on Windows (where paths are
/// wide-string native), lossy only on other platforms.
fn os_str_bytes(text: &std::ffi::OsStr) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        text.as_bytes().to_vec()
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        text.encode_wide().flat_map(|u| u.to_le_bytes()).collect()
    }
    #[cfg(not(any(unix, windows)))]
    {
        text.to_string_lossy().into_owned().into_bytes()
    }
}

impl Plan {
    /// Unambiguous length-prefixed encoding of everything a human
    /// approves: action, description, mutation/confirmation flags,
    /// and every path in order. The host hashes these bytes with
    /// its audited hash; two different plans cannot encode alike
    /// (no separator-injection ambiguity), so an approval bound to
    /// the digest cannot be replayed onto a different plan.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut field = |bytes: &[u8]| {
            out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            out.extend_from_slice(bytes);
        };
        field(b"crabby-plan-v2");
        field(self.action.as_bytes());
        field(self.description.as_bytes());
        field(&[u8::from(self.mutates), u8::from(self.requires_confirmation)]);
        field(&(self.paths.len() as u64).to_le_bytes());
        for path in &self.paths {
            // The raw OS string first (captures Windows prefix /
            // verbatim spelling components alone would lose),
            // then component-wise with a kind tag and the component's
            // raw OS bytes (never lossy UTF-8: two distinct
            // non-UTF-8 names must not encode alike, or an
            // approval could replay onto a different file).
            let mut encoded = Vec::new();
            let raw = os_str_bytes(path.as_os_str());
            encoded.extend_from_slice(&(raw.len() as u64).to_le_bytes());
            encoded.extend_from_slice(&raw);
            for component in path.components() {
                use std::path::Component;
                let kind: u8 = match component {
                    Component::Prefix(_) => 0,
                    Component::RootDir => 1,
                    Component::CurDir => 2,
                    Component::ParentDir => 3,
                    Component::Normal(_) => 4,
                };
                encoded.push(kind);
                let bytes = os_str_bytes(component.as_os_str());
                encoded.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
                encoded.extend_from_slice(&bytes);
            }
            field(&encoded);
        }
        out
    }

    /// Fail-closed structural validation before a plan is shown to
    /// a human or bound to a token: bounded text and path count, a
    /// well-formed action id, and a mutating plan must require
    /// confirmation unless the host explicitly built it otherwise
    /// through `allow_unconfirmed_mutation`.
    pub fn validate(&self) -> Result<(), AgentError> {
        self.validate_inner(false)
    }

    pub fn validate_inner(&self, allow_unconfirmed_mutation: bool) -> Result<(), AgentError> {
        validate_action_id(&self.action)?;
        validate_bounded_text("plan description", &self.description, MAX_PLAN_TEXT_BYTES)?;
        if self.paths.len() > MAX_PLAN_PATHS {
            return Err(AgentError::LimitExceeded {
                reason: format!("plan has more than {MAX_PLAN_PATHS} paths"),
            });
        }
        if self.paths.iter().any(|p| p.as_os_str().is_empty()) {
            return Err(AgentError::InvalidInput {
                reason: "plan contains an empty path".into(),
            });
        }
        if self.paths.iter().any(|p| {
            p.to_string_lossy()
                .chars()
                .any(|c| c.is_control() || is_invisible_format_char(c))
        }) {
            // A path shown to an approver must not forge extra
            // prompt lines or reorder its own spelling.
            return Err(AgentError::InvalidInput {
                reason: "plan path contains control/format characters".into(),
            });
        }
        if self
            .paths
            .iter()
            .any(|p| p.as_os_str().len() > MAX_PLAN_PATH_BYTES)
        {
            return Err(AgentError::LimitExceeded {
                reason: format!("plan path exceeds {MAX_PLAN_PATH_BYTES} bytes"),
            });
        }
        if self.mutates && self.description.trim().is_empty() {
            return Err(AgentError::InvalidInput {
                reason: "mutating plan has no description for the approver".into(),
            });
        }
        if self.mutates && !self.requires_confirmation && !allow_unconfirmed_mutation {
            return Err(AgentError::PermissionDenied {
                reason: "mutating plan without confirmation gate".into(),
            });
        }
        Ok(())
    }
}

// ----------------------------------------------------------------
// Grant narrowing / scoped grants
// ----------------------------------------------------------------

impl PermissionLevel {
    /// The weaker of two levels: narrowing a grant by a cap can
    /// never strengthen it.
    pub fn narrowed_to(self, cap: PermissionLevel) -> PermissionLevel {
        self.min(cap)
    }
}

impl AgentPermissions {
    /// Intersection of two grants (e.g. registry grant narrowed by
    /// a session grant): every capability must be present in both,
    /// and confirmation is required if either side requires it.
    /// Narrowing can never widen.
    pub fn intersect(self, other: AgentPermissions) -> AgentPermissions {
        AgentPermissions {
            can_read: self.can_read && other.can_read,
            can_read_sensitive: self.can_read_sensitive && other.can_read_sensitive,
            can_control: self.can_control && other.can_control,
            require_confirmation: self.require_confirmation || other.require_confirmation,
        }
    }

    /// Is `self` no stronger than `cap` in every dimension?
    pub fn is_subset_of(self, cap: AgentPermissions) -> bool {
        (!self.can_read || cap.can_read)
            && (!self.can_read_sensitive || cap.can_read_sensitive)
            && (!self.can_control || cap.can_control)
            && (!cap.require_confirmation || self.require_confirmation)
    }

    /// Sensitive reads need both the ordinary read grant and the
    /// sensitive grant: revoking read revokes sensitive with it.
    pub fn allows_sensitive_read(&self) -> bool {
        self.can_read && self.can_read_sensitive
    }

    /// Control needs the control grant; whether it also needs a
    /// host confirmation is `require_confirmation`, decided by the
    /// host, never asserted by the caller.
    pub fn allows_control(&self) -> bool {
        self.can_control
    }
}

/// A host-issued scoped grant: a level, an optional expiry, and an
/// optional remaining-use budget. Deny-by-default: `Deny`, expired,
/// and exhausted grants authorize nothing.
/// Fields are private: a holder cannot widen the level, extend
/// the expiry, or refill the use budget after issue; narrowing
/// (`narrowed_by`) and spending (`consume`) are the only moves.
// Deliberately not Clone/Copy: copying a stateful budget would
// clone its remaining uses and defeat single-spend accounting.
#[derive(Debug, PartialEq, Eq)]
pub struct ScopedGrant {
    level: PermissionLevel,
    expires_at_unix: Option<i64>,
    /// `None` = no use budget (host opt-out); `Some(0)` = spent.
    remaining_uses: Option<u64>,
}

impl Default for ScopedGrant {
    fn default() -> Self {
        Self::denied()
    }
}

impl ScopedGrant {
    pub fn denied() -> Self {
        Self {
            level: PermissionLevel::Deny,
            expires_at_unix: None,
            remaining_uses: Some(0),
        }
    }

    pub fn new(level: PermissionLevel, expires_at_unix: Option<i64>, uses: Option<u64>) -> Self {
        Self {
            level,
            expires_at_unix,
            remaining_uses: uses,
        }
    }

    pub fn level(&self) -> PermissionLevel {
        self.level
    }

    pub fn expires_at_unix(&self) -> Option<i64> {
        self.expires_at_unix
    }

    pub fn remaining_uses(&self) -> Option<u64> {
        self.remaining_uses
    }

    pub fn is_live(&self, now_unix: i64) -> bool {
        self.level != PermissionLevel::Deny
            && self.expires_at_unix.is_none_or(|e| now_unix < e)
            && self.remaining_uses.is_none_or(|u| u > 0)
    }

    /// Check (without spending) whether this grant authorizes
    /// `needed` at `now_unix`.
    pub fn check(&self, needed: PermissionLevel, now_unix: i64) -> Result<(), AgentError> {
        if self.expires_at_unix.is_some_and(|e| now_unix >= e) {
            return Err(AgentError::Expired);
        }
        if self.remaining_uses == Some(0) {
            return Err(AgentError::QuotaExceeded {
                reason: "grant use budget exhausted".into(),
            });
        }
        if !self.level.allows(needed) {
            return Err(AgentError::PermissionDenied {
                reason: format!(
                    "grant level {} does not allow {}",
                    self.level.label(),
                    needed.label()
                ),
            });
        }
        Ok(())
    }

    /// Check and spend one use atomically (single-threaded host
    /// state; hosts sharing a grant across threads hold it behind
    /// their session lock). A failed check spends nothing.
    pub fn consume(&mut self, needed: PermissionLevel, now_unix: i64) -> Result<(), AgentError> {
        self.check(needed, now_unix)?;
        if let Some(uses) = &mut self.remaining_uses {
            *uses = uses.saturating_sub(1);
        }
        Ok(())
    }

    /// Narrow by another grant (session grant narrowed by registry
    /// cap): weakest level, earliest expiry, smallest budget.
    pub fn narrowed_by(self, cap: ScopedGrant) -> ScopedGrant {
        ScopedGrant {
            level: self.level.narrowed_to(cap.level),
            expires_at_unix: match (self.expires_at_unix, cap.expires_at_unix) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, b) => b,
            },
            remaining_uses: match (self.remaining_uses, cap.remaining_uses) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, b) => b,
            },
        }
    }
}

// ----------------------------------------------------------------
// Confirmation state machine (host-owned, plan-bound, single-use)
// ----------------------------------------------------------------

/// Lifecycle of one host-issued confirmation. Terminal states
/// (`Denied`, `Consumed`, `Expired`) never transition again, so a
/// token cannot be replayed, un-denied, or revived after expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenState {
    Pending,
    Approved,
    Denied,
    Consumed,
    Expired,
}

impl TokenState {
    pub fn label(self) -> &'static str {
        match self {
            TokenState::Pending => "pending",
            TokenState::Approved => "approved",
            TokenState::Denied => "denied",
            TokenState::Consumed => "consumed",
            TokenState::Expired => "expired",
        }
    }
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            TokenState::Denied | TokenState::Consumed | TokenState::Expired
        )
    }
}

/// Why a confirmation transition was refused. Distinct codes let
/// hosts audit replay/tamper attempts differently from expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    Unknown,
    NotPending,
    NotApproved,
    Denied,
    Replay,
    Expired,
    WrongSession,
    PlanMismatch,
    InvalidTtl,
}

impl TokenError {
    pub fn code(self) -> &'static str {
        match self {
            TokenError::Unknown => "confirmation_unknown",
            TokenError::NotPending => "confirmation_not_pending",
            TokenError::NotApproved => "confirmation_not_approved",
            TokenError::Denied => "confirmation_denied",
            TokenError::Replay => "confirmation_replay",
            TokenError::Expired => "confirmation_expired",
            TokenError::WrongSession => "confirmation_wrong_session",
            TokenError::PlanMismatch => "confirmation_plan_mismatch",
            TokenError::InvalidTtl => "confirmation_invalid_ttl",
        }
    }
}

impl std::fmt::Display for TokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.code())
    }
}
impl std::error::Error for TokenError {}

/// One host-owned confirmation record. The host stores these; the
/// agent only ever holds an opaque token naming one. Approval is
/// a transition here, performed by the host after a human (or an
/// explicit host policy) decides — there is no caller-supplied
/// "confirmed" input anywhere in this type.
/// Deliberately not `Clone`: cloning an approved record would
/// clone the single use with it and defeat replay protection.
/// `Debug` is redacted for the same reason tokens are.
#[derive(PartialEq, Eq)]
pub struct ConfirmationRecord {
    // Fields are private on purpose: the only way to reach
    // `Approved` is `issue` + host `approve`, and a consumed or
    // denied record cannot be mutated back to life by a caller
    // holding a reference. Hosts read state via the accessors.
    /// Session this approval is bound to; another session
    /// presenting the token is refused (and burns it, below).
    session_binding: String,
    /// Host-computed digest of `Plan::canonical_bytes`.
    plan_digest: [u8; 32],
    issued_at_unix: i64,
    expires_at_unix: i64,
    state: TokenState,
}

impl std::fmt::Debug for ConfirmationRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfirmationRecord")
            .field("state", &self.state)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish_non_exhaustive()
    }
}

impl ConfirmationRecord {
    /// Issue a pending record. TTL is clamped to policy bounds by
    /// rejection, not silently: a host asking for a day-long token
    /// has a bug and should hear about it.
    pub fn issue(
        session_binding: &str,
        plan_digest: [u8; 32],
        now_unix: i64,
        ttl_secs: i64,
    ) -> Result<Self, TokenError> {
        if !(MIN_CONFIRMATION_TTL_SECS..=MAX_CONFIRMATION_TTL_SECS).contains(&ttl_secs) {
            return Err(TokenError::InvalidTtl);
        }
        if validate_actor_id(session_binding).is_err() {
            return Err(TokenError::WrongSession);
        }
        if plan_digest == [0u8; 32] {
            // An all-zero digest binds the approval to no plan:
            // a host that failed to hash must hear about it.
            return Err(TokenError::PlanMismatch);
        }
        Ok(Self {
            session_binding: session_binding.to_string(),
            plan_digest,
            issued_at_unix: now_unix,
            expires_at_unix: now_unix.saturating_add(ttl_secs),
            state: TokenState::Pending,
        })
    }

    pub fn state(&self) -> TokenState {
        self.state
    }

    pub fn session_binding(&self) -> &str {
        &self.session_binding
    }

    pub fn plan_digest(&self) -> &[u8; 32] {
        &self.plan_digest
    }

    pub fn issued_at_unix(&self) -> i64 {
        self.issued_at_unix
    }

    pub fn expires_at_unix(&self) -> i64 {
        self.expires_at_unix
    }

    fn refresh_expiry(&mut self, now_unix: i64) {
        // Expired at the boundary, and a clock reading before
        // issuance (rollback / forged time) never extends or
        // revives a token: it expires it, fail-closed.
        if !self.state.is_terminal()
            && (now_unix >= self.expires_at_unix || now_unix < self.issued_at_unix)
        {
            self.state = TokenState::Expired;
        }
    }

    /// Host approves. Only a live pending record can be approved;
    /// approving twice, after denial, or after expiry fails.
    pub fn approve(&mut self, now_unix: i64) -> Result<(), TokenError> {
        self.refresh_expiry(now_unix);
        match self.state {
            TokenState::Pending => {
                self.state = TokenState::Approved;
                Ok(())
            }
            TokenState::Expired => Err(TokenError::Expired),
            TokenState::Denied => Err(TokenError::Denied),
            TokenState::Consumed => Err(TokenError::Replay),
            TokenState::Approved => Err(TokenError::NotPending),
        }
    }

    /// Host denies. Denial is terminal and also valid from
    /// `Approved` (revoke before execution).
    pub fn deny(&mut self, now_unix: i64) -> Result<(), TokenError> {
        self.refresh_expiry(now_unix);
        match self.state {
            TokenState::Pending | TokenState::Approved => {
                self.state = TokenState::Denied;
                Ok(())
            }
            TokenState::Expired => Err(TokenError::Expired),
            TokenState::Denied => Err(TokenError::Denied),
            TokenState::Consumed => Err(TokenError::Replay),
        }
    }

    /// Agent re-presents the token to execute. Succeeds exactly
    /// once: approved, unexpired, same session, same plan digest
    /// (constant-time compare). A session/digest mismatch burns
    /// the record (terminal `Denied`) so a stolen token cannot be
    /// probed repeatedly against other plans or sessions.
    pub fn consume(
        &mut self,
        session_binding: &str,
        plan_digest: &[u8; 32],
        now_unix: i64,
    ) -> Result<(), TokenError> {
        self.refresh_expiry(now_unix);
        match self.state {
            TokenState::Consumed => return Err(TokenError::Replay),
            TokenState::Denied => return Err(TokenError::Denied),
            TokenState::Expired => return Err(TokenError::Expired),
            TokenState::Pending => return Err(TokenError::NotApproved),
            TokenState::Approved => {}
        }
        if !constant_time_eq(session_binding.as_bytes(), self.session_binding.as_bytes()) {
            self.state = TokenState::Denied;
            return Err(TokenError::WrongSession);
        }
        if !constant_time_eq(plan_digest, &self.plan_digest) {
            self.state = TokenState::Denied;
            return Err(TokenError::PlanMismatch);
        }
        self.state = TokenState::Consumed;
        Ok(())
    }
}

/// Constant-time equality for digests/tokens of equal length.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ----------------------------------------------------------------
// Stateful quota admission + rate window
// ----------------------------------------------------------------

/// Stateful companion to [`SessionQuota`]: check-and-count in one
/// step, so a host cannot check, run, and forget to count (or
/// count a denied request). Counters saturate instead of wrapping.
/// Counters are private: a holder cannot reset them to mint
/// fresh budget; `admit` is the only way they move.
// Deliberately not Clone/Copy: copying a stateful budget would
// clone its remaining uses and defeat single-spend accounting.
#[derive(Debug, PartialEq, Eq)]
pub struct QuotaCounter {
    quota: SessionQuota,
    requests_done: u64,
    mutations_done: u64,
    bytes_done: u64,
    /// Optional total byte budget (`None` = host opt-out).
    max_bytes: Option<u64>,
}

impl QuotaCounter {
    /// Bounded by default: `0` caps in `quota` (the historical
    /// "unlimited" spelling) become the finite defaults, so a
    /// zeroed config cannot silently mean unbounded. Hosts that
    /// truly want no caps say so via
    /// [`QuotaCounter::new_allowing_unlimited`].
    pub fn new(quota: SessionQuota) -> Self {
        Self::new_allowing_unlimited(quota.bounded())
    }

    pub fn new_allowing_unlimited(quota: SessionQuota) -> Self {
        Self {
            quota,
            requests_done: 0,
            mutations_done: 0,
            bytes_done: 0,
            max_bytes: None,
        }
    }

    pub fn quota(&self) -> SessionQuota {
        self.quota
    }

    pub fn requests_done(&self) -> u64 {
        self.requests_done
    }

    pub fn mutations_done(&self) -> u64 {
        self.mutations_done
    }

    pub fn bytes_done(&self) -> u64 {
        self.bytes_done
    }

    pub fn with_byte_budget(mut self, max_bytes: u64) -> Self {
        // Narrowing only: once set, the budget can never be
        // widened back after use.
        self.max_bytes = Some(match self.max_bytes {
            Some(existing) => existing.min(max_bytes),
            None => max_bytes,
        });
        self
    }

    /// Admit one request of `bytes` size, counting it only if
    /// admitted. Expiry is checked first and at the boundary
    /// (`now == expiry` is expired).
    pub fn admit(&mut self, mutating: bool, bytes: u64, now_unix: i64) -> Result<(), AgentError> {
        self.quota
            .check(self.requests_done, self.mutations_done, mutating, now_unix)?;
        if let Some(cap) = self.max_bytes {
            if bytes > cap.saturating_sub(self.bytes_done) {
                return Err(AgentError::QuotaExceeded {
                    reason: format!("session byte cap {cap} reached"),
                });
            }
        }
        self.requests_done = self.requests_done.saturating_add(1);
        if mutating {
            self.mutations_done = self.mutations_done.saturating_add(1);
        }
        self.bytes_done = self.bytes_done.saturating_add(bytes);
        Ok(())
    }

    pub fn remaining_requests(&self) -> Option<u64> {
        (self.quota.max_requests > 0)
            .then(|| self.quota.max_requests.saturating_sub(self.requests_done))
    }
}

/// Fixed-window rate limiter for one session/actor. A backwards
/// clock never resets the window early (that would let clock skew
/// mint fresh budget); it is treated as still inside the window.
// Deliberately not Clone/Copy: copying a stateful budget would
// clone its remaining uses and defeat single-spend accounting.
#[derive(Debug, PartialEq, Eq)]
pub struct RateWindow {
    window_secs: i64,
    max_per_window: u64,
    window_start_unix: i64,
    count: u64,
}

impl RateWindow {
    pub fn new(window_secs: i64, max_per_window: u64, now_unix: i64) -> Self {
        Self {
            // Stored as given: a non-positive window is a
            // zeroed/misconfigured limiter and `admit` denies
            // outright rather than silently repairing it into
            // a live 1-second window.
            window_secs,
            max_per_window,
            window_start_unix: now_unix,
            count: 0,
        }
    }

    pub fn admit(&mut self, now_unix: i64) -> Result<(), AgentError> {
        if self.window_secs <= 0 {
            return Err(AgentError::QuotaExceeded {
                reason: format!(
                    "rate cap {} per {}s reached",
                    self.max_per_window, self.window_secs
                ),
            });
        }
        // Elapsed-time form, not `now >= start + window` with
        // saturating addition: near i64::MAX the saturated
        // expiry equals `now` on every call, which reset the
        // window (fresh budget) on every admit. i128 diff also
        // keeps a backwards clock inside the window.
        if i128::from(now_unix) - i128::from(self.window_start_unix) >= i128::from(self.window_secs)
        {
            self.window_start_unix = now_unix;
            self.count = 0;
        }
        // `max_per_window == 0` denies everything: a zeroed cap
        // must fail closed, never read as "unlimited".
        if self.count >= self.max_per_window {
            return Err(AgentError::QuotaExceeded {
                reason: format!(
                    "rate cap {} per {}s reached",
                    self.max_per_window, self.window_secs
                ),
            });
        }
        self.count = self.count.saturating_add(1);
        Ok(())
    }

    pub fn window_secs(&self) -> i64 {
        self.window_secs
    }

    pub fn max_per_window(&self) -> u64 {
        self.max_per_window
    }

    pub fn count(&self) -> u64 {
        self.count
    }
}

// ----------------------------------------------------------------
// Sensitive-path classification
// ----------------------------------------------------------------

/// Classification of one file name for agent access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameClass {
    Normal,
    Sensitive,
    WindowsUnsafe,
    SensitiveAndWindowsUnsafe,
}

pub fn classify_file_name(name: &str) -> NameClass {
    match (
        is_sensitive_path(Path::new(name)),
        crate::windows_unsafe_name_reason(name).is_some(),
    ) {
        (true, true) => NameClass::SensitiveAndWindowsUnsafe,
        (true, false) => NameClass::Sensitive,
        (false, true) => NameClass::WindowsUnsafe,
        (false, false) => NameClass::Normal,
    }
}

/// Sensitive check over every component of a path, so
/// `notes/.ssh/config`, `a/.env`, and `x/id_rsa.bak` are judged by
/// their sensitive component even when the leaf looks benign.
/// Components are also judged after stripping an NTFS
/// alternate-data-stream suffix (`id_rsa:stream`).
pub fn is_sensitive_path(path: &Path) -> bool {
    path.components().any(|component| {
        let name = component.as_os_str().to_string_lossy();
        // A Windows-spelled path judged on Unix arrives as one
        // component with backslashes; judge each segment too, so
        // `notes\.ssh\config` cannot slip past a Linux host.
        name.split(['\\', '/']).any(crate::is_sensitive_file_name)
    })
}

impl AgentError {
    /// Agent-visible message with paths and secret-shaped values
    /// removed: safe to return over MCP/IPC and to audit. The
    /// full `Display` stays for the operator's own logs.
    pub fn safe_message(&self) -> String {
        match self {
            AgentError::OutsideRoot { .. } => "outside granted roots".into(),
            AgentError::NotFound { .. } => "not found".into(),
            AgentError::Conflict { .. } => "destination already exists".into(),
            AgentError::PermissionDenied { reason }
            | AgentError::InvalidInput { reason }
            | AgentError::LimitExceeded { reason }
            | AgentError::QuotaExceeded { reason }
            | AgentError::NotImplemented { reason }
            | AgentError::Io { reason } => truncate_labelled(&redact_secrets(reason), 512).0,
            AgentError::ConfirmationRequired { action } => {
                format!(
                    "confirmation required: {}",
                    truncate_labelled(&redact_secrets(action), MAX_ACTION_ID_BYTES).0
                )
            }
            AgentError::Expired => "agent session grant has expired".into(),
            AgentError::NothingToUndo => "nothing to undo".into(),
            AgentError::NothingToRedo => "nothing to redo".into(),
        }
    }

    /// Whether retrying unchanged could plausibly succeed. Policy
    /// denials, expiry, and quota exhaustion are not retryable
    /// without a host/grant change; conflicts and missing paths
    /// are state, not transience.
    pub fn is_retryable(&self) -> bool {
        matches!(self, AgentError::Io { .. })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AuditOutcome;
    use std::path::PathBuf;

    #[test]
    fn grant_patterns_fail_closed() {
        for ok in [
            "*",
            "readonly",
            "files.*",
            "files.copy",
            "security.checks.list",
        ] {
            assert!(validate_grant_pattern(ok).is_ok(), "{ok}");
        }
        for bad in [
            "files.c*",
            "files.**",
            "*.copy",
            "files.",
            ".files",
            "Files.*",
            "files.*.*",
            "",
        ] {
            assert!(validate_grant_pattern(bad).is_err(), "{bad}");
        }
        assert!(grant_pattern_matches("*", "files.copy"));
        assert!(grant_pattern_matches("files.*", "files.copy"));
        assert!(!grant_pattern_matches("files.*", "notes.copy"));
        assert!(!grant_pattern_matches("files.*", "filesx.copy"));
        assert!(grant_pattern_matches("files.copy", "files.copy"));
        assert!(!grant_pattern_matches("readonly", "files.list"));
        assert!(!grant_pattern_matches("*", "not an id"));
        assert!(!grant_pattern_matches("files.*", "files.***"));
        assert!(!grant_pattern_matches("files.*", "files. copy"));
        assert!(!grant_pattern_matches("files.c*", "files.copy"));
        assert!(!grant_pattern_matches("readonly", "readonly"));
    }

    #[test]
    fn bounded_text_rejects_controls_and_overflow() {
        assert!(validate_bounded_text("x", "fine text", 16).is_ok());
        assert!(validate_bounded_text("x", "a\nb", 16).is_err());
        assert!(validate_bounded_text("x", "a\u{2028}b", 16).is_err());
        assert!(validate_bounded_text("x", "a\u{7f}b", 16).is_err());
        assert!(validate_bounded_text("x", &"y".repeat(17), 16).is_err());
        assert!(validate_actor_id("agent-1").is_ok());
        assert!(validate_actor_id(" agent").is_err());
        assert!(validate_actor_id("").is_err());
        assert!(validate_action_id("files.copy").is_ok());
        assert!(validate_action_id("files.*").is_err());
        assert!(validate_action_id("Files.Copy").is_err());
        assert!(validate_action_id("files..copy").is_err());
        assert!(validate_action_id(".files").is_err());
        assert!(validate_action_id("files.copy ").is_err());
        assert!(validate_action_id(&"a".repeat(300)).is_err());
    }

    #[test]
    fn truncate_is_labelled_and_char_safe() {
        let (cut, truncated) = truncate_labelled(&"é".repeat(100), 51);
        assert!(truncated);
        assert!(cut.contains("TRUNCATED: 200 bytes"), "{cut}");
        let (same, truncated) = truncate_labelled("short", 51);
        assert!(!truncated && same == "short");
        // Hostile sizes never panic.
        let _ = truncate_labelled("abc", 0);
        let _ = truncate_labelled("", 0);
        // Hard cap + idempotent (audit hash-chain re-serialization).
        let (once, _) = truncate_labelled(&"y".repeat(5_000), 2_048);
        assert!(once.len() <= 2_048, "{}", once.len());
        let (twice, truncated) = truncate_labelled(&once, 2_048);
        assert!(!truncated && twice == once);
    }

    #[test]
    fn redaction_covers_credential_shapes() {
        let cases = [
            ("password=hunter2 done", "hunter2"),
            ("api_key: abcdef123456", "abcdef123456"),
            ("Authorization: Bearer abc.def.ghi", "abc.def.ghi"),
            ("token=\"quoted secret value\"", "quoted secret"),
            ("see https://user:p4ss@example.com/x", "p4ss"),
            ("key ghp_1234567890abcdef end", "ghp_1234567890abcdef"),
            ("aws AKIAIOSFODNN7EXAMPLE end", "AKIAIOSFODNN7EXAMPLE"),
            (
                "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart",
                "eyJhbGciOiJIUzI1NiJ9",
            ),
            (
                "-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----",
                "MIIabc",
            ),
            ("path /home/alice/Documents/x.txt", "alice"),
            ("path C:\\Users\\alice\\x.txt", "alice"),
            ("{\"password\": \"jsonsecret1\"}", "jsonsecret1"),
            ("my_password=compoundsecret", "compoundsecret"),
            ("aws_secret_access_key=wJalrXUtnFEMI", "wJalrXUtnFEMI"),
            ("password=p@ss!word done", "p@ss!word"),
            ("X-Api-Key: headerkey123", "headerkey123"),
            ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ];
        for (input, secret) in cases {
            let shown = redact_secrets(input);
            assert!(!shown.contains(secret), "{input:?} -> {shown:?}");
            assert!(shown.contains(REDACTED) || shown.contains('~'), "{shown}");
        }
        // Ordinary prose and short ids survive.
        assert_eq!(
            redact_secrets("copied report.txt to archive"),
            "copied report.txt to archive"
        );
        // Bounded scan: huge input is truncated, not scanned whole.
        let big = redact_secrets(&"x".repeat(200_000));
        assert!(big.len() < MAX_REDACT_SCAN_BYTES + 64);
    }

    #[test]
    fn redaction_spaced_assignments_and_tabs() {
        for (input, secret) in [
            ("password = hunter2 done", "hunter2"),
            ("api_key\t:\tabcdef123456", "abcdef123456"),
            ("{\"password\" : \"jsonsecret1\"}", "jsonsecret1"),
            ("Authorization: Bearer\tabc.def.ghi", "abc.def.ghi"),
            ("accessToken=hunter2x", "hunter2x"),
            ("clientSecret=hunter2x", "hunter2x"),
            ("passphrase=hunter2x", "hunter2x"),
            ("seed_phrase=hunter2x", "hunter2x"),
            ("passwords=hunter2x", "hunter2x"),
            ("Authorization: Token hunter2x", "hunter2x"),
            (
                "Authorization: Digest username=\"u\", response=\"hunter2x\"",
                "hunter2x",
            ),
            ("Bearer: hunter2x", "hunter2x"),
            ("Cookie: a=1; sessionid=hunter2x", "hunter2x"),
            ("Set-Cookie: theme=light; sessionid=hunter2x", "hunter2x"),
            ("user:hunter2x@example.com", "hunter2x"),
            ("https://user:p/ss@example.com/", "p/ss"),
            ("xghp_1234567890abcdef", "ghp_1234567890abcdef"),
            ("/home//alice/secret", "alice"),
            ("~alice/x", "alice"),
            ("Bearer\tabc.def.ghi", "abc.def.ghi"),
            ("path c:/users/alice/x.txt", "alice"),
        ] {
            let shown = redact_secrets(input);
            assert!(!shown.contains(secret), "{input:?} -> {shown:?}");
        }
        let mut e = AuditEntry::new(7, "files.copy", "ok".into(), true, "line1\nline2");
        e.undo_note = "line1\nline2".into();
        assert!(!e.redacted().undo_note.contains('\n'));
        let plan = Plan {
            action: "files.copy".into(),
            description: "copy".into(),
            mutates: true,
            requires_confirmation: true,
            paths: vec![PathBuf::from("a\nb")],
        };
        assert!(plan.validate().is_err());
    }

    #[test]
    fn audit_redacted_and_v2_json() {
        let mut e = AuditEntry::new(
            7,
            "files.read_text",
            "password=hunter2 at /home/alice/.env".into(),
            false,
            "undo with token=abc123",
        );
        e.actor = "agent".into();
        e.target = "/home/alice/secret.txt".into();
        e.paths = (0..100).map(|i| PathBuf::from(format!("/x/{i}"))).collect();
        e.outcome = AuditOutcome::Denied;
        let r = e.redacted();
        assert!(!r.detail.contains("hunter2"), "{}", r.detail);
        assert!(!r.detail.contains("alice"), "{}", r.detail);
        assert!(!r.target.contains("alice"), "{}", r.target);
        assert_eq!(r.paths.len(), MAX_AUDIT_PATHS + 1);
        // Hostile hash/action cannot ride into a sink unbounded.
        e.hash = Some("not-hex!!".repeat(100));
        e.action = "token=actionsecret".into();
        let r2 = e.redacted();
        assert_eq!(r2.hash, None);
        assert!(!r2.action.contains("actionsecret"), "{}", r2.action);
        e.hash = Some("ab12cd".into());
        assert_eq!(e.redacted().hash.as_deref(), Some("ab12cd"));
        let j = e.to_json_v2();
        assert!(j.contains("\"target\""), "{j}");
        assert!(j.contains("\"ok\":false"), "{j}");
        assert!(j.contains("\"undo_note\""), "{j}");
        assert!(!j.contains("hunter2"), "{j}");
    }

    #[test]
    fn plan_canonical_encoding_is_unambiguous() {
        let base = Plan {
            action: "files.copy".into(),
            description: "copy a to b".into(),
            mutates: true,
            requires_confirmation: true,
            paths: vec![PathBuf::from("a"), PathBuf::from("b")],
        };
        // Separator injection: same concatenated text, different plan.
        let mut injected = base.clone();
        injected.description = "copy a to b".into();
        injected.paths = vec![PathBuf::from("ab")];
        assert_ne!(base.canonical_bytes(), injected.canonical_bytes());
        let mut swapped = base.clone();
        swapped.paths.reverse();
        assert_ne!(base.canonical_bytes(), swapped.canonical_bytes());
        let mut flag = base.clone();
        flag.requires_confirmation = false;
        assert_ne!(base.canonical_bytes(), flag.canonical_bytes());
        assert!(base.validate().is_ok());
        let mut blank = base.clone();
        blank.description = "  ".into();
        assert!(blank.validate().is_err());
        let mut long_path = base.clone();
        long_path.paths = vec![PathBuf::from("x".repeat(MAX_PLAN_PATH_BYTES + 1))];
        assert!(long_path.validate().is_err());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let a = Plan {
                paths: vec![PathBuf::from(std::ffi::OsString::from_vec(vec![
                    b'a', 0xff,
                ]))],
                ..base.clone()
            };
            let b = Plan {
                paths: vec![PathBuf::from(std::ffi::OsString::from_vec(vec![
                    b'a', 0xfe,
                ]))],
                ..base.clone()
            };
            assert_ne!(a.canonical_bytes(), b.canonical_bytes());
        }
        assert!(flag.validate().is_err());
        assert!(flag.validate_inner(true).is_ok());
    }

    #[test]
    fn grant_narrowing_never_widens() {
        let wide = AgentPermissions {
            can_read: true,
            can_read_sensitive: true,
            can_control: true,
            require_confirmation: false,
        };
        let cap = AgentPermissions {
            can_read: true,
            can_read_sensitive: false,
            can_control: true,
            require_confirmation: true,
        };
        let narrowed = wide.intersect(cap);
        assert!(!narrowed.can_read_sensitive);
        assert!(narrowed.require_confirmation);
        assert!(narrowed.is_subset_of(cap));
        assert!(!wide.is_subset_of(cap));
        assert!(!AgentPermissions {
            can_read: false,
            can_read_sensitive: true,
            ..AgentPermissions::denied()
        }
        .allows_sensitive_read());

        let grant = ScopedGrant::new(PermissionLevel::ReadWrite, Some(100), Some(5));
        let capped = grant.narrowed_by(ScopedGrant::new(
            PermissionLevel::ReadOnly,
            Some(50),
            Some(2),
        ));
        assert_eq!(capped.level(), PermissionLevel::ReadOnly);
        assert_eq!(capped.expires_at_unix(), Some(50));
        assert_eq!(capped.remaining_uses(), Some(2));
        assert!(ScopedGrant::denied()
            .check(PermissionLevel::ReadOnly, 0)
            .is_err());
    }

    #[test]
    fn scoped_grant_expiry_and_budget() {
        let mut grant = ScopedGrant::new(PermissionLevel::ReadOnly, Some(100), Some(1));
        assert!(grant.consume(PermissionLevel::ReadWrite, 10).is_err());
        // Failed check spent nothing.
        assert_eq!(grant.remaining_uses(), Some(1));
        assert!(grant.consume(PermissionLevel::ReadOnly, 99).is_ok());
        assert!(matches!(
            grant.consume(PermissionLevel::ReadOnly, 99),
            Err(AgentError::QuotaExceeded { .. })
        ));
        let mut expiring = ScopedGrant::new(PermissionLevel::Admin, Some(100), None);
        assert!(matches!(
            expiring.consume(PermissionLevel::ReadOnly, 100),
            Err(AgentError::Expired)
        ));
    }

    fn record() -> ConfirmationRecord {
        ConfirmationRecord::issue("session-1", [7u8; 32], 1_000, 120).unwrap()
    }

    #[test]
    fn confirmation_happy_path_is_single_use() {
        let mut r = record();
        // Cannot execute before approval (no caller-asserted yes).
        assert_eq!(
            r.consume("session-1", &[7u8; 32], 1_010),
            Err(TokenError::NotApproved)
        );
        r.approve(1_010).unwrap();
        assert_eq!(r.approve(1_011), Err(TokenError::NotPending));
        r.consume("session-1", &[7u8; 32], 1_020).unwrap();
        // Replay refused forever.
        assert_eq!(
            r.consume("session-1", &[7u8; 32], 1_021),
            Err(TokenError::Replay)
        );
        assert_eq!(r.approve(1_022), Err(TokenError::Replay));
        assert_eq!(r.deny(1_022), Err(TokenError::Replay));
    }

    #[test]
    fn confirmation_expiry_denial_and_ttl_bounds() {
        assert_eq!(
            ConfirmationRecord::issue("s", [0; 32], 0, 4),
            Err(TokenError::InvalidTtl)
        );
        assert_eq!(
            ConfirmationRecord::issue("s", [0; 32], 0, 601),
            Err(TokenError::InvalidTtl)
        );
        let mut r = record();
        assert_eq!(r.approve(1_120), Err(TokenError::Expired));
        assert_eq!(r.state(), TokenState::Expired);
        let mut r = record();
        r.approve(1_010).unwrap();
        assert_eq!(
            r.consume("session-1", &[7u8; 32], 1_120),
            Err(TokenError::Expired)
        );
        let mut r = record();
        r.deny(1_010).unwrap();
        assert_eq!(r.approve(1_011), Err(TokenError::Denied));
        assert_eq!(
            r.consume("session-1", &[7u8; 32], 1_011),
            Err(TokenError::Denied)
        );
        // Clock before issuance expires, never extends.
        let mut r = record();
        assert_eq!(r.approve(999), Err(TokenError::Expired));
        assert_eq!(r.state(), TokenState::Expired);
        // Revoke after approval, before execution.
        let mut r = record();
        r.approve(1_010).unwrap();
        r.deny(1_011).unwrap();
        assert_eq!(
            r.consume("session-1", &[7u8; 32], 1_012),
            Err(TokenError::Denied)
        );
    }

    #[test]
    fn confirmation_tamper_burns_record() {
        let mut r = record();
        r.approve(1_010).unwrap();
        assert_eq!(
            r.consume("session-2", &[7u8; 32], 1_011),
            Err(TokenError::WrongSession)
        );
        // Burned: even the right session/plan cannot revive it.
        assert_eq!(
            r.consume("session-1", &[7u8; 32], 1_012),
            Err(TokenError::Denied)
        );
        let mut r = record();
        r.approve(1_010).unwrap();
        let mut tampered = [7u8; 32];
        tampered[31] = 8;
        assert_eq!(
            r.consume("session-1", &tampered, 1_011),
            Err(TokenError::PlanMismatch)
        );
        assert_eq!(r.state(), TokenState::Denied);
    }

    #[test]
    fn quota_counter_admits_atomically() {
        let mut counter = QuotaCounter::new(SessionQuota {
            max_requests: 2,
            max_mutations: 1,
            expires_at_unix: Some(100),
        })
        .with_byte_budget(10);
        assert!(counter.admit(true, 6, 99).is_ok());
        // Mutation cap: denied and not counted.
        assert!(counter.admit(true, 1, 99).is_err());
        assert_eq!(counter.requests_done(), 1);
        // Byte cap.
        assert!(counter.admit(false, 5, 99).is_err());
        assert!(counter.admit(false, 4, 99).is_ok());
        assert_eq!(counter.remaining_requests(), Some(0));
        assert!(matches!(
            counter.admit(false, 0, 100),
            Err(AgentError::Expired)
        ));
    }

    #[test]
    fn quota_counter_zero_caps_are_bounded_by_default() {
        let counter = QuotaCounter::new(SessionQuota {
            max_requests: 0,
            max_mutations: 0,
            expires_at_unix: None,
        });
        assert_eq!(counter.remaining_requests(), Some(100_000));
        let unlimited = QuotaCounter::new_allowing_unlimited(SessionQuota::unlimited());
        assert_eq!(unlimited.remaining_requests(), None);
        // Zero rate cap denies, never silently unlimited.
        let mut window = RateWindow::new(60, 0, 1_000);
        assert!(window.admit(1_000).is_err());
    }

    #[test]
    fn rate_window_and_clock_rollback() {
        let mut window = RateWindow::new(60, 2, 1_000);
        assert!(window.admit(1_000).is_ok());
        assert!(window.admit(1_001).is_ok());
        assert!(window.admit(1_002).is_err());
        // Clock going backwards does not mint a fresh window.
        assert!(window.admit(500).is_err());
        assert!(window.admit(1_060).is_ok());
        assert_eq!(window.count(), 1);
    }

    #[test]
    fn sensitive_path_components() {
        assert!(is_sensitive_path(Path::new("notes/.ssh/config")));
        assert!(is_sensitive_path(Path::new("a/b/.env")));
        assert!(is_sensitive_path(Path::new("x/id_rsa:stream")));
        assert!(!is_sensitive_path(Path::new("a/b/notes.txt")));
        assert!(is_sensitive_path(Path::new("notes\\.ssh\\config")));
        assert_eq!(
            classify_file_name("notes/.ssh/config"),
            NameClass::SensitiveAndWindowsUnsafe
        );
        assert_eq!(classify_file_name("notes.txt"), NameClass::Normal);
        assert_eq!(classify_file_name(".env"), NameClass::Sensitive);
        assert_eq!(classify_file_name("CON.txt"), NameClass::WindowsUnsafe);
    }

    #[test]
    fn redaction_boundary_and_home_path_shielding() {
        // Secret straddling the scan cap must not leak its prefix.
        let mut text = "x ".repeat(40_000);
        text.push_str("ghp_1234567890abcdef");
        let shown = redact_secrets(&text);
        assert!(!shown.contains("ghp_"), "partial secret leaked");
        // A malformed home path cannot shield a later real one.
        let shown = redact_secrets("/home//x then /home/alice/secret");
        assert!(!shown.contains("alice"), "{shown}");
        // Dotted compound keys are secret keys too.
        assert!(!redact_secrets("db.password=hunter2").contains("hunter2"));
        // Bidi/zero-width rejected by bounded-text validation.
        assert!(validate_bounded_text("x", "a\u{202e}b", 16).is_err());
        assert!(validate_actor_id("agent\u{200b}").is_err());
    }

    #[test]
    fn audit_redacted_escapes_forgery_chars() {
        let mut e = AuditEntry::new(1, "files.copy", "line1\nforged\u{202e}row".into(), true, "");
        e.actor = "a\nb".into();
        let r = e.redacted();
        assert!(
            !r.detail.contains('\n') && !r.detail.contains('\u{202e}'),
            "{}",
            r.detail
        );
        assert!(!r.actor.contains('\n'), "{}", r.actor);
        // Idempotent for hash-chain re-serialization.
        assert_eq!(r.redacted().detail, r.detail);
        assert_eq!(r.to_json(), r.redacted().to_json());
    }

    #[test]
    fn proof47_redaction_compound_headers_and_encoded_separator() {
        for (input, secret) in [
            ("Proxy-Authorization: Bearer hunter2x", "hunter2x"),
            ("X-Authorization: Token hunter2x", "hunter2x"),
            ("my_cookie: theme=light; sessionid=hunter2x", "hunter2x"),
            ("password%3Dhunter2x", "hunter2x"),
            ("api_key%3Ahunter2x", "hunter2x"),
            ("Bearer\nhunter2x", "hunter2x"),
            ("--password\nhunter2x", "hunter2x"),
        ] {
            let shown = redact_secrets(input);
            assert!(!shown.contains(secret), "{input:?} -> {shown:?}");
        }
        // Plan paths use the canonical invisible-format set.
        for c in ['\u{2800}', '\u{00ad}', '\u{ffa0}', '\u{fff9}', '\u{e0001}'] {
            let plan = Plan {
                action: "files.copy".into(),
                description: "copy".into(),
                mutates: true,
                requires_confirmation: true,
                paths: vec![PathBuf::from(format!("a{c}b"))],
            };
            assert!(plan.validate().is_err(), "{c:?}");
        }
    }

    #[test]
    fn error_safe_message_hides_paths_and_secrets() {
        let e = AgentError::OutsideRoot {
            path: PathBuf::from("/home/alice/.ssh/id_rsa"),
        };
        assert!(!e.safe_message().contains("alice"));
        let e = AgentError::Io {
            reason: "open /home/alice/x failed password=hunter2".into(),
        };
        let shown = e.safe_message();
        assert!(
            !shown.contains("alice") && !shown.contains("hunter2"),
            "{shown}"
        );
        assert!(e.is_retryable());
        assert!(!AgentError::Expired.is_retryable());
    }
}

#[cfg(test)]
mod proof86_tests {
    use super::*;
    use crate::AuditOutcome;

    #[test]
    fn proof86_redaction_split_and_encoded_keys() {
        for (input, secret) in [
            ("pass\u{200b}word=hunter2x done", "hunter2x"),
            ("pass%77ord=hunter2x done", "hunter2x"),
            ("api%5fkey=hunter2x done", "hunter2x"),
            ("password := hunter2x done", "hunter2x"),
            ("password => hunter2x done", "hunter2x"),
            ("Cookie2: $Version=1; sessionid=hunter2x", "hunter2x"),
            (
                "key AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ end",
                "AGE-SECRET-KEY",
            ),
            ("oauth ya29.AHES6ZRnQ_hunter2x end", "ya29."),
            ("hook whsec_hunter2x123456 end", "whsec_"),
            ("path /var/home/alice/secret", "alice"),
            ("owner ~alice", "alice"),
            ("owner ~alice: files", "alice"),
        ] {
            let shown = redact_secrets(input);
            assert!(!shown.contains(secret), "{input:?} -> {shown:?}");
        }
        assert_eq!(redact_secrets("about ~5 minutes"), "about ~5 minutes");
    }

    #[test]
    fn proof86_invisible_set_parity() {
        for c in [
            '\u{180e}',
            '\u{13430}',
            '\u{fdd0}',
            '\u{fff0}',
            '\u{fffe}',
            '\u{1fffe}',
        ] {
            assert!(is_invisible_format_char(c), "{c:?}");
            assert!(validate_bounded_text("x", &format!("a{c}b"), 16).is_err());
        }
    }

    #[test]
    fn proof86_action_id_segment_shape() {
        for bad in [
            "-files.copy",
            "files.-copy",
            "files.copy-",
            "files._copy",
            "_files.copy",
        ] {
            assert!(validate_action_id(bad).is_err(), "{bad}");
        }
        for ok in ["files.read_text", "oauth2.token", "bus.actions"] {
            assert!(validate_action_id(ok).is_ok(), "{ok}");
        }
    }

    #[test]
    fn proof86_zero_digest_and_audit_coherence() {
        assert!(ConfirmationRecord::issue("session-1", [0; 32], 1_000, 120).is_err());
        let mut e = AuditEntry::new(7, "files.copy", "ok".into(), true, "");
        e.outcome = AuditOutcome::Denied;
        assert!(!e.redacted().ok, "denied entry must not read ok");
        e.outcome = AuditOutcome::Completed;
        e.ok = false;
        assert!(e.redacted().ok, "completed entry must read ok");
    }
}

#[cfg(test)]
mod proof122_tests {
    use super::*;
    use crate::Plan;
    use std::path::PathBuf;

    #[test]
    fn proof122_bounded_text_rejects_unicode_space_impersonators() {
        for c in [
            '\u{00a0}', '\u{1680}', '\u{2003}', '\u{202f}', '\u{205f}', '\u{3000}',
        ] {
            assert!(
                validate_bounded_text("field", &format!("a{c}b"), 64).is_err(),
                "U+{:04X} accepted",
                c as u32
            );
        }
        assert!(validate_bounded_text("field", "a b", 64).is_ok());
        // A mutating plan description padded with a no-break
        // space must not reach the approver as plain text.
        let plan = Plan {
            action: "files.copy".into(),
            description: "Copy\u{00a0}file".into(),
            mutates: true,
            requires_confirmation: true,
            paths: vec![PathBuf::from("/tmp/x")],
        };
        assert!(plan.validate().is_err());
    }

    #[test]
    fn proof122_rate_window_nonpositive_window_denies() {
        for window_secs in [0, -60] {
            let mut window = RateWindow::new(window_secs, 5, 1_000);
            assert!(
                window.admit(1_000).is_err(),
                "window {window_secs}s silently repaired into a live limiter"
            );
            assert!(window.admit(2_000).is_err());
        }
        let mut window = RateWindow::new(60, 1, 1_000);
        assert!(window.admit(1_000).is_ok());
    }

    #[test]
    fn proof122_redacted_audit_hash_must_be_canonical_digest() {
        let mut e = AuditEntry::new(7, "files.copy", "ok".into(), true, "");
        for bad in [&"A".repeat(64), &"0".repeat(64), "0000", "AB12CD"] {
            e.hash = Some(bad.to_string());
            assert_eq!(e.redacted().hash, None, "hash {bad:?} persisted");
        }
        e.hash = Some("a".repeat(64));
        assert_eq!(e.redacted().hash.as_deref(), Some("a".repeat(64).as_str()));
    }

    #[test]
    fn proof122_redaction_scheme_and_unicode_space_separators() {
        for text in [
            "auth: Bearer hunter2xyz",
            "token: Basic hunter2xyz",
            "password\u{00a0}=hunter2xyz",
            "password=\u{00a0}hunter2xyz",
            "--password\u{2003}hunter2xyz",
        ] {
            let shown = redact_secrets(text);
            assert!(!shown.contains("hunter2xyz"), "{text:?} -> {shown}");
        }
        // Ordinary prose survives.
        assert_eq!(redact_secrets("the news today"), "the news today");
    }
}

#[cfg(test)]
mod proof129_tests {
    use super::*;

    #[test]
    fn proof129_redaction_fullwidth_and_combining_keys() {
        for text in [
            // Fullwidth key and/or separator render as the ASCII
            // assignment (sensitive-name detection already folds
            // fullwidth; redaction must not leak the same key).
            "\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}=hunter2xyz",
            "password\u{ff1d}hunter2xyz",
            "\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}\u{ff1d}hunter2xyz",
            "pass\u{ff57}ord=hunter2xyz",
            "\u{ff41}\u{ff50}\u{ff49}\u{ff3f}\u{ff4b}\u{ff45}\u{ff59}: hunter2xyz",
            "\u{ff42}\u{ff45}\u{ff41}\u{ff52}\u{ff45}\u{ff52} hunter2xyz",
            // Combining marks do not change the key a human reads.
            "pass\u{301}word=hunter2xyz",
            "passwo\u{308}rd: hunter2xyz",
            "api\u{301}_key=hunter2xyz",
            "--pass\u{301}word hunter2xyz",
        ] {
            let shown = redact_secrets(text);
            assert!(!shown.contains("hunter2xyz"), "{text:?} -> {shown}");
        }
        // Ordinary fullwidth / accented prose survives.
        assert_eq!(
            redact_secrets("\u{ff48}\u{ff45}\u{ff4c}\u{ff4c}\u{ff4f} world"),
            "\u{ff48}\u{ff45}\u{ff4c}\u{ff4c}\u{ff4f} world"
        );
        assert_eq!(
            redact_secrets("cafe\u{301} notes today"),
            "cafe\u{301} notes today"
        );
    }
}

#[cfg(test)]
mod proof164_tests {
    use super::*;
    use crate::is_sensitive_file_name;

    #[test]
    fn proof164_script_combining_marks_do_not_split_secret_keys() {
        for text in [
            // Hebrew point, Arabic fatha, Devanagari nukta,
            // Thai mai han-akat, Tibetan vowel sign: script
            // combining marks decorate the key letter a human
            // reads, exactly like U+0301 already handled.
            "pass\u{05b0}word=hunter2xyz",
            "pass\u{064e}word=hunter2xyz",
            "pass\u{093c}word=hunter2xyz",
            "pass\u{0e31}word=hunter2xyz",
            "api\u{0f71}_key=hunter2xyz",
            "--pass\u{05b0}word hunter2xyz",
        ] {
            let shown = redact_secrets(text);
            assert!(!shown.contains("hunter2xyz"), "{text:?} -> {shown}");
        }
        for name in [".e\u{05b0}nv", "id\u{064e}_rsa", "cred\u{093c}entials.json"] {
            assert!(is_sensitive_file_name(name), "{name:?} benign");
        }
        // Benign marked prose / names survive.
        assert_eq!(
            redact_secrets("cafe\u{05b0} notes today"),
            "cafe\u{05b0} notes today"
        );
        assert!(!is_sensitive_file_name("cafe\u{05b0}.txt"));
    }

    #[test]
    fn proof164_xml_secret_shapes_redact_whole() {
        for text in [
            // Fullwidth angle brackets / tag name render as the
            // XML shape the ASCII path already redacts.
            "\u{ff1c}password\u{ff1e}hunter2xyz\u{ff1c}/password\u{ff1e}",
            "<\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}>hunter2xyz</password>",
            "\u{ff1c}\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}\u{ff1e}hunter2xyz",
            // Attributes, spacing, and namespace prefixes are
            // the same element carrying the same secret text.
            "<password type=\"x\">hunter2xyz</password>",
            "<password note='a>b'>hunter2xyz</password>",
            "<password >hunter2xyz</password>",
            "<ns:password>hunter2xyz</ns:password>",
            "<password value=\"hunter2xyz\"/>",
            "<password value=\"hunter2xyz\">x</password>",
        ] {
            let shown = redact_secrets(text);
            assert!(!shown.contains("hunter2xyz"), "{text:?} -> {shown}");
        }
        // Benign elements survive untouched.
        assert_eq!(
            redact_secrets("<username>bob</username>"),
            "<username>bob</username>"
        );
        assert_eq!(
            redact_secrets("<passwordless>enabled</passwordless>"),
            "<passwordless>enabled</passwordless>"
        );
    }
}
