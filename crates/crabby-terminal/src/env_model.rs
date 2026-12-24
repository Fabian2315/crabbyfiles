//! Environment-variable model for profile spawn (Leap-7).
//!
//! A terminal profile that cannot set environment variables
//! forces users into wrapper scripts; one that sets them by
//! string interpolation (`export {k}={v}`) is an injection
//! channel, and one that *shows* them naively leaks the
//! `*_TOKEN` someone put in a profile into screenshots, agent
//! reads and bug reports. `session.rs` currently forces only
//! `TERM`/`COLORTERM` and inherits the rest wholesale.
//!
//! This module is the bounded, pure data layer underneath a
//! per-profile environment editor:
//!
//! - [`EnvSet`]: ordered, deduplicated `KEY=value` pairs with
//!   name validation (POSIX names, plus the Windows
//!   case-insensitive collision rule), value caps, and
//!   layering ([`EnvSet::overlay`]: base → profile → session,
//!   later wins, removals via [`EnvSet::unset`]).
//! - [`parse_dotenv`]: the `KEY=value` file dialect users
//!   already have (quotes, `export ` prefix, comments, escapes
//!   in double quotes) with per-line errors, never a panic and
//!   never partial silent success — every bad line is reported.
//! - [`EnvSet::redacted`]: display/agent-safe view where
//!   secret-looking values are masked by name pattern *and*
//!   by value shape (long high-entropy tokens), because names
//!   lie (`MY_SETTING=ghp_…`).
//! - Serialisers per shell ([`EnvSet::to_shell`]) that quote
//!   through `drop_quote`, so a value containing `$(…)` stays
//!   inert when a user pastes the export block, plus a
//!   NUL-separated block form for `execve`/CreateProcess.
//! - [`PathList`]: `PATH`-style list editing (prepend/append/
//!   remove/dedupe) with the empty-entry-means-cwd trap called
//!   out instead of silently honoured.
//!
//! Nothing here reads the process environment or spawns
//! anything; callers inject pairs.

use crate::drop_quote::{quote_value, ShellDialect};

/// Most variables one set may hold.
pub const MAX_ENV_VARS: usize = 512;
/// Longest variable name, bytes.
pub const MAX_NAME_BYTES: usize = 128;
/// Longest value, bytes.
pub const MAX_VALUE_BYTES: usize = 8192;
/// Longest dotenv input accepted, bytes.
pub const MAX_DOTENV_BYTES: usize = 256 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnvError {
    InvalidName(String),
    ValueTooLarge { name: String, bytes: usize },
    TooManyVars,
    ControlInValue { name: String },
}

impl std::fmt::Display for EnvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidName(n) => write!(f, "invalid environment variable name: {n:?}"),
            Self::ValueTooLarge { name, bytes } => {
                write!(
                    f,
                    "value for {name} is {bytes} bytes (cap {MAX_VALUE_BYTES})"
                )
            }
            Self::TooManyVars => write!(f, "too many environment variables (cap {MAX_ENV_VARS})"),
            Self::ControlInValue { name } => {
                write!(f, "value for {name} contains NUL/control characters")
            }
        }
    }
}
impl std::error::Error for EnvError {}

/// POSIX portable name: `[A-Za-z_][A-Za-z0-9_]*`. Windows also
/// allows a few extra characters in practice, but a profile
/// that only works on one OS is a portability bug, so the
/// portable set is the rule everywhere.
pub fn valid_env_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn check_value(name: &str, value: &str) -> Result<(), EnvError> {
    if value.len() > MAX_VALUE_BYTES {
        return Err(EnvError::ValueTooLarge {
            name: name.to_string(),
            bytes: value.len(),
        });
    }
    // Newlines are legal in env values on POSIX; NUL never is,
    // and other C0 controls are a display/log injection risk
    // with no legitimate profile use. Tab is allowed.
    // Spoof-format characters (bidi overrides, tag characters,
    // …) are the same injection in display form: a value shown
    // in a profile editor or exported block must render as what
    // it is (proof round 7).
    if value.chars().any(|c| {
        (c.is_control() && c != '\t' && c != '\n')
            || c == '\u{7f}'
            || crate::proof3::is_spoof_format(c)
    }) {
        return Err(EnvError::ControlInValue {
            name: name.to_string(),
        });
    }
    Ok(())
}

/// Name as stored in an [`EnvError::InvalidName`]: bounded and
/// with control/spoof characters neutralised, so an error
/// message can never echo hostile bytes into a log or status
/// bar (proof round 7).
fn error_name(name: &str) -> String {
    name.chars()
        .take(64)
        .map(|c| {
            if c.is_control() || crate::proof3::is_spoof_format(c) {
                '?'
            } else {
                c
            }
        })
        .collect()
}

/// Is this name secret-looking? Substring match on the
/// uppercased name, the way every leak scanner does it.
pub fn name_looks_secret(name: &str) -> bool {
    // Over-cap names cannot be valid env names; mask
    // rather than scan/copy them whole (proof16 supp.).
    if name.len() > MAX_NAME_BYTES {
        return true;
    }
    let upper = name.to_ascii_uppercase();
    // Whole `_`-separated segments: `KEY`, `DB_PASS` and
    // `PGPASSWORD` (via the PASSWORD needle below) are the
    // shapes the old `_KEY`/`KEY_` needles missed, while a
    // segment check keeps `MONKEY`/`KEYBOARD` unredacted
    // (proof round 7).
    if upper.split('_').any(|segment| {
        matches!(
            segment,
            "KEY"
                | "PASS"
                | "PWD"
                | "TOKEN"
                | "SECRET"
                | "SALT"
                | "DSN"
                | "BEARER"
                // Bare PASSPHRASE matched no needle before:
                // PASS_/ _PASS / ends-PASS all miss it, so
                // the value leaked through redacted()
                // (proof16 supplement).
                | "PASSPHRASE"
                | "KEYSTORE"
                | "KEYFILE"
                | "MNEMONIC"
                | "SEED"
                | "HMAC"
                | "OTP"
                | "PIN"
        )
    }) {
        return true;
    }
    if upper.ends_with("PASS") || upper.contains("PASS_") || upper.contains("_PASS") {
        return true;
    }
    [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "API_KEY",
        "APIKEY",
        "PRIVATE",
        "CREDENTIAL",
        "AUTH",
        "SESSION",
        "COOKIE",
        "CERT",
        "BEARER",
        // Connection strings carry the password in the value
        // even when the name says nothing about secrets.
        "DATABASE_URL",
        "PASSPHRASE",
        "MNEMONIC",
        "_KEY",
        "KEY_",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
}

/// Does the *value* look like a credential regardless of name?
/// Known token prefixes plus a conservative entropy heuristic:
/// long, no spaces, mixed character classes.
pub fn value_looks_secret(value: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "github_pat_",
        "sk-",
        "sk_live_",
        "rk_live_",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "glpat-",
        "hf_",
        "npm_",
        "pypi-",
        "dop_v1_",
        "shpat_",
        "AKIA",
        "AIza",
        "-----BEGIN",
        "eyJ",
    ];
    // Over-cap values cannot live in an EnvSet; mask
    // rather than lowercase/scan them whole.
    if value.len() > MAX_VALUE_BYTES {
        return true;
    }
    // Leading whitespace and prefix case are spelling, not a
    // different value: `  ghp_…` and `SK-…` leaked past the
    // exact-prefix check (proof round 7).
    // Surrounding quotes are spelling too (proof23).
    let trimmed = value
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .trim_start();
    let lower = trimmed.to_ascii_lowercase();
    if PREFIXES
        .iter()
        .any(|p| lower.starts_with(&p.to_ascii_lowercase()))
    {
        return true;
    }
    // An Authorization header value pasted into a profile.
    // Any whitespace after the scheme, not only a space:
    // a tab evaded the check (proof25).
    let auth_value = |scheme: &str| {
        lower
            .strip_prefix(scheme)
            .is_some_and(|rest| rest.starts_with(char::is_whitespace) && rest.trim().len() >= 8)
    };
    if auth_value("bearer") || auth_value("basic") {
        return true;
    }
    // A URL with a password in the userinfo
    // (`scheme://user:pass@host/…`) is a credential whatever
    // the variable is called.
    if let Some((_, after_scheme)) = trimmed.split_once("://") {
        let authority = after_scheme
            .split(['/', '?', '#'])
            .next()
            .unwrap_or(after_scheme);
        if let Some((userinfo, _host)) = authority.rsplit_once('@') {
            // Token-as-username (ghp_...@host) is the
            // standard clone-URL credential (proof23);
            // any non-empty userinfo masks.
            if !userinfo.is_empty() {
                return true;
            }
        }
        // Credential-looking query parameters (proof23).
        if let Some((_, query)) = after_scheme.split_once('?') {
            let query = query.split('#').next().unwrap_or(query);
            for pair in query.split('&') {
                if let Some((name, val)) = pair.split_once('=') {
                    let name = name.to_ascii_lowercase();
                    if !val.is_empty()
                        && [
                            "api_key", "apikey", "token", "password", "passwd", "secret", "auth",
                            "key",
                        ]
                        .iter()
                        .any(|n| name == *n || name.ends_with(&format!("_{n}")))
                    {
                        return true;
                    }
                }
            }
        }
    }
    // Embedded credential assignments under an innocuous
    // name (proof24): connection strings
    // (AccountKey=...), presigned URLs
    // (?X-Amz-Signature=...) and fragment tokens
    // (#access_token=...) failed the entropy charset and
    // their parameter names were not checked.
    // Comma (ADO.NET) and whitespace (libpq) are the
    // other connection-string dialects (proof25).
    for pair in
        trimmed.split(|c: char| matches!(c, ';' | '&' | '#' | '?' | ',') || c.is_whitespace())
    {
        if let Some((name, val)) = pair.split_once('=') {
            let name = name
                .trim()
                .trim_start_matches(|c: char| !c.is_ascii_alphanumeric())
                .to_ascii_lowercase();
            let credential_name = name == "key"
                || name == "auth"
                || name.ends_with("_key")
                || [
                    "password",
                    "passwd",
                    "secret",
                    "token",
                    "signature",
                    "credential",
                    "accountkey",
                    "apikey",
                    "api_key",
                ]
                .iter()
                .any(|n| name.contains(n));
            if credential_name && !val.trim().is_empty() {
                return true;
            }
        }
    }
    if value.len() < 32 || value.contains(char::is_whitespace) {
        return false;
    }
    // Long pure-hex is a key/digest shape with only two
    // character classes; the entropy heuristic below
    // required three and let it through (proof16 supp.).
    if trimmed.len() >= 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    let classes = [
        value.chars().any(|c| c.is_ascii_lowercase()),
        value.chars().any(|c| c.is_ascii_uppercase()),
        value.chars().any(|c| c.is_ascii_digit()),
        value
            .chars()
            .any(|c| matches!(c, '+' | '/' | '=' | '-' | '_' | '.')),
    ]
    .iter()
    .filter(|b| **b)
    .count();
    classes >= 3
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_' | '.'))
}

/// Masked display form: never any substring of the secret.
pub fn mask_value(value: &str) -> String {
    if value.is_empty() {
        "(empty)".to_string()
    } else {
        format!("•••• ({} chars, hidden)", value.chars().count())
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct EnvSet {
    // Insertion-ordered; lookup is linear but capped at 512.
    vars: Vec<(String, String)>,
    /// Names explicitly removed by an overlay layer (so a
    /// profile can *unset* an inherited variable).
    unsets: Vec<String>,
}

/// Debug shows names/counts only, never values
/// (proof15): derived Debug printed every value,
/// including secrets the module elsewhere masks, into
/// any log/audit dump.
impl std::fmt::Debug for EnvSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvSet")
            .field(
                "vars",
                &self
                    .vars
                    .iter()
                    .map(|(k, v)| (k, mask_value(v)))
                    .collect::<Vec<_>>(),
            )
            .field("unsets", &self.unsets)
            .finish()
    }
}

/// Outcome of [`EnvSet::overlay`]: names that changed, and
/// names that could not be applied at the caps. A non-empty
/// `dropped` means the overlay was refused atomically —
/// nothing was applied — rather than half-applied with the
/// drops silent (proof16 supplement).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OverlayReport {
    pub changed: Vec<String>,
    pub dropped: Vec<String>,
}

impl EnvSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_pairs<'a>(
        pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, EnvError> {
        let mut set = Self::new();
        for (k, v) in pairs {
            set.set(k, v)?;
        }
        Ok(set)
    }

    pub fn len(&self) -> usize {
        self.vars.len()
    }
    pub fn is_empty(&self) -> bool {
        self.vars.is_empty()
    }
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.vars.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }
    pub fn unsets(&self) -> &[String] {
        &self.unsets
    }

    /// Case-insensitive lookup option for Windows semantics:
    /// `Path` and `PATH` are the same variable there, and a
    /// profile defining both is a bug this surfaces.
    fn position(&self, name: &str, case_insensitive: bool) -> Option<usize> {
        self.vars.iter().position(|(k, _)| {
            if case_insensitive {
                k.eq_ignore_ascii_case(name)
            } else {
                k == name
            }
        })
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.position(name, false).map(|i| self.vars[i].1.as_str())
    }
    pub fn get_ci(&self, name: &str) -> Option<&str> {
        self.position(name, true).map(|i| self.vars[i].1.as_str())
    }

    pub fn set(&mut self, name: &str, value: &str) -> Result<(), EnvError> {
        if !valid_env_name(name) {
            return Err(EnvError::InvalidName(error_name(name)));
        }
        check_value(name, value)?;
        match self.position(name, false) {
            Some(i) => self.vars[i].1 = value.to_string(),
            None => {
                if self.vars.len() >= MAX_ENV_VARS {
                    // Refused before any state changes: the
                    // old order cleared a recorded unset even
                    // when the set itself was refused.
                    return Err(EnvError::TooManyVars);
                }
                self.vars.push((name.to_string(), value.to_string()));
            }
        }
        self.unsets.retain(|u| u != name);
        Ok(())
    }

    /// Record an explicit removal (applied by `overlay`).
    pub fn unset(&mut self, name: &str) -> Result<(), EnvError> {
        if !valid_env_name(name) {
            return Err(EnvError::InvalidName(error_name(name)));
        }
        // The unset list is capped like the var list: a
        // scripted unset loop grew it without limit (proof
        // round 7). Refuse before mutating anything.
        if !self.unsets.iter().any(|u| u == name) && self.unsets.len() >= MAX_ENV_VARS {
            return Err(EnvError::TooManyVars);
        }
        self.vars.retain(|(k, _)| k != name);
        if !self.unsets.iter().any(|u| u == name) {
            self.unsets.push(name.to_string());
        }
        Ok(())
    }

    /// Layer `other` over `self`: other's sets win, other's
    /// unsets remove. Returns what changed and what was
    /// dropped at the caps; if anything would drop, the
    /// overlay is refused atomically (nothing applied), so
    /// a removal is never applied without its record (which
    /// resurrected the variable on the next overlay) and a
    /// set is never silently lost (proof16 supplement).
    /// `case_insensitive` applies Windows collision
    /// semantics to the merge.
    pub fn overlay(&mut self, other: &EnvSet, case_insensitive: bool) -> OverlayReport {
        // Snapshot only when the caps could bind.
        let backup = if self.vars.len() + other.vars.len() > MAX_ENV_VARS
            || self.unsets.len() + other.unsets.len() > MAX_ENV_VARS
        {
            Some(self.clone())
        } else {
            None
        };
        let mut report = OverlayReport::default();
        for name in &other.unsets {
            let before = self.vars.len();
            self.vars.retain(|(k, _)| {
                if case_insensitive {
                    !k.eq_ignore_ascii_case(name)
                } else {
                    k != name
                }
            });
            // Record the removal in our own unset list too:
            // otherwise overlaying this result onto a base
            // that still has the variable resurrects it
            // (proof round 7). Bounded by the same cap.
            let recorded = self.unsets.iter().any(|u| {
                if case_insensitive {
                    u.eq_ignore_ascii_case(name)
                } else {
                    u == name
                }
            });
            if !recorded {
                if self.unsets.len() < MAX_ENV_VARS {
                    self.unsets.push(name.clone());
                } else {
                    report.dropped.push(name.clone());
                }
            }
            if self.vars.len() != before {
                report.changed.push(name.clone());
            }
        }
        for (k, v) in &other.vars {
            let applied = match self.position(k, case_insensitive) {
                Some(i) => {
                    if self.vars[i].1 != *v || self.vars[i].0 != *k {
                        report.changed.push(k.clone());
                    }
                    self.vars[i] = (k.clone(), v.clone());
                    if case_insensitive
                        && self
                            .vars
                            .iter()
                            .enumerate()
                            .any(|(j, (name, _))| j != i && name.eq_ignore_ascii_case(k))
                    {
                        if !report.changed.iter().any(|c| c == k) {
                            report.changed.push(k.clone());
                        }
                        // Other CI duplicates are stale copies
                        // of the same variable: exporting both
                        // lets last-wins consumers see the old
                        // value get_ci no longer reports
                        // (proof 19).
                        let mut idx = 0usize;
                        self.vars.retain(|(name, _)| {
                            let keep = idx == i || !name.eq_ignore_ascii_case(k);
                            idx += 1;
                            keep
                        });
                    }
                    true
                }
                None => {
                    if self.vars.len() < MAX_ENV_VARS {
                        self.vars.push((k.clone(), v.clone()));
                        report.changed.push(k.clone());
                        true
                    } else {
                        report.dropped.push(k.clone());
                        false
                    }
                }
            };
            if applied {
                // A set in the overlay cancels an earlier
                // recorded removal of the same name.
                self.unsets.retain(|u| {
                    if case_insensitive {
                        !u.eq_ignore_ascii_case(k)
                    } else {
                        u != k
                    }
                });
            }
        }
        if !report.dropped.is_empty() {
            if let Some(backup) = backup {
                *self = backup;
                report.changed.clear();
            }
        }
        report
    }

    /// Names defined twice under case-insensitive comparison
    /// (a Windows-only collision worth warning about anywhere).
    pub fn case_collisions(&self) -> Vec<String> {
        let mut seen: Vec<String> = Vec::new();
        let mut collisions = Vec::new();
        for (k, _) in &self.vars {
            let upper = k.to_ascii_uppercase();
            if seen.contains(&upper) {
                if !collisions.contains(&upper) {
                    collisions.push(upper);
                }
            } else {
                seen.push(upper);
            }
        }
        collisions
    }

    /// Display/agent-safe pairs: secret-looking names or values
    /// masked, everything else verbatim.
    pub fn redacted(&self) -> Vec<(String, String)> {
        self.vars
            .iter()
            .map(|(k, v)| {
                if name_looks_secret(k) || value_looks_secret(v) {
                    (k.clone(), mask_value(v))
                } else {
                    (k.clone(), v.clone())
                }
            })
            .collect()
    }

    pub fn secret_count(&self) -> usize {
        self.vars
            .iter()
            .filter(|(k, v)| name_looks_secret(k) || value_looks_secret(v))
            .count()
    }

    /// Diff against another set: (added, removed, changed)
    /// names, sorted. Values are never included.
    pub fn diff_names(&self, other: &EnvSet) -> (Vec<String>, Vec<String>, Vec<String>) {
        let mut added = Vec::new();
        let mut removed = Vec::new();
        let mut changed = Vec::new();
        for (k, v) in &other.vars {
            match self.get(k) {
                None => added.push(k.clone()),
                Some(old) if old != v => changed.push(k.clone()),
                _ => {}
            }
        }
        for (k, _) in &self.vars {
            if other.get(k).is_none() {
                removed.push(k.clone());
            }
        }
        added.sort();
        removed.sort();
        changed.sort();
        (added, removed, changed)
    }

    /// Shell block that sets these variables, quoted inertly.
    /// `redact_secrets` masks secret values (for docs/logs);
    /// the unredacted form is for the user's own paste only.
    pub fn to_shell(&self, dialect: ShellDialect, redact_secrets: bool) -> String {
        let mut out = String::new();
        for (k, v) in &self.vars {
            let secret = name_looks_secret(k) || value_looks_secret(v);
            let shown = if redact_secrets && secret {
                mask_value(v)
            } else {
                v.clone()
            };
            match dialect {
                ShellDialect::Posix => {
                    out.push_str(&format!("export {k}={}\n", quote_value(&shown, dialect)));
                }
                ShellDialect::Fish => {
                    out.push_str(&format!("set -gx {k} {}\n", quote_value(&shown, dialect)));
                }
                ShellDialect::PowerShell => {
                    out.push_str(&format!("$env:{k} = {}\n", quote_value(&shown, dialect)));
                }
                ShellDialect::Cmd => {
                    // `set "K=V"` is the only cmd form that
                    // survives spaces/& in the value. It does
                    // not survive a raw newline, %VAR% / !VAR!
                    // expansion, or a quote, and cmd has no
                    // inert quoting for them. proof21: refuse
                    // the line visibly instead of silently
                    // rewriting the value into a different one.
                    if shown.contains(['"', '%', '!', '\n', '\r']) {
                        out.push_str(&format!(
                            "rem crabby: {k} refused (value not representable in cmd)\n"
                        ));
                    } else {
                        out.push_str(&format!("set \"{k}={shown}\"\n"));
                    }
                }
            }
        }
        for name in &self.unsets {
            match dialect {
                ShellDialect::Posix => out.push_str(&format!("unset {name}\n")),
                ShellDialect::Fish => out.push_str(&format!("set -e {name}\n")),
                ShellDialect::PowerShell => out.push_str(&format!(
                    "Remove-Item Env:{name} -ErrorAction SilentlyContinue\n"
                )),
                ShellDialect::Cmd => out.push_str(&format!("set \"{name}=\"\n")),
            }
        }
        out
    }

    /// `KEY=value\0KEY=value\0\0` block for execve/CreateProcess.
    pub fn to_nul_block(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (k, v) in &self.vars {
            out.extend_from_slice(k.as_bytes());
            out.push(b'=');
            out.extend_from_slice(v.as_bytes());
            out.push(0);
        }
        out.push(0);
        out
    }

    /// dotenv serialisation (round-trips through `parse_dotenv`,
    /// including explicit unsets, written as
    /// `# crabby-unset: NAME` comments — inert to other dotenv
    /// readers, honoured by ours).
    pub fn to_dotenv(&self, redact_secrets: bool) -> String {
        let mut out = String::new();
        for name in &self.unsets {
            out.push_str(&format!("# crabby-unset: {name}\n"));
        }
        for (k, v) in &self.vars {
            let secret = name_looks_secret(k) || value_looks_secret(v);
            if redact_secrets && secret {
                // Quoted: the mask contains spaces, and
                // unquoted it was a line our own parser
                // refuses — a redacted export was not a
                // loadable file (proof round 7).
                out.push_str(&format!("{k}=\"{}\"\n", mask_value(v)));
            } else if v.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':' | '@' | '+')
            }) && !v.is_empty()
            {
                out.push_str(&format!("{k}={v}\n"));
            } else {
                let escaped = v
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('\n', "\\n")
                    .replace('\t', "\\t")
                    .replace('$', "\\$");
                out.push_str(&format!("{k}=\"{escaped}\"\n"));
            }
        }
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DotenvReport {
    pub set: EnvSet,
    /// (1-based line, reason) for every rejected line.
    pub errors: Vec<(usize, String)>,
    /// Names that were defined more than once (last wins).
    pub duplicates: Vec<String>,
}

/// Parse dotenv text. Supported: blank lines, `#` comments,
/// optional `export `, single-quoted (literal), double-quoted
/// (`\n \t \\ \" \$` escapes), unquoted (trailing comment after
/// whitespace stripped), empty values. `${VAR}` expansion is
/// deliberately *not* performed — a profile file must not
/// silently pull host secrets in by reference; the literal
/// text is kept and the caller can warn.
pub fn parse_dotenv(text: &str) -> DotenvReport {
    let mut report = DotenvReport {
        set: EnvSet::new(),
        errors: Vec::new(),
        duplicates: Vec::new(),
    };
    if text.len() > MAX_DOTENV_BYTES {
        report
            .errors
            .push((0, format!("input exceeds {MAX_DOTENV_BYTES} bytes")));
        return report;
    }
    // A BOM from a Windows editor must not refuse the first
    // variable (same rule as the session file).
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if let Some(name) = line.strip_prefix("# crabby-unset:") {
            let name = name.trim();
            if let Err(e) = report.set.unset(name) {
                report.errors.push((line_no, e.to_string()));
            }
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // `export` followed by any whitespace (a tab is
        // ordinary editor output), not just one space.
        let line = match line.strip_prefix("export") {
            Some(rest) if rest.starts_with(char::is_whitespace) => rest.trim_start(),
            _ => line,
        };
        let Some(eq) = line.find('=') else {
            report.errors.push((line_no, "no '=' in line".to_string()));
            continue;
        };
        let name = line[..eq].trim();
        let raw_value = line[eq + 1..].trim();
        let value = match parse_dotenv_value(raw_value) {
            Ok(v) => v,
            Err(why) => {
                report.errors.push((line_no, why.to_string()));
                continue;
            }
        };
        // A duplicate is recorded only when the later
        // definition actually applied: a refused redefinition
        // (bad value, cap) is an error, not a successful
        // duplicate (proof round 7).
        let existed = report.set.get(name).is_some();
        match report.set.set(name, &value) {
            Ok(()) => {
                if existed && !report.duplicates.iter().any(|d| d == name) {
                    report.duplicates.push(name.to_string());
                }
            }
            Err(e) => report.errors.push((line_no, e.to_string())),
        }
    }
    report
}

fn parse_dotenv_value(raw: &str) -> Result<String, &'static str> {
    if let Some(rest) = raw.strip_prefix('\'') {
        // Single-quoted: literal until the closing quote; only
        // a comment may follow.
        let end = rest.find('\'').ok_or("unterminated single-quoted value")?;
        let tail = rest[end + 1..].trim();
        if !tail.is_empty() && !tail.starts_with('#') {
            return Err("trailing characters after quoted value");
        }
        return Ok(rest[..end].to_string());
    }
    if let Some(rest) = raw.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        loop {
            match chars.next() {
                None => return Err("unterminated double-quoted value"),
                Some('"') => break,
                Some('\\') => match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    Some('$') => out.push('$'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => return Err("unterminated escape in double-quoted value"),
                },
                Some(c) => out.push(c),
            }
            if out.len() > MAX_VALUE_BYTES {
                return Err("value exceeds size cap");
            }
        }
        let tail: String = chars.collect();
        let tail = tail.trim();
        if !tail.is_empty() && !tail.starts_with('#') {
            return Err("trailing characters after quoted value");
        }
        return Ok(out);
    }
    // Unquoted: a ` #` starts a comment.
    let value = match raw.find(" #") {
        Some(idx) => raw[..idx].trim_end(),
        None => raw,
    };
    if value.contains(char::is_whitespace) {
        // dotenv dialects disagree; refuse ambiguity rather
        // than guessing where the value ends.
        return Err("unquoted value contains whitespace (quote it)");
    }
    Ok(value.to_string())
}

/// Most entries a [`PathList`] retains.
pub const MAX_PATH_ENTRIES: usize = 512;
/// Longest single PATH entry retained, bytes.
pub const MAX_PATH_ENTRY_BYTES: usize = 4096;

/// A `PATH`-style separator list with safe editing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathList {
    entries: Vec<String>,
    separator: char,
    /// Input past the entry/entry-size caps was dropped.
    truncated: bool,
}

impl PathList {
    pub fn parse(value: &str, separator: char) -> Self {
        // Bounded parse (proof16 supplement): a hostile
        // PATH collected a million entries, and dedupe
        // over them was quadratic. Drops are signalled
        // via `is_truncated`/`warnings`, never silent.
        let mut entries = Vec::new();
        let mut truncated = false;
        for entry in value.split(separator) {
            if entries.len() >= MAX_PATH_ENTRIES || entry.len() > MAX_PATH_ENTRY_BYTES {
                truncated = true;
                if entries.len() >= MAX_PATH_ENTRIES {
                    break;
                }
                continue;
            }
            entries.push(entry.to_string());
        }
        Self {
            entries,
            separator,
            truncated,
        }
    }
    pub fn posix(value: &str) -> Self {
        Self::parse(value, ':')
    }
    pub fn windows(value: &str) -> Self {
        Self::parse(value, ';')
    }
    pub fn entries(&self) -> &[String] {
        &self.entries
    }
    /// Whether parse/editing dropped entries at the caps.
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }
    /// Empty entries mean "current directory" to execvp — a
    /// classic privilege trap when a profile builds PATH.
    pub fn has_empty_entry(&self) -> bool {
        self.entries.iter().any(|e| e.is_empty())
    }
    pub fn relative_entries(&self) -> Vec<&str> {
        self.entries
            .iter()
            .map(|s| s.as_str())
            .filter(|e| {
                // Unexpanded `~/`, `$VAR/`, `%VAR%\` count as
                // relative: execvp expands none of them, so
                // they are not the absolute paths they look
                // like (proof16 supplement).
                !e.is_empty()
                    && !e.starts_with('/')
                    && !e.starts_with('\\')
                    && !(e.len() >= 3
                        && e.as_bytes()[1] == b':'
                        && matches!(e.as_bytes()[2], b'/' | b'\\'))
            })
            .collect()
    }
    pub fn dedupe(&mut self) -> usize {
        let before = self.entries.len();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        self.entries.retain(|e| {
            // Trailing slash does not make a new directory —
            // except the root itself: "/" and "" both trimmed
            // to the empty key, so dedupe kept the empty
            // (cwd!) entry and dropped the root (proof
            // round 7).
            let trimmed = e.trim_end_matches(['/', '\\']);
            let key = if trimmed.is_empty() && !e.is_empty() {
                e.chars().next().unwrap_or('/').to_string()
            } else {
                trimmed.to_string()
            };
            seen.insert(key)
        });
        before - self.entries.len()
    }
    /// An entry that cannot be one entry: empty (means cwd),
    /// containing the separator (injects extra entries,
    /// including an empty one, on render), over the entry
    /// cap, or carrying control/spoof characters. Refused
    /// silently here because the editing API returns no
    /// `Result`; the list is left unchanged (proof round 7).
    fn entry_refused(&self, entry: &str) -> bool {
        entry.is_empty()
            || entry.len() > MAX_PATH_ENTRY_BYTES
            || entry.contains(self.separator)
            || entry
                .chars()
                .any(|c| c.is_control() || crate::proof3::is_spoof_format(c))
    }
    pub fn prepend(&mut self, entry: &str) {
        if self.entry_refused(entry) {
            return;
        }
        if !self.entries.iter().any(|e| e == entry) && self.entries.len() >= MAX_PATH_ENTRIES {
            self.truncated = true;
            return;
        }
        self.entries.retain(|e| e != entry);
        self.entries.insert(0, entry.to_string());
    }
    pub fn append(&mut self, entry: &str) {
        if self.entry_refused(entry) {
            return;
        }
        if !self.entries.iter().any(|e| e == entry) {
            if self.entries.len() >= MAX_PATH_ENTRIES {
                self.truncated = true;
                return;
            }
            self.entries.push(entry.to_string());
        }
    }
    pub fn remove(&mut self, entry: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e != entry);
        self.entries.len() != before
    }
    pub fn render(&self) -> String {
        self.entries.join(&self.separator.to_string())
    }
    /// Warnings a profile editor should show for this PATH.
    pub fn warnings(&self) -> Vec<&'static str> {
        let mut w = Vec::new();
        if self.truncated {
            w.push("PATH entries past the cap were dropped");
        }
        if self.has_empty_entry() {
            w.push("empty PATH entry means the current directory is searched");
        }
        if !self.relative_entries().is_empty() {
            w.push("relative PATH entries depend on the working directory");
        }
        if self.entries.iter().any(|e| {
            e.chars()
                .any(|c| c.is_control() || crate::proof3::is_spoof_format(c))
        }) {
            w.push("PATH entries contain control or spoof-format characters");
        }
        w
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_get_overlay_unset() {
        let mut base = EnvSet::from_pairs([("A", "1"), ("B", "2"), ("C", "3")]).unwrap();
        let mut profile = EnvSet::new();
        profile.set("B", "20").unwrap();
        profile.set("D", "4").unwrap();
        profile.unset("C").unwrap();
        let changed = base.overlay(&profile, false).changed;
        assert_eq!(base.get("B"), Some("20"));
        assert_eq!(base.get("C"), None);
        assert_eq!(base.get("D"), Some("4"));
        assert_eq!(changed.len(), 3);
    }

    #[test]
    fn name_and_value_validation() {
        let mut s = EnvSet::new();
        assert!(s.set("1BAD", "x").is_err());
        assert!(s.set("HAS-DASH", "x").is_err());
        assert!(s.set("", "x").is_err());
        assert!(s.set("OK_NAME2", "x").is_ok());
        assert!(s.set("X", "a\0b").is_err());
        assert!(s.set("X", "a\x1b[31m").is_err());
        assert!(s.set("X", &"y".repeat(MAX_VALUE_BYTES + 1)).is_err());
        assert!(valid_env_name("_PRIVATE"));
    }

    #[test]
    fn windows_case_collision() {
        let mut s = EnvSet::new();
        s.set("Path", "a").unwrap();
        s.set("PATH", "b").unwrap();
        assert_eq!(s.case_collisions(), vec!["PATH".to_string()]);
        assert_eq!(s.get_ci("path"), Some("a")); // first wins for lookup
        let mut other = EnvSet::new();
        other.set("pAtH", "c").unwrap();
        s.overlay(&other, true);
        // Proof 19: the stale CI duplicate is removed, not
        // exported alongside the new value.
        assert_eq!(s.len(), 1);
    }

    #[test]
    fn dotenv_parsing_and_errors() {
        let report = parse_dotenv(
            "# comment\nexport A=1\nB='literal $HOME'\nC=\"line\\nbreak\"\nD=plain # note\nE=\nBAD LINE\n1X=no\nF=\"unterminated\nA=2\n",
        );
        assert_eq!(report.set.get("A"), Some("2"));
        assert_eq!(report.set.get("B"), Some("literal $HOME"));
        assert_eq!(report.set.get("C"), Some("line\nbreak"));
        assert_eq!(report.set.get("D"), Some("plain"));
        assert_eq!(report.set.get("E"), Some(""));
        assert_eq!(report.errors.len(), 3);
        assert_eq!(report.duplicates, vec!["A".to_string()]);
    }

    #[test]
    fn dotenv_round_trip() {
        let mut s = EnvSet::new();
        s.set("PLAIN", "/usr/bin").unwrap();
        s.set("SPACY", "a b $c \"d\"").unwrap();
        s.set("EMPTY", "").unwrap();
        let text = s.to_dotenv(false);
        let back = parse_dotenv(&text);
        assert!(back.errors.is_empty(), "{text} -> {:?}", back.errors);
        assert_eq!(back.set, s);
    }

    #[test]
    fn redaction_by_name_and_shape() {
        let mut s = EnvSet::new();
        s.set("EDITOR", "vim").unwrap();
        s.set("GITHUB_TOKEN", "abc").unwrap();
        s.set("MY_SETTING", "ghp_1234567890abcdefghij").unwrap();
        s.set("LONG_RANDOM", "aB3dEf6hIjKlMnOpQrStUvWxYz0123456789")
            .unwrap();
        let red = s.redacted();
        assert_eq!(red[0].1, "vim");
        assert!(red[1].1.contains("hidden"));
        assert!(red[2].1.contains("hidden"));
        assert!(red[3].1.contains("hidden"));
        assert_eq!(s.secret_count(), 3);
        // A long path is not a secret.
        assert!(!value_looks_secret(
            "/home/user/some/very/long/path/to/a/project"
        ));
        assert!(!name_looks_secret("EDITOR"));
        assert!(name_looks_secret("AWS_SECRET_ACCESS_KEY"));
    }

    #[test]
    fn shell_serialisation_is_inert() {
        let mut s = EnvSet::new();
        s.set("EVIL", "$(rm -rf ~)").unwrap();
        s.unset("OLD").unwrap();
        let posix = s.to_shell(ShellDialect::Posix, false);
        assert!(posix.contains("export EVIL='$(rm -rf ~)'"), "{posix}");
        assert!(posix.contains("unset OLD"));
        let ps = s.to_shell(ShellDialect::PowerShell, false);
        assert!(ps.contains("$env:EVIL = '$(rm -rf ~)'"));
        let fish = s.to_shell(ShellDialect::Fish, false);
        assert!(fish.contains("set -gx EVIL"));
        let cmd = s.to_shell(ShellDialect::Cmd, false);
        assert!(cmd.contains("set \"EVIL=$(rm -rf ~)\""));
        // Redacted form never contains the value.
        let mut s2 = EnvSet::new();
        s2.set("API_KEY", "supersecretvalue").unwrap();
        assert!(!s2
            .to_shell(ShellDialect::Posix, true)
            .contains("supersecret"));
        assert!(!s2.to_dotenv(true).contains("supersecret"));
    }

    #[test]
    fn nul_block_and_diff() {
        let a = EnvSet::from_pairs([("A", "1"), ("B", "2")]).unwrap();
        let b = EnvSet::from_pairs([("B", "3"), ("C", "4")]).unwrap();
        assert_eq!(a.to_nul_block(), b"A=1\0B=2\0\0");
        let (added, removed, changed) = a.diff_names(&b);
        assert_eq!(added, vec!["C"]);
        assert_eq!(removed, vec!["A"]);
        assert_eq!(changed, vec!["B"]);
    }

    #[test]
    fn path_list_editing() {
        let mut p = PathList::posix("/usr/bin::/bin:/usr/bin/:relative/bin");
        assert!(p.has_empty_entry());
        assert_eq!(p.relative_entries(), vec!["relative/bin"]);
        assert_eq!(p.dedupe(), 1);
        p.prepend("/opt/tool/bin");
        p.append("/usr/bin"); // already present: no dup
        assert_eq!(p.render(), "/opt/tool/bin:/usr/bin::/bin:relative/bin");
        assert!(p.remove(""));
        assert!(!p.has_empty_entry());
        assert_eq!(p.warnings().len(), 1);
        let w = PathList::windows("C:\\Windows;C:\\Tools");
        assert!(w.relative_entries().is_empty());
    }

    #[test]
    fn caps() {
        let mut s = EnvSet::new();
        for i in 0..MAX_ENV_VARS {
            s.set(&format!("V{i}"), "x").unwrap();
        }
        assert!(s.set("ONE_MORE", "x").is_err());
        // Replacing an existing var at the cap still works.
        assert!(s.set("V0", "y").is_ok());
        let report = parse_dotenv(&"A=1\n".repeat(MAX_DOTENV_BYTES));
        assert_eq!(report.errors.len(), 1);
    }
}
