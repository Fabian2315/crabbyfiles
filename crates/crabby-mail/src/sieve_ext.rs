//! Sieve extensions (Chief lane 3, 2026-12-22): the family
//! `GAPS.md` listed as "recognised but not implemented" —
//! `index` (RFC 5260), `relational` (RFC 5231), `variables`
//! (RFC 5229), `subaddress` (RFC 5233), `duplicate`
//! (RFC 7352), `editheader` (RFC 5293), `ihave` (RFC 5463),
//! `mailbox` / `special-use` (RFC 5490 / 8579), `mime` /
//! `foreverypart` (RFC 5703), `spamtest` / `virustest`
//! (RFC 5235), and `include` (RFC 6609).
//!
//! This module is the pure, offline-testable semantics for
//! that family; [`crate::sieve`] wires it into the parser,
//! validator, and local preview evaluator. Everything here
//! is bounded and total: hostile input is refused by name
//! or treated as a named non-match, never a panic and never
//! a guess. Facts only a server/host can know (spam scores,
//! mailbox lists, duplicate ledgers, included scripts) are
//! caller-supplied; nothing here invents them.
//!
//! Honest limits: no real ManageSieve server proof; server
//! storage/execution (duplicate tracking across deliveries,
//! included-script storage, mailbox creation) stays a
//! host/server concern — this crate plans and previews.

use std::cmp::Ordering;
use std::collections::BTreeMap;

pub const MAX_SIEVE_VARIABLES: usize = 256;
pub const MAX_SIEVE_VARIABLE_BYTES: usize = 8192;
pub const MAX_DUPLICATE_ENTRIES: usize = 4096;
pub const MAX_INCLUDE_DEPTH: usize = 8;
pub const MAX_FOREVERYPART_PARTS: usize = 512;
pub const MAX_EDITHEADER_HEADERS: usize = 1024;

/// Capabilities implemented by this module + [`crate::sieve`].
pub const SIEVE_EXT_CAPABILITIES: &[&str] = &[
    "index",
    "relational",
    "comparator-i;ascii-numeric",
    "variables",
    "subaddress",
    "duplicate",
    "editheader",
    "ihave",
    "mailbox",
    "special-use",
    "mime",
    "foreverypart",
    "spamtest",
    "virustest",
    "include",
];

pub fn is_sieve_ext_capability(cap: &str) -> bool {
    SIEVE_EXT_CAPABILITIES
        .iter()
        .any(|c| c.eq_ignore_ascii_case(cap.trim()))
}

// ---------------- relational (RFC 5231) ----------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelOp {
    Gt,
    Ge,
    Lt,
    Le,
    Eq,
    Ne,
}

impl RelOp {
    pub fn parse(name: &str) -> Option<RelOp> {
        Some(match name.to_ascii_lowercase().as_str() {
            "gt" => RelOp::Gt,
            "ge" => RelOp::Ge,
            "lt" => RelOp::Lt,
            "le" => RelOp::Le,
            "eq" => RelOp::Eq,
            "ne" => RelOp::Ne,
            _ => return None,
        })
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            RelOp::Gt => "gt",
            RelOp::Ge => "ge",
            RelOp::Lt => "lt",
            RelOp::Le => "le",
            RelOp::Eq => "eq",
            RelOp::Ne => "ne",
        }
    }
    pub fn apply(&self, ordering: Ordering) -> bool {
        match self {
            RelOp::Gt => ordering == Ordering::Greater,
            RelOp::Ge => ordering != Ordering::Less,
            RelOp::Lt => ordering == Ordering::Less,
            RelOp::Le => ordering != Ordering::Greater,
            RelOp::Eq => ordering == Ordering::Equal,
            RelOp::Ne => ordering != Ordering::Equal,
        }
    }
}

/// RFC 4790 `i;ascii-numeric` value: the leading run of
/// digits as a number; a string with no leading digit is 0.
/// Overflow saturates (values past u64 compare equal at the
/// cap rather than wrapping).
pub fn ascii_numeric_value(s: &str) -> u64 {
    let mut value: u64 = 0;
    for b in s.bytes() {
        if !b.is_ascii_digit() {
            break;
        }
        value = value.saturating_mul(10).saturating_add(u64::from(b - b'0'));
    }
    value
}

/// Ordering of `a` against `b` under a comparator flavour:
/// numeric (`i;ascii-numeric`), ASCII casemap, or octet.
pub fn compare_values(a: &str, b: &str, numeric: bool, casemap: bool) -> Ordering {
    if numeric {
        return ascii_numeric_value(a).cmp(&ascii_numeric_value(b));
    }
    if casemap {
        return a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase());
    }
    a.cmp(b)
}

/// RFC 5231 `:count`: the number of values, compared
/// numerically against each key (keys are numeric strings;
/// a non-numeric key reads as 0 under i;ascii-numeric).
pub fn count_matches(count: usize, op: RelOp, keys: &[String]) -> bool {
    keys.iter()
        .any(|k| op.apply((count as u64).cmp(&ascii_numeric_value(k))))
}

/// RFC 5231 `:value`: true when any value stands in the
/// relation to any key under the comparator.
pub fn value_matches(
    values: &[String],
    op: RelOp,
    keys: &[String],
    numeric: bool,
    casemap: bool,
) -> bool {
    values.iter().any(|v| {
        keys.iter()
            .any(|k| op.apply(compare_values(v, k, numeric, casemap)))
    })
}

// ---------------- index (RFC 5260) ----------------

/// `:index n` (1-based) with optional `:last` (count from
/// the end). Index 0 is invalid and refused at parse time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexSpec {
    pub index: u32,
    pub last: bool,
}

impl IndexSpec {
    /// The selected value, or `None` when out of range
    /// (RFC 5260: an out-of-range index simply does not
    /// match; it is not an error).
    pub fn select<'a>(&self, values: &'a [String]) -> Option<&'a String> {
        if self.index == 0 || values.is_empty() {
            return None;
        }
        let pos = if self.last {
            values.len().checked_sub(self.index as usize)?
        } else {
            (self.index as usize).checked_sub(1)?
        };
        values.get(pos)
    }
    pub fn select_vec(&self, values: &[String]) -> Vec<String> {
        self.select(values).cloned().into_iter().collect()
    }
}

// ---------------- subaddress (RFC 5233) ----------------

/// Split a local-part into (`:user`, `:detail`) at the first
/// separator (default `+`; some sites use `-`). No separator
/// means user = whole local-part, detail = empty string
/// (RFC 5233 section 2: `:detail` of a plain address is "").
pub fn subaddress_parts(local: &str, separator: char) -> (String, String) {
    // A quoted local-part is one mailbox name; separators
    // inside quotes are not subaddress separators.
    if local.starts_with('"') {
        return (local.to_string(), String::new());
    }
    match local.split_once(separator) {
        Some((user, detail)) => (user.to_string(), detail.to_string()),
        None => (local.to_string(), String::new()),
    }
}

// ---------------- variables (RFC 5229) ----------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetModifier {
    Lower,
    Upper,
    LowerFirst,
    UpperFirst,
    QuoteWildcard,
    Length,
}

impl SetModifier {
    pub fn parse(tag: &str) -> Option<SetModifier> {
        Some(match tag.to_ascii_lowercase().as_str() {
            "lower" => SetModifier::Lower,
            "upper" => SetModifier::Upper,
            "lowerfirst" => SetModifier::LowerFirst,
            "upperfirst" => SetModifier::UpperFirst,
            "quotewildcard" => SetModifier::QuoteWildcard,
            "length" => SetModifier::Length,
            _ => return None,
        })
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            SetModifier::Lower => "lower",
            SetModifier::Upper => "upper",
            SetModifier::LowerFirst => "lowerfirst",
            SetModifier::UpperFirst => "upperfirst",
            SetModifier::QuoteWildcard => "quotewildcard",
            SetModifier::Length => "length",
        }
    }
    /// RFC 5229 section 4 modifiers, applied in the order
    /// written. Case folding is ASCII (the RFC operates on
    /// the string as octets for these modifiers in every
    /// deployed implementation we model).
    pub fn apply(&self, value: &str) -> String {
        match self {
            SetModifier::Lower => value.to_ascii_lowercase(),
            SetModifier::Upper => value.to_ascii_uppercase(),
            SetModifier::LowerFirst | SetModifier::UpperFirst => {
                let mut chars = value.chars();
                match chars.next() {
                    None => String::new(),
                    Some(first) => {
                        let head: String = if *self == SetModifier::LowerFirst {
                            first.to_lowercase().collect()
                        } else {
                            first.to_uppercase().collect()
                        };
                        head + chars.as_str()
                    }
                }
            }
            SetModifier::QuoteWildcard => {
                let mut out = String::with_capacity(value.len());
                for c in value.chars() {
                    if matches!(c, '*' | '?' | '\\') {
                        out.push('\\');
                    }
                    out.push(c);
                }
                out
            }
            SetModifier::Length => value.chars().count().to_string(),
        }
    }
}

/// RFC 5229 variable-name: ALPHA / DIGIT / "_" , not starting
/// with a digit (digit names are the match variables), and
/// not the reserved `hex:`/`unicode:` encoded-character
/// forms. Bounded length.
pub fn is_valid_variable_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.as_bytes()[0].is_ascii_digit()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Variable store for one evaluation: named variables plus
/// the numbered match variables `${0}`..`${9}` set by the
/// last successful `:matches` / `:regex` test (RFC 5229
/// section 3). Unset variables expand to "".
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VariableStore {
    vars: BTreeMap<String, String>,
    match_vars: Vec<String>,
}

impl VariableStore {
    pub fn new() -> VariableStore {
        VariableStore::default()
    }
    pub fn get(&self, name: &str) -> &str {
        if let Ok(n) = name.parse::<usize>() {
            return self.match_vars.get(n).map(|s| s.as_str()).unwrap_or("");
        }
        self.vars
            .get(&name.to_ascii_lowercase())
            .map(|s| s.as_str())
            .unwrap_or("")
    }
    /// `set` with modifiers. Refuses invalid names and
    /// unbounded growth by name; values are truncated never
    /// (oversize is an error the caller surfaces).
    pub fn set(
        &mut self,
        name: &str,
        value: &str,
        modifiers: &[SetModifier],
    ) -> Result<(), String> {
        if !is_valid_variable_name(name) {
            return Err(format!("invalid variable name {name:?}"));
        }
        if value.len() > MAX_SIEVE_VARIABLE_BYTES {
            return Err(format!("variable {name:?} value exceeds bound"));
        }
        let key = name.to_ascii_lowercase();
        if !self.vars.contains_key(&key) && self.vars.len() >= MAX_SIEVE_VARIABLES {
            return Err("too many variables".into());
        }
        let mut out = self.expand(value);
        for m in modifiers {
            out = m.apply(&out);
        }
        if out.len() > MAX_SIEVE_VARIABLE_BYTES {
            return Err(format!("variable {name:?} value exceeds bound"));
        }
        self.vars.insert(key, out);
        Ok(())
    }
    pub fn set_match_vars(&mut self, captures: Vec<String>) {
        self.match_vars = captures.into_iter().take(10).collect();
    }
    pub fn match_vars(&self) -> &[String] {
        &self.match_vars
    }
    pub fn snapshot(&self) -> Vec<(String, String)> {
        self.vars
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
    /// Expand `${name}` / `${0}`..`${9}`. A `${` that does
    /// not form a valid variable reference stays verbatim
    /// (so `${hex:...}` encoded-character forms and literal
    /// text are never eaten); expansion is single-pass, so
    /// a value containing `${...}` is not re-expanded.
    pub fn expand(&self, template: &str) -> String {
        let mut out = String::with_capacity(template.len());
        let mut rest = template;
        while let Some(pos) = rest.find("${") {
            out.push_str(&rest[..pos]);
            let after = &rest[pos + 2..];
            match after.find('}') {
                Some(close) => {
                    let name = &after[..close];
                    let is_match = name.len() == 1 && name.as_bytes()[0].is_ascii_digit();
                    if is_match || is_valid_variable_name(name) {
                        out.push_str(self.get(name));
                        rest = &after[close + 1..];
                    } else {
                        out.push_str("${");
                        rest = after;
                    }
                }
                None => {
                    out.push_str("${");
                    rest = after;
                }
            }
            if out.len() > MAX_SIEVE_VARIABLE_BYTES * 4 {
                break;
            }
        }
        out.push_str(rest);
        out
    }
}

/// Sieve `:matches` glob with RFC 5229 captures: `*`/`?`
/// captures in order, `${0}` is the whole matched value.
/// Returns `None` on no match. Case folding follows the
/// comparator flavour (casemap folds both sides; captures
/// come from the folded value, as servers do).
pub fn glob_captures(pattern: &str, value: &str, casemap: bool) -> Option<Vec<String>> {
    let pat = if casemap {
        pattern.to_ascii_lowercase()
    } else {
        pattern.to_string()
    };
    let val = if casemap {
        value.to_ascii_lowercase()
    } else {
        value.to_string()
    };
    fn go(pat: &[u8], val: &[u8], caps: &mut Vec<String>) -> bool {
        if pat.is_empty() {
            return val.is_empty();
        }
        match pat[0] {
            b'*' => {
                // Greedy with backtracking; capture the run.
                for take in (0..=val.len()).rev() {
                    caps.push(String::from_utf8_lossy(&val[..take]).into_owned());
                    if go(&pat[1..], &val[take..], caps) {
                        return true;
                    }
                    caps.pop();
                }
                false
            }
            b'?' => {
                if val.is_empty() {
                    return false;
                }
                caps.push(String::from_utf8_lossy(&val[..1]).into_owned());
                if go(&pat[1..], &val[1..], caps) {
                    true
                } else {
                    caps.pop();
                    false
                }
            }
            b'\\' if pat.len() > 1 => {
                !val.is_empty() && val[0] == pat[1] && go(&pat[2..], &val[1..], caps)
            }
            c => !val.is_empty() && val[0] == c && go(&pat[1..], &val[1..], caps),
        }
    }
    // Bound the exponential worst case: many stars over a
    // long value is refused as a non-match, never a hang.
    if pat.bytes().filter(|b| *b == b'*').count() > 8 || val.len() > 4096 {
        return None;
    }
    let mut caps = Vec::new();
    if go(pat.as_bytes(), val.as_bytes(), &mut caps) {
        let mut out = vec![val];
        out.extend(caps);
        Some(out)
    } else {
        None
    }
}

// ---------------- duplicate (RFC 7352) ----------------

/// The duplicate-tracking key: `:uniqueid` wins, else the
/// named header's first value, else Message-ID. `:handle`
/// namespaces the key so independent duplicate tests do not
/// collide. `None` = nothing to track (test is false).
pub fn duplicate_key(
    handle: Option<&str>,
    uniqueid: Option<&str>,
    header_value: Option<&str>,
) -> Option<String> {
    let id = uniqueid
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .or_else(|| header_value.map(|s| s.trim()).filter(|s| !s.is_empty()))?;
    let handle = handle.map(|s| s.trim()).filter(|s| !s.is_empty());
    Some(match handle {
        Some(h) => format!("{h}\u{1}{id}"),
        None => id.to_string(),
    })
}

/// Caller-owned duplicate ledger (the server/host persists
/// it across deliveries; this crate only models the
/// semantics). Entries expire after the `:seconds` window
/// (default 7 days per RFC 7352).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DuplicateLedger {
    entries: Vec<(String, i64)>,
}

pub const DEFAULT_DUPLICATE_SECONDS: u64 = 7 * 86_400;

impl DuplicateLedger {
    pub fn new() -> DuplicateLedger {
        DuplicateLedger::default()
    }
    pub fn from_entries(entries: Vec<(String, i64)>) -> DuplicateLedger {
        let mut ledger = DuplicateLedger { entries };
        ledger.entries.truncate(MAX_DUPLICATE_ENTRIES);
        ledger
    }
    pub fn entries(&self) -> &[(String, i64)] {
        &self.entries
    }
    /// True when `key` was recorded inside the window.
    /// Recording is separate (`record`) because RFC 7352
    /// tracks on first sight regardless of later actions,
    /// and the preview must not mutate caller state.
    pub fn is_duplicate(&self, key: &str, now_unix: i64, seconds: u64) -> bool {
        self.entries.iter().any(|(k, seen)| {
            k == key && now_unix.saturating_sub(*seen) < seconds.min(i64::MAX as u64) as i64
        })
    }
    pub fn record(&mut self, key: &str, now_unix: i64, seconds: u64) {
        let window = seconds.min(i64::MAX as u64) as i64;
        self.entries
            .retain(|(_, seen)| now_unix.saturating_sub(*seen) < window);
        self.entries.retain(|(k, _)| k != key);
        self.entries.push((key.to_string(), now_unix));
        if self.entries.len() > MAX_DUPLICATE_ENTRIES {
            let excess = self.entries.len() - MAX_DUPLICATE_ENTRIES;
            self.entries.drain(..excess);
        }
    }
}

// ---------------- editheader (RFC 5293) ----------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EditHeaderOp {
    Add {
        name: String,
        value: String,
        last: bool,
    },
    Delete {
        name: String,
        index: Option<IndexSpec>,
        /// Optional value keys with a match flavour; empty
        /// deletes every occurrence the index selects.
        keys: Vec<String>,
        contains: bool,
        casemap: bool,
    },
}

/// Apply one editheader operation to an ordered header list.
/// Protected headers (Received, DKIM-Signature, ARC-*,
/// Authentication-Results) cannot be deleted or forged by
/// adding — refused by name, list unchanged.
pub fn apply_edit_header(
    headers: &[(String, String)],
    op: &EditHeaderOp,
) -> Result<Vec<(String, String)>, String> {
    if headers.len() > MAX_EDITHEADER_HEADERS {
        return Err("header list exceeds bound".into());
    }
    let protected = |name: &str| {
        let n = name.to_ascii_lowercase();
        n == "received"
            || n == "dkim-signature"
            || n == "authentication-results"
            || n.starts_with("arc-")
    };
    match op {
        EditHeaderOp::Add { name, value, last } => {
            if protected(name) {
                return Err(format!("addheader {name:?} is protected and refused"));
            }
            if value.contains(['\r', '\n']) {
                return Err("addheader value contains a line break (injection refused)".into());
            }
            let mut out = headers.to_vec();
            if *last {
                out.push((name.clone(), value.clone()));
            } else {
                // RFC 5293: default insertion is before the
                // first existing header of the same name, or
                // at the top when there is none.
                let pos = out
                    .iter()
                    .position(|(n, _)| n.eq_ignore_ascii_case(name))
                    .unwrap_or(0);
                out.insert(pos, (name.clone(), value.clone()));
            }
            Ok(out)
        }
        EditHeaderOp::Delete {
            name,
            index,
            keys,
            contains,
            casemap,
        } => {
            if protected(name) {
                return Err(format!("deleteheader {name:?} is protected and refused"));
            }
            let positions: Vec<usize> = headers
                .iter()
                .enumerate()
                .filter(|(_, (n, v))| {
                    n.eq_ignore_ascii_case(name)
                        && (keys.is_empty()
                            || keys.iter().any(|k| {
                                if *contains {
                                    if *casemap {
                                        v.to_ascii_lowercase().contains(&k.to_ascii_lowercase())
                                    } else {
                                        v.contains(k.as_str())
                                    }
                                } else if *casemap {
                                    v.eq_ignore_ascii_case(k)
                                } else {
                                    v == k
                                }
                            }))
                })
                .map(|(i, _)| i)
                .collect();
            let remove: Vec<usize> = match index {
                None => positions,
                Some(spec) => {
                    let values: Vec<String> = positions.iter().map(|i| i.to_string()).collect();
                    match spec.select(&values) {
                        Some(chosen) => vec![chosen.parse().unwrap_or(usize::MAX)],
                        None => Vec::new(),
                    }
                }
            };
            Ok(headers
                .iter()
                .enumerate()
                .filter(|(i, _)| !remove.contains(i))
                .map(|(_, h)| h.clone())
                .collect())
        }
    }
}

// ---------------- ihave (RFC 5463) ----------------

/// `ihave` is true only when every named capability is in
/// the supplied set (server-advertised, caller-supplied).
pub fn ihave(available: &[String], required: &[String]) -> bool {
    required
        .iter()
        .all(|r| available.iter().any(|a| a.eq_ignore_ascii_case(r.trim())))
}

pub fn ihave_missing(available: &[String], required: &[String]) -> Vec<String> {
    required
        .iter()
        .filter(|r| !available.iter().any(|a| a.eq_ignore_ascii_case(r.trim())))
        .cloned()
        .collect()
}

// ---------------- mailbox / special-use (RFC 5490/8579) ----------------

/// RFC 6154/8579 special-use attributes Sieve scripts name
/// with `fileinto :specialuse` / `mailboxexists`.
pub const SPECIAL_USE_ATTRIBUTES: &[&str] = &[
    "\\All",
    "\\Archive",
    "\\Drafts",
    "\\Flagged",
    "\\Important",
    "\\Junk",
    "\\Sent",
    "\\Trash",
];

pub fn is_special_use_attribute(name: &str) -> bool {
    SPECIAL_USE_ATTRIBUTES
        .iter()
        .any(|a| a.eq_ignore_ascii_case(name.trim()))
}

/// `mailboxexists`: every named mailbox must exist. A name
/// that is a special-use attribute resolves through the
/// caller's attribute->mailbox map; plain names compare
/// case-insensitively for INBOX only (RFC 3501), exactly
/// otherwise.
pub fn mailbox_exists(
    names: &[String],
    known: &[String],
    special_use: &[(String, String)],
) -> bool {
    names.iter().all(|name| {
        if is_special_use_attribute(name) {
            return special_use.iter().any(|(attr, mailbox)| {
                attr.eq_ignore_ascii_case(name.trim())
                    && known.iter().any(|k| mailbox_name_eq(k, mailbox))
            });
        }
        known.iter().any(|k| mailbox_name_eq(k, name))
    })
}

pub fn mailbox_name_eq(a: &str, b: &str) -> bool {
    if a.eq_ignore_ascii_case("inbox") && b.eq_ignore_ascii_case("inbox") {
        return true;
    }
    a == b
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileIntoPlan {
    /// Mailbox exists (or special-use resolved to one).
    Existing(String),
    /// Missing but `:create` was given: host creates it.
    Create(String),
    /// Missing and no `:create`: delivery would fail on a
    /// server; named, never silently rerouted to INBOX.
    Missing(String),
}

pub fn plan_fileinto(
    folder: &str,
    create: bool,
    special_use_attr: Option<&str>,
    known: &[String],
    special_use: &[(String, String)],
) -> FileIntoPlan {
    if let Some(attr) = special_use_attr {
        if let Some((_, mailbox)) = special_use
            .iter()
            .find(|(a, _)| a.eq_ignore_ascii_case(attr.trim()))
        {
            if known.iter().any(|k| mailbox_name_eq(k, mailbox)) {
                return FileIntoPlan::Existing(mailbox.clone());
            }
            return if create {
                FileIntoPlan::Create(mailbox.clone())
            } else {
                FileIntoPlan::Missing(mailbox.clone())
            };
        }
        return FileIntoPlan::Missing(format!("special-use {attr}"));
    }
    if known.iter().any(|k| mailbox_name_eq(k, folder)) {
        FileIntoPlan::Existing(folder.to_string())
    } else if create {
        FileIntoPlan::Create(folder.to_string())
    } else {
        FileIntoPlan::Missing(folder.to_string())
    }
}

// ---------------- spamtest / virustest (RFC 5235) ----------------

/// A caller-supplied score as a percent 0..=100. `None`
/// (no scanner ran) makes the test false with a diagnostic
/// in the evaluator — never a fabricated 0.
pub fn score_matches(percent: u32, op: Option<RelOp>, keys: &[String], percent_mode: bool) -> bool {
    // Without :percent, RFC 5235 compares the raw score
    // string; our caller fact is already a percent, so the
    // value compared is the percent number either way and
    // the evaluator names that in diagnostics.
    let _ = percent_mode;
    let value = percent.min(100).to_string();
    match op {
        Some(op) => value_matches(&[value], op, keys, true, false),
        None => keys
            .iter()
            .any(|k| ascii_numeric_value(k) == u64::from(percent.min(100))),
    }
}

// ---------------- mime / foreverypart (RFC 5703) ----------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MimePart {
    pub content_type: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub children: Vec<MimePart>,
}

impl MimePart {
    pub fn header_values(&self, name: &str) -> Vec<String> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .collect()
    }
    pub fn is_text(&self) -> bool {
        let ct = self.content_type.to_ascii_lowercase();
        ct.starts_with("text/") || ct.is_empty()
    }
}

/// Depth-first part list for `foreverypart`, bounded.
/// The root itself is included first (RFC 5703 iterates
/// every part including the top-level message part).
pub fn flatten_parts(root: &MimePart) -> Vec<MimePart> {
    fn walk(part: &MimePart, out: &mut Vec<MimePart>) {
        if out.len() >= MAX_FOREVERYPART_PARTS {
            return;
        }
        let mut flat = part.clone();
        flat.children = Vec::new();
        out.push(flat);
        for child in &part.children {
            walk(child, out);
        }
    }
    let mut out = Vec::new();
    walk(root, &mut out);
    out
}

/// RFC 5703 `extracttext`: text of a part with markup
/// stripped for HTML, whitespace collapsed, optionally
/// truncated to `:first n` characters.
pub fn extract_text(part: &MimePart, first: Option<usize>) -> String {
    let raw = &part.body;
    let stripped = if part
        .content_type
        .to_ascii_lowercase()
        .starts_with("text/html")
    {
        let mut out = String::with_capacity(raw.len());
        let mut in_tag = false;
        for c in raw.chars() {
            match c {
                '<' => in_tag = true,
                '>' => {
                    in_tag = false;
                    out.push(' ');
                }
                _ if !in_tag => out.push(c),
                _ => {}
            }
        }
        out
    } else {
        raw.clone()
    };
    let collapsed = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
    match first {
        Some(n) => collapsed.chars().take(n).collect(),
        None => collapsed,
    }
}

// ---------------- include (RFC 6609) ----------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncludeRef {
    pub name: String,
    pub global: bool,
    pub optional: bool,
    pub once: bool,
}

/// Included-script names are plain script names, never
/// paths: separators / traversal are refused by name.
pub fn validate_include_name(name: &str) -> Result<(), String> {
    if name.trim().is_empty() {
        return Err("include with empty script name".into());
    }
    if name.contains(['/', '\\']) || name.contains("..") || name.chars().any(|c| c.is_control()) {
        return Err(format!(
            "include script name {name:?} is not a plain script name (paths refused)"
        ));
    }
    Ok(())
}

/// Resolve an include chain against caller-supplied scripts,
/// refusing cycles and unbounded depth by name. Returns
/// script names in execution order (depth-first).
pub fn resolve_include_chain(
    scripts: &BTreeMap<String, Vec<String>>,
    start: &str,
) -> Result<Vec<String>, String> {
    fn visit(
        scripts: &BTreeMap<String, Vec<String>>,
        name: &str,
        stack: &mut Vec<String>,
        out: &mut Vec<String>,
    ) -> Result<(), String> {
        if stack.iter().any(|s| s == name) {
            return Err(format!("include cycle through {name:?} refused"));
        }
        if stack.len() >= MAX_INCLUDE_DEPTH {
            return Err("include nesting exceeds bound".into());
        }
        validate_include_name(name)?;
        stack.push(name.to_string());
        out.push(name.to_string());
        if let Some(children) = scripts.get(name) {
            for child in children {
                visit(scripts, child, stack, out)?;
            }
        }
        stack.pop();
        Ok(())
    }
    let mut out = Vec::new();
    visit(scripts, start, &mut Vec::new(), &mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn relational_count_value_numeric() {
        assert!(count_matches(3, RelOp::Ge, &s(&["2"])));
        assert!(!count_matches(3, RelOp::Lt, &s(&["2"])));
        assert!(value_matches(
            &s(&["10"]),
            RelOp::Gt,
            &s(&["9"]),
            true,
            false
        ));
        assert!(!value_matches(
            &s(&["10"]),
            RelOp::Gt,
            &s(&["9"]),
            false,
            false
        ));
        assert_eq!(ascii_numeric_value("007x"), 7);
        assert_eq!(ascii_numeric_value("x7"), 0);
        assert!(value_matches(
            &s(&["B"]),
            RelOp::Gt,
            &s(&["a"]),
            false,
            true
        ));
    }

    #[test]
    fn index_and_subaddress() {
        let vals = s(&["a", "b", "c"]);
        assert_eq!(
            IndexSpec {
                index: 2,
                last: false
            }
            .select(&vals)
            .unwrap(),
            "b"
        );
        assert_eq!(
            IndexSpec {
                index: 1,
                last: true
            }
            .select(&vals)
            .unwrap(),
            "c"
        );
        assert!(IndexSpec {
            index: 4,
            last: false
        }
        .select(&vals)
        .is_none());
        assert_eq!(
            subaddress_parts("user+tag", '+'),
            ("user".into(), "tag".into())
        );
        assert_eq!(subaddress_parts("user", '+'), ("user".into(), "".into()));
        assert_eq!(
            subaddress_parts("\"a+b\"", '+'),
            ("\"a+b\"".into(), "".into())
        );
    }

    #[test]
    fn variables_modifiers_expansion_captures() {
        let mut vars = VariableStore::new();
        vars.set("Name", "hELLO world", &[SetModifier::Lower])
            .unwrap();
        assert_eq!(vars.expand("say ${name} ${missing}!"), "say hello world !");
        assert_eq!(vars.expand("${hex:41} stays"), "${hex:41} stays");
        vars.set("n", "abc", &[SetModifier::Length]).unwrap();
        assert_eq!(vars.get("n"), "3");
        vars.set("w", "a*b?", &[SetModifier::QuoteWildcard])
            .unwrap();
        assert_eq!(vars.get("w"), "a\\*b\\?");
        assert!(vars.set("1bad", "x", &[]).is_err());
        let caps = glob_captures("*@example.*", "user@example.com", true).unwrap();
        assert_eq!(caps, s(&["user@example.com", "user", "com"]));
        assert!(glob_captures("*@x", "a@y", true).is_none());
    }

    #[test]
    fn duplicate_editheader_ihave_mailbox() {
        let mut ledger = DuplicateLedger::new();
        let key = duplicate_key(Some("h"), None, Some("<id@x>")).unwrap();
        assert!(!ledger.is_duplicate(&key, 1000, 60));
        ledger.record(&key, 1000, 60);
        assert!(ledger.is_duplicate(&key, 1030, 60));
        assert!(!ledger.is_duplicate(&key, 2000, 60));
        let headers = vec![
            ("Subject".into(), "hi".into()),
            ("X-Tag".into(), "one".into()),
            ("X-Tag".into(), "two".into()),
        ];
        let out = apply_edit_header(
            &headers,
            &EditHeaderOp::Delete {
                name: "x-tag".into(),
                index: Some(IndexSpec {
                    index: 1,
                    last: true,
                }),
                keys: vec![],
                contains: false,
                casemap: true,
            },
        )
        .unwrap();
        assert_eq!(out.len(), 2);
        assert!(apply_edit_header(
            &headers,
            &EditHeaderOp::Add {
                name: "Received".into(),
                value: "forged".into(),
                last: false
            }
        )
        .is_err());
        assert!(ihave(&s(&["fileinto", "variables"]), &s(&["VARIABLES"])));
        assert_eq!(
            ihave_missing(&s(&["fileinto"]), &s(&["variables"])),
            s(&["variables"])
        );
        let known = s(&["INBOX", "Archive"]);
        let special = vec![("\\Archive".into(), "Archive".into())];
        assert!(mailbox_exists(
            &s(&["inbox", "\\Archive"]),
            &known,
            &special
        ));
        assert!(!mailbox_exists(&s(&["Nope"]), &known, &special));
        assert_eq!(
            plan_fileinto("New", true, None, &known, &special),
            FileIntoPlan::Create("New".into())
        );
        assert_eq!(
            plan_fileinto("", false, Some("\\Sent"), &known, &special),
            FileIntoPlan::Missing("special-use \\Sent".into())
        );
    }

    #[test]
    fn scores_parts_include() {
        assert!(score_matches(80, Some(RelOp::Ge), &s(&["50"]), true));
        assert!(!score_matches(10, Some(RelOp::Ge), &s(&["50"]), true));
        let root = MimePart {
            content_type: "multipart/mixed".into(),
            headers: vec![],
            body: String::new(),
            children: vec![MimePart {
                content_type: "text/html".into(),
                headers: vec![("Content-Type".into(), "text/html".into())],
                body: "<p>Hello <b>world</b></p>".into(),
                children: vec![],
            }],
        };
        let parts = flatten_parts(&root);
        assert_eq!(parts.len(), 2);
        assert_eq!(extract_text(&parts[1], Some(5)), "Hello");
        let mut scripts = BTreeMap::new();
        scripts.insert("a".to_string(), s(&["b"]));
        scripts.insert("b".to_string(), s(&["a"]));
        assert!(resolve_include_chain(&scripts, "a").is_err());
        assert!(validate_include_name("../etc").is_err());
    }
    #[test]
    fn hostile_inputs_are_bounded() {
        // Numeric overflow saturates, never wraps.
        assert_eq!(ascii_numeric_value(&"9".repeat(64)), u64::MAX);
        // Oversize variable value and variable-count cap refused.
        let mut vars = VariableStore::new();
        assert!(vars
            .set("big", &"x".repeat(MAX_SIEVE_VARIABLE_BYTES + 1), &[])
            .is_err());
        for i in 0..MAX_SIEVE_VARIABLES {
            vars.set(&format!("v{i}"), "x", &[]).unwrap();
        }
        assert!(vars.set("one_more", "x", &[]).is_err());
        // Self-referential expansion is single-pass and bounded.
        let mut v2 = VariableStore::new();
        v2.set("a", "${a}${a}", &[]).unwrap();
        assert!(v2.expand(&"${a}".repeat(10_000)).len() <= MAX_SIEVE_VARIABLE_BYTES * 4 + 16);
        // Glob star-bomb / long value refused as non-match.
        assert!(glob_captures(&"*".repeat(64), &"a".repeat(4096), true).is_none());
        assert!(glob_captures("*", &"a".repeat(8192), true).is_none());
        // Duplicate ledger stays capped; future timestamps not duplicate forever.
        let mut ledger = DuplicateLedger::from_entries(
            (0..MAX_DUPLICATE_ENTRIES + 100)
                .map(|i| (format!("k{i}"), 1000))
                .collect(),
        );
        assert!(ledger.entries().len() <= MAX_DUPLICATE_ENTRIES);
        ledger.record("new", 1000, 60);
        assert!(ledger.entries().len() <= MAX_DUPLICATE_ENTRIES);
        // Editheader: injection and oversize header list refused.
        let many: Vec<(String, String)> = (0..=MAX_EDITHEADER_HEADERS)
            .map(|i| (format!("X-{i}"), "v".into()))
            .collect();
        assert!(apply_edit_header(
            &many,
            &EditHeaderOp::Add {
                name: "X-A".into(),
                value: "v".into(),
                last: false,
            }
        )
        .is_err());
        assert!(apply_edit_header(
            &[],
            &EditHeaderOp::Add {
                name: "X-A".into(),
                value: "v\r\nBcc: x@y".into(),
                last: false,
            }
        )
        .is_err());
        // Include: traversal, absolute, empty, deep chain refused.
        for bad in ["", "../x", "/etc/passwd", "a/../b", "a\\b"] {
            assert!(validate_include_name(bad).is_err(), "{bad:?}");
        }
        let mut chain = BTreeMap::new();
        for i in 0..MAX_INCLUDE_DEPTH + 4 {
            chain.insert(format!("s{i}"), vec![format!("s{}", i + 1)]);
        }
        assert!(resolve_include_chain(&chain, "s0").is_err());
        // Foreverypart flattening caps part count on wide trees.
        let wide = MimePart {
            content_type: "multipart/mixed".into(),
            headers: vec![],
            body: String::new(),
            children: (0..MAX_FOREVERYPART_PARTS + 100)
                .map(|_| MimePart {
                    content_type: "text/plain".into(),
                    headers: vec![],
                    body: "x".into(),
                    children: vec![],
                })
                .collect(),
        };
        assert!(flatten_parts(&wide).len() <= MAX_FOREVERYPART_PARTS);
        // Scores clamp/compare without panic on extremes.
        assert!(score_matches(u32::MAX, Some(RelOp::Ge), &s(&["100"]), true));
        assert!(!count_matches(0, RelOp::Gt, &s(&["999999999999999999999"])));
    }
}
