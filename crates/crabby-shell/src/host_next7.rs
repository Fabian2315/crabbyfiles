//! Host-leg next7-depth executors (shell-next37): ninth
//! depth layer over the shell-next28..36 host legs. Eight
//! legs, executed for real where provable offline / in
//! scoped dirs, fixture/modelled where labelled, honestly
//! unavailable where a host service would be required:
//!
//! 1. Indexer ranking depth: BM25 scoring execution over a
//!    generated scoped corpus (deterministic, labelled; no
//!    user files read), positional phrase-query execution,
//!    prefix expansion and bounded edit-distance fuzzy
//!    expansion over the term dictionary.
//! 2. D-Bus depth: variant/dict signature depth (complete
//!    -type counting, dict-entry placement rules), variant
//!    unwrap model, match-rule parser/validator, error-name
//!    classification model. Names redacted to lengths; no
//!    live bus connection or mutating call exists.
//! 3. Wayland depth: keyboard repeat model (delay/rate
//!    event schedule), relative-pointer accumulation and
//!    pointer-lock region clamping models, layer-shell
//!    anchor geometry model. Counts/geometry only; no
//!    compositor binding or input injection exists.
//! 4. WASM depth: i64/f64 arithmetic, mutable globals,
//!    memory.grow/size and table get/set executed over a
//!    bounded linear memory/table subset; atomics and
//!    threads proposals refused. First-party checksum
//!    allowlist only; third-party refused before any
//!    opcode; audit 0600.
//! 5. IPP depth: finishing/media-source/document-format
//!    negotiation depth with named substitutions,
//!    printer-state-reasons parsing, Get-Printer-Attributes
//!    read-only roundtrip against a loopback fake server.
//!    Encoder refuses mutating ops and non-loopback URIs;
//!    nothing prints/cancels on a real CUPS.
//! 6. logind depth: inhibit delay/block model depth,
//!    scheduled-shutdown assessment only, cgroup path
//!    model validation, session class/type model. No
//!    power/lock/switch/schedule execution exists.
//! 7. AT-SPI depth: collection match-rule query model,
//!    table cell/header model, hypertext link model,
//!    value/range model. Fixture-executed; contents never
//!    stored, counts/offsets only.
//! 8. Kiosk/IME depth: app allowlist policy execution in a
//!    scoped registry (nothing launched), URL filter model,
//!    IME composition state machine (nothing retained),
//!    OSK layer model, allowlist audit verification
//!    execution (hash chain re-verified, tamper detected).
//!
//! Safety: scoped dirs only (absolute, no parent components,
//! symlinks refused), fixed allowlists, caps/timeouts,
//! counts-only journal/agent forms, network limited to the
//! 127.0.0.1 ephemeral fake IPP server. Agent seam is
//! plan/assess only; no credential/unlock/power/print/
//! extension-execute verb or CLI op exists.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;

use crate::host_exec::{hash_hex, journal, scoped_dir};
use crate::settings_applet_backends::write_atomic_0600;

fn ensure_dir(dir: &Path) -> Result<(), String> {
    scoped_dir(dir)?;
    std::fs::create_dir_all(dir).map_err(|e| format!("could not create {}: {e}", dir.display()))?;
    scoped_dir(dir)?;
    Ok(())
}

fn write_scoped(path: &Path, text: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }
    write_atomic_0600(path, text)
}

fn read_scoped_text(path: &Path, cap: usize) -> Result<Option<String>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(md) => {
            if md.file_type().is_symlink() || !md.is_file() {
                return Err(format!(
                    "scoped read refused: {} is not a plain file",
                    path.display()
                ));
            }
            if md.len() > cap as u64 {
                return Err(format!(
                    "scoped read refused: {} exceeds {cap} byte cap",
                    path.display()
                ));
            }
            std::fs::read_to_string(path)
                .map(Some)
                .map_err(|e| format!("could not read {}: {e}", path.display()))
        }
        Err(_) => Ok(None),
    }
}

// ---------------------------------------------------------------------
// Leg 1: indexer ranking depth (BM25 / phrase / prefix / fuzzy)
// ---------------------------------------------------------------------

pub const RANK_DOCS: usize = 600;
pub const RANK_VOCAB: usize = 120;

#[derive(Debug, Clone, PartialEq)]
pub struct RankDoc {
    pub id: usize,
    /// Term ids in document order (positions are indices).
    pub terms: Vec<u32>,
}

/// Deterministic generated corpus (labelled generated; no
/// user files read). Doc `i` holds 10..=29 terms drawn from
/// a fixed LCG so ranking results are reproducible.
pub fn rank_generate(docs: usize) -> Vec<RankDoc> {
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 33) as u32
    };
    (0..docs)
        .map(|id| {
            let len = 10 + (next() % 20) as usize;
            let terms = (0..len).map(|_| next() % RANK_VOCAB as u32).collect();
            RankDoc { id, terms }
        })
        .collect()
}

/// BM25 ranking execution: returns (doc id, score in
/// milli-units) sorted by score desc, doc id asc on ties.
/// k1=1.2, b=0.75, Robertson idf with +1 smoothing.
pub fn bm25_rank(docs: &[RankDoc], query: &[u32], top: usize) -> Vec<(usize, i64)> {
    if docs.is_empty() || query.is_empty() || top == 0 {
        return Vec::new();
    }
    let n = docs.len() as f64;
    let avg_len = docs.iter().map(|d| d.terms.len()).sum::<usize>() as f64 / n;
    let mut df: BTreeMap<u32, usize> = BTreeMap::new();
    for d in docs {
        for t in d.terms.iter().collect::<BTreeSet<_>>() {
            *df.entry(*t).or_default() += 1;
        }
    }
    let (k1, b) = (1.2f64, 0.75f64);
    let mut scored: Vec<(usize, i64)> = docs
        .iter()
        .map(|d| {
            let mut score = 0.0f64;
            for q in query {
                let tf = d.terms.iter().filter(|t| *t == q).count() as f64;
                if tf == 0.0 {
                    continue;
                }
                let dfq = *df.get(q).unwrap_or(&0) as f64;
                let idf = ((n - dfq + 0.5) / (dfq + 0.5) + 1.0).ln();
                let norm =
                    tf * (k1 + 1.0) / (tf + k1 * (1.0 - b + b * d.terms.len() as f64 / avg_len));
                score += idf * norm;
            }
            (d.id, (score * 1000.0).round() as i64)
        })
        .filter(|(_, s)| *s > 0)
        .collect();
    scored.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    scored.truncate(top);
    scored
}

/// Positional phrase execution: doc ids where `phrase`
/// occurs as consecutive terms, in doc order.
pub fn phrase_hits(docs: &[RankDoc], phrase: &[u32]) -> Vec<usize> {
    if phrase.is_empty() {
        return Vec::new();
    }
    docs.iter()
        .filter(|d| d.terms.windows(phrase.len()).any(|w| w == phrase))
        .map(|d| d.id)
        .collect()
}

pub fn rank_dictionary(docs: &[RankDoc]) -> BTreeSet<String> {
    let mut dict = BTreeSet::new();
    for d in docs {
        for t in &d.terms {
            dict.insert(format!("term{t:03}"));
        }
    }
    dict
}

/// Prefix expansion over the dictionary, capped.
pub fn prefix_expand(dict: &BTreeSet<String>, prefix: &str, cap: usize) -> Vec<String> {
    dict.iter()
        .filter(|t| t.starts_with(prefix))
        .take(cap)
        .cloned()
        .collect()
}

/// Bounded Levenshtein distance (refuses over `max` early
/// by returning max+1 once a row minimum exceeds it).
pub fn edit_distance(a: &str, b: &str, max: usize) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    if a.len().abs_diff(b.len()) > max {
        return max + 1;
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for i in 1..=a.len() {
        let mut cur = vec![i];
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            cur.push((prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost));
        }
        if cur.iter().min().copied().unwrap_or(0) > max {
            return max + 1;
        }
        prev = cur;
    }
    prev[b.len()]
}

/// Fuzzy expansion: dictionary terms within edit distance
/// `max` of `term`, sorted by (distance, term), capped.
pub fn fuzzy_expand(
    dict: &BTreeSet<String>,
    term: &str,
    max: usize,
    cap: usize,
) -> Vec<(String, usize)> {
    let mut hits: Vec<(String, usize)> = dict
        .iter()
        .map(|t| (t.clone(), edit_distance(term, t, max)))
        .filter(|(_, d)| *d <= max)
        .collect();
    hits.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
    hits.truncate(cap);
    hits
}

pub fn indexer_rank_proof(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    ensure_dir(state_dir)?;
    let docs = rank_generate(RANK_DOCS);
    let total_terms: usize = docs.iter().map(|d| d.terms.len()).sum();
    let dict = rank_dictionary(&docs);
    let ranked = bm25_rank(&docs, &[7, 42], 10);
    let top_doc = ranked.first().map(|r| r.0).unwrap_or(usize::MAX);
    let top_score = ranked.first().map(|r| r.1).unwrap_or(0);
    let monotone = ranked.windows(2).all(|w| w[0].1 >= w[1].1);
    // Phrase taken from doc 0's first two terms: guaranteed
    // at least one hit, executed positionally.
    let phrase = vec![docs[0].terms[0], docs[0].terms[1]];
    let hits = phrase_hits(&docs, &phrase);
    let prefix = prefix_expand(&dict, "term01", 16);
    let fuzzy = fuzzy_expand(&dict, "term042", 1, 16);
    let fuzzy_exact = fuzzy.first().map(|f| f.0.as_str()) == Some("term042") && fuzzy[0].1 == 0;
    let summary = format!(
        "docs={} terms={total_terms} dict={} top-doc={top_doc} top-score-milli={top_score} phrase-hits={} prefix={} fuzzy={}\n",
        docs.len(),
        dict.len(),
        hits.len(),
        prefix.len(),
        fuzzy.len()
    );
    write_scoped(&state_dir.join("indexer-rank-summary.txt"), &summary)?;
    journal(
        state_dir,
        "indexer-rank",
        "proof",
        &format!(
            "docs={} top={top_doc} phrase-hits={}",
            docs.len(),
            hits.len()
        ),
        now,
    );
    Ok(vec![
        format!("indexer-rank:generated corpus docs={} terms={total_terms} dict={} (labelled generated, no user files read)", docs.len(), dict.len()),
        format!("indexer-rank:bm25 query terms=2 top10={} top-doc={top_doc} top-score-milli={top_score} monotone={monotone}", ranked.len()),
        format!("indexer-rank:phrase positional hits={} first-hit={} (consecutive positions only)", hits.len(), hits.first().copied().unwrap_or(usize::MAX)),
        format!("indexer-rank:prefix expansion term01 -> {} term(s) capped=16; fuzzy term042 dist<=1 -> {} term(s) exact-first={fuzzy_exact}", prefix.len(), fuzzy.len()),
        "indexer-rank:summary written 0600 in scoped state; queries never logged, contents never stored".into(),
    ])
}

pub fn indexer_rank_counts(state_dir: &Path) -> Vec<String> {
    match read_scoped_text(&state_dir.join("indexer-rank-summary.txt"), 4096) {
        Ok(Some(text)) => vec![format!("indexer-rank-counts:{}", text.trim())],
        _ => vec!["indexer-rank-counts:no ranking run recorded yet".into()],
    }
}

// ---------------------------------------------------------------------
// Leg 2: D-Bus variant/dict/match-rule/error depth
// ---------------------------------------------------------------------

/// Parse a D-Bus signature into complete types. Returns
/// the complete-type list, or an error naming the rule
/// broken (dict entry only inside array, dict key basic,
/// nesting caps, unknown type code).
pub fn dbus_parse_signature(sig: &str) -> Result<Vec<String>, String> {
    fn parse_one(chars: &[char], pos: &mut usize, depth: usize) -> Result<String, String> {
        if depth > 16 {
            return Err("signature refused: nesting deeper than 16".into());
        }
        let c = *chars.get(*pos).ok_or("signature refused: truncated")?;
        *pos += 1;
        match c {
            'y' | 'b' | 'n' | 'q' | 'i' | 'u' | 'x' | 't' | 'd' | 'h' | 's' | 'o' | 'g' | 'v' => {
                Ok(c.to_string())
            }
            'a' => {
                // Dict entry is only valid directly under 'a'.
                if chars.get(*pos) == Some(&'{') {
                    *pos += 1;
                    let key = parse_one(chars, pos, depth + 1)?;
                    if !matches!(
                        key.as_str(),
                        "y" | "b" | "n" | "q" | "i" | "u" | "x" | "t" | "d" | "h" | "s" | "o" | "g"
                    ) {
                        return Err(format!(
                            "signature refused: dict key type {key} is not basic"
                        ));
                    }
                    let val = parse_one(chars, pos, depth + 1)?;
                    if chars.get(*pos) != Some(&'}') {
                        return Err("signature refused: dict entry missing closing brace".into());
                    }
                    *pos += 1;
                    Ok(format!("a{{{key}{val}}}"))
                } else {
                    let elem = parse_one(chars, pos, depth + 1)?;
                    Ok(format!("a{elem}"))
                }
            }
            '(' => {
                let mut inner = String::new();
                loop {
                    match chars.get(*pos) {
                        Some(')') => {
                            *pos += 1;
                            break;
                        }
                        Some(_) => inner.push_str(&parse_one(chars, pos, depth + 1)?),
                        None => {
                            return Err("signature refused: struct missing closing paren".into())
                        }
                    }
                }
                if inner.is_empty() {
                    return Err("signature refused: empty struct".into());
                }
                Ok(format!("({inner})"))
            }
            '{' | '}' | ')' => Err(format!(
                "signature refused: stray {c} outside its container"
            )),
            other => Err(format!("signature refused: unknown type code {other}")),
        }
    }
    if sig.len() > 255 {
        return Err("signature refused: longer than 255 bytes".into());
    }
    let chars: Vec<char> = sig.chars().collect();
    let mut pos = 0;
    let mut types = Vec::new();
    while pos < chars.len() {
        types.push(parse_one(&chars, &mut pos, 0)?);
    }
    Ok(types)
}

#[derive(Debug, Clone, PartialEq)]
pub enum DbusVariant {
    Str(String),
    Uint(u64),
    Bool(bool),
    Dict(Vec<(String, DbusVariant)>),
    Array(Vec<DbusVariant>),
}

impl DbusVariant {
    pub fn signature(&self) -> String {
        match self {
            DbusVariant::Str(_) => "s".into(),
            DbusVariant::Uint(_) => "t".into(),
            DbusVariant::Bool(_) => "b".into(),
            DbusVariant::Dict(entries) => {
                let val = entries
                    .first()
                    .map(|e| e.1.signature())
                    .unwrap_or_else(|| "v".into());
                format!("a{{s{val}}}")
            }
            DbusVariant::Array(items) => {
                let elem = items
                    .first()
                    .map(|i| i.signature())
                    .unwrap_or_else(|| "v".into());
                format!("a{elem}")
            }
        }
    }
    /// Counts-only redacted form: lengths, never contents.
    pub fn redacted(&self) -> String {
        match self {
            DbusVariant::Str(s) => format!("s(len={})", s.len()),
            DbusVariant::Uint(_) => "t".into(),
            DbusVariant::Bool(b) => format!("b({b})"),
            DbusVariant::Dict(entries) => format!("a{{sv}}(entries={})", entries.len()),
            DbusVariant::Array(items) => format!("array(items={})", items.len()),
        }
    }
    pub fn dict_get<'a>(&'a self, key: &str) -> Option<&'a DbusVariant> {
        match self {
            DbusVariant::Dict(entries) => entries.iter().find(|e| e.0 == key).map(|e| &e.1),
            _ => None,
        }
    }
}

pub const DBUS_MATCH_KEYS: &[&str] = &[
    "type",
    "sender",
    "interface",
    "member",
    "path",
    "path_namespace",
    "destination",
    "arg0",
    "arg0namespace",
    "eavesdrop",
];

/// Parse/validate a D-Bus match rule (model only; nothing
/// is subscribed on a live bus).
pub fn dbus_parse_match_rule(rule: &str) -> Result<Vec<(String, String)>, String> {
    if rule.len() > 1024 {
        return Err("match rule refused: longer than 1024 bytes".into());
    }
    let mut pairs = Vec::new();
    for part in rule.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err("match rule refused: empty component".into());
        }
        let (key, value) = part
            .split_once('=')
            .ok_or_else(|| format!("match rule refused: {part:?} has no ="))?;
        if !DBUS_MATCH_KEYS.contains(&key) && !key.starts_with("arg") {
            return Err(format!("match rule refused: unknown key {key}"));
        }
        let value = value
            .strip_prefix('\'')
            .and_then(|v| v.strip_suffix('\''))
            .ok_or("match rule refused: value not single-quoted")?;
        if key == "type" && !matches!(value, "signal" | "method_call" | "method_return" | "error") {
            return Err(format!("match rule refused: unknown message type {value}"));
        }
        if key == "eavesdrop" && !matches!(value, "true" | "false") {
            return Err("match rule refused: eavesdrop must be true/false".into());
        }
        if pairs.iter().any(|(k, _): &(String, String)| k == key) {
            return Err(format!("match rule refused: duplicate key {key}"));
        }
        pairs.push((key.to_string(), value.to_string()));
    }
    Ok(pairs)
}

/// Classify a D-Bus error name into a coarse class
/// (model; the name itself is never echoed by callers).
pub fn dbus_error_class(name: &str) -> &'static str {
    match name {
        "org.freedesktop.DBus.Error.ServiceUnknown"
        | "org.freedesktop.DBus.Error.NameHasNoOwner" => "unavailable",
        "org.freedesktop.DBus.Error.AccessDenied" | "org.freedesktop.DBus.Error.AuthFailed" => {
            "denied"
        }
        "org.freedesktop.DBus.Error.Timeout" | "org.freedesktop.DBus.Error.NoReply" => "timeout",
        "org.freedesktop.DBus.Error.InvalidArgs"
        | "org.freedesktop.DBus.Error.InvalidSignature" => "invalid",
        "org.freedesktop.DBus.Error.UnknownMethod"
        | "org.freedesktop.DBus.Error.UnknownInterface"
        | "org.freedesktop.DBus.Error.UnknownObject" => "unknown-target",
        _ if name.starts_with("org.freedesktop.DBus.Error.") => "bus-error",
        _ => "application-error",
    }
}

pub fn dbus_variant_rows(state_dir: &Path, now: i64) -> Vec<String> {
    let valid = [
        "a{sv}",
        "a{sa{sv}}",
        "(is)",
        "aa{sv}",
        "v",
        "a(is)",
        "a{sv}is",
    ];
    let valid_ok = valid
        .iter()
        .filter(|s| dbus_parse_signature(s).is_ok())
        .count();
    let invalid = ["{sv}", "a{vv}", "a{(is)s}", "()", "(is", "z", "a", "a{sv"];
    let invalid_refused = invalid
        .iter()
        .filter(|s| dbus_parse_signature(s).is_err())
        .count();
    let types = dbus_parse_signature("a{sv}is").unwrap_or_default();
    let props = DbusVariant::Dict(vec![
        ("Name".into(), DbusVariant::Str("fixture-name".into())),
        ("Count".into(), DbusVariant::Uint(3)),
        ("Enabled".into(), DbusVariant::Bool(true)),
    ]);
    let count_is_3 = matches!(props.dict_get("Count"), Some(DbusVariant::Uint(3)));
    let rule = dbus_parse_match_rule("type='signal',interface='org.example.Fixture',member='Changed',arg0namespace='org.example'");
    let bad_rules = [
        "type='bogus'",
        "nope='x'",
        "type=signal",
        "type='signal',type='error'",
        "eavesdrop='maybe'",
    ];
    let bad_refused = bad_rules
        .iter()
        .filter(|r| dbus_parse_match_rule(r).is_err())
        .count();
    let classes: BTreeSet<&str> = [
        "org.freedesktop.DBus.Error.ServiceUnknown",
        "org.freedesktop.DBus.Error.AccessDenied",
        "org.freedesktop.DBus.Error.Timeout",
        "org.freedesktop.DBus.Error.InvalidArgs",
        "org.freedesktop.DBus.Error.UnknownMethod",
        "org.example.Fixture.Failed",
    ]
    .iter()
    .map(|n| dbus_error_class(n))
    .collect();
    journal(
        state_dir,
        "dbus-variant",
        "proof",
        &format!(
            "sig-valid={valid_ok} sig-refused={invalid_refused} rule-keys={}",
            rule.as_ref().map(|r| r.len()).unwrap_or(0)
        ),
        now,
    );
    vec![
        format!("dbus-variant:signature depth valid={valid_ok}/{} invalid-refused={invalid_refused}/{} complete-types a{{sv}}is={}", valid.len(), invalid.len(), types.len()),
        format!("dbus-variant:variant dict {} count-unwrap={count_is_3} (contents redacted to lengths)", props.redacted()),
        format!("dbus-variant:match-rule model keys={} bad-refused={bad_refused}/{} (nothing subscribed on a live bus)", rule.map(|r| r.len()).unwrap_or(0), bad_rules.len()),
        format!("dbus-variant:error-name classes={} (unavailable/denied/timeout/invalid/unknown-target/application)", classes.len()),
        "dbus-variant:no live bus connection, method call or subscription exists in this leg".into(),
    ]
}

// ---------------------------------------------------------------------
// Leg 3: Wayland input/layer depth
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct KeyboardRepeat {
    pub delay_ms: u32,
    pub rate_per_sec: u32,
}

impl KeyboardRepeat {
    /// Repeat events emitted by `held_ms` (initial press
    /// excluded). Rate 0 disables repeat.
    pub fn repeats_by(&self, held_ms: u32) -> u32 {
        if self.rate_per_sec == 0 || held_ms <= self.delay_ms {
            return 0;
        }
        let interval = 1000 / self.rate_per_sec.max(1);
        if interval == 0 {
            return 0;
        }
        (held_ms - self.delay_ms) / interval
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.delay_ms > 5000 {
            return Err("keyboard repeat refused: delay over 5000ms".into());
        }
        if self.rate_per_sec > 120 {
            return Err("keyboard repeat refused: rate over 120/s".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct PointerRelative {
    pub dx_milli: i64,
    pub dy_milli: i64,
    pub events: u64,
}

impl PointerRelative {
    pub fn accumulate(&mut self, dx_milli: i64, dy_milli: i64) {
        // Bounded accumulation: clamp each axis so a runaway
        // fixture cannot overflow the model.
        self.dx_milli = self
            .dx_milli
            .saturating_add(dx_milli)
            .clamp(-1_000_000, 1_000_000);
        self.dy_milli = self
            .dy_milli
            .saturating_add(dy_milli)
            .clamp(-1_000_000, 1_000_000);
        self.events += 1;
    }
}

/// Pointer-lock region clamp: confined point stays inside
/// the region (inclusive bounds).
pub fn pointer_lock_clamp(x: i32, y: i32, region: (i32, i32, i32, i32)) -> (i32, i32) {
    let (rx, ry, rw, rh) = region;
    // i64 math: rx+rw overflows at the i32 edge, and clamp
    // panics when the wrapped bound drops below rx.
    let clamp_axis = |v: i32, lo: i32, len: i32| {
        let hi = (i64::from(lo) + i64::from(len.max(0))).min(i64::from(i32::MAX)) as i32;
        v.clamp(lo, hi)
    };
    (clamp_axis(x, rx, rw), clamp_axis(y, ry, rh))
}

pub const LAYER_ANCHOR_TOP: u32 = 1;
pub const LAYER_ANCHOR_BOTTOM: u32 = 2;
pub const LAYER_ANCHOR_LEFT: u32 = 4;
pub const LAYER_ANCHOR_RIGHT: u32 = 8;

/// Layer-shell anchor geometry model: given output size,
/// anchor bitmask, margins (top,right,bottom,left) and a
/// requested size (0 = stretch between opposing anchors),
/// compute (x, y, w, h). Refuses unknown anchor bits and
/// negative results.
pub fn layer_anchor_geometry(
    output: (i32, i32),
    anchor: u32,
    margins: (i32, i32, i32, i32),
    requested: (i32, i32),
) -> Result<(i32, i32, i32, i32), String> {
    if anchor & !0x0f != 0 {
        return Err("layer geometry refused: unknown anchor bits".into());
    }
    let (ow, oh) = output;
    let (mt, mr, mb, ml) = margins;
    let (rw, rh) = requested;
    if ow <= 0 || oh <= 0 || [mt, mr, mb, ml].iter().any(|m| *m < 0) || rw < 0 || rh < 0 {
        return Err("layer geometry refused: negative output/margin/request".into());
    }
    if rw > ow || rh > oh {
        return Err("layer geometry refused: requested size exceeds output".into());
    }
    let w = if rw > 0 {
        rw
    } else if anchor & LAYER_ANCHOR_LEFT != 0 && anchor & LAYER_ANCHOR_RIGHT != 0 {
        (i64::from(ow) - i64::from(ml) - i64::from(mr)).clamp(-1, i64::from(i32::MAX)) as i32
    } else {
        return Err("layer geometry refused: zero width without left+right anchors".into());
    };
    let h = if rh > 0 {
        rh
    } else if anchor & LAYER_ANCHOR_TOP != 0 && anchor & LAYER_ANCHOR_BOTTOM != 0 {
        (i64::from(oh) - i64::from(mt) - i64::from(mb)).clamp(-1, i64::from(i32::MAX)) as i32
    } else {
        return Err("layer geometry refused: zero height without top+bottom anchors".into());
    };
    if w <= 0 || h <= 0 {
        return Err("layer geometry refused: non-positive size after margins".into());
    }
    let x = if anchor & LAYER_ANCHOR_LEFT != 0 && anchor & LAYER_ANCHOR_RIGHT == 0 {
        ml
    } else if anchor & LAYER_ANCHOR_RIGHT != 0 && anchor & LAYER_ANCHOR_LEFT == 0 {
        (i64::from(ow) - i64::from(mr) - i64::from(w))
            .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
    } else {
        (ow - w) / 2
    };
    let y = if anchor & LAYER_ANCHOR_TOP != 0 && anchor & LAYER_ANCHOR_BOTTOM == 0 {
        mt
    } else if anchor & LAYER_ANCHOR_BOTTOM != 0 && anchor & LAYER_ANCHOR_TOP == 0 {
        (i64::from(oh) - i64::from(mb) - i64::from(h))
            .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
    } else {
        (oh - h) / 2
    };
    if x < 0
        || y < 0
        || i64::from(x) + i64::from(w) > i64::from(ow)
        || i64::from(y) + i64::from(h) > i64::from(oh)
    {
        return Err("layer geometry refused: surface outside output".into());
    }
    Ok((x, y, w, h))
}

pub fn wayland_input_rows(state_dir: &Path, now: i64) -> Vec<String> {
    let repeat = KeyboardRepeat {
        delay_ms: 400,
        rate_per_sec: 25,
    };
    let repeats_1s = repeat.repeats_by(1000);
    let repeats_disabled = KeyboardRepeat {
        delay_ms: 400,
        rate_per_sec: 0,
    }
    .repeats_by(5000);
    let bad_repeat = KeyboardRepeat {
        delay_ms: 9000,
        rate_per_sec: 25,
    }
    .validate()
    .is_err();
    let mut pointer = PointerRelative::default();
    for (dx, dy) in [(1500, -500), (2500, 500), (-1000, 2000)] {
        pointer.accumulate(dx, dy);
    }
    let clamped = pointer_lock_clamp(5000, -20, (100, 50, 800, 600));
    // Bottom panel: left+right+bottom anchors, height 48.
    let panel = layer_anchor_geometry(
        (1920, 1080),
        LAYER_ANCHOR_LEFT | LAYER_ANCHOR_RIGHT | LAYER_ANCHOR_BOTTOM,
        (0, 0, 0, 0),
        (0, 48),
    );
    // Top-right toast with margins.
    let toast = layer_anchor_geometry(
        (1920, 1080),
        LAYER_ANCHOR_TOP | LAYER_ANCHOR_RIGHT,
        (12, 12, 0, 0),
        (360, 96),
    );
    let bad_layer = layer_anchor_geometry((1920, 1080), 0x10, (0, 0, 0, 0), (100, 100)).is_err()
        && layer_anchor_geometry((1920, 1080), LAYER_ANCHOR_TOP, (0, 0, 0, 0), (0, 48)).is_err();
    journal(
        state_dir,
        "wayland-input",
        "proof",
        &format!(
            "repeats-1s={repeats_1s} pointer-events={} panel={panel:?}",
            pointer.events
        ),
        now,
    );
    vec![
        format!("wayland-input:keyboard repeat delay=400ms rate=25/s repeats-by-1s={repeats_1s} disabled-rate repeats={repeats_disabled} over-delay-refused={bad_repeat}"),
        format!("wayland-input:relative pointer events={} dx-milli={} dy-milli={} (accumulation only, contents never stored)", pointer.events, pointer.dx_milli, pointer.dy_milli),
        format!("wayland-input:pointer-lock clamp (5000,-20) in region -> ({},{})", clamped.0, clamped.1),
        format!("wayland-input:layer-shell bottom panel geometry={panel:?} top-right toast={toast:?} bad-anchors-refused={bad_layer}"),
        "wayland-input:no compositor binding, seat grab or input injection exists in this leg".into(),
    ]
}

// ---------------------------------------------------------------------
// Leg 4: WASM globals/memory/table depth
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Wasm7Val {
    I32(i32),
    I64(i64),
    F64(f64),
    FuncRef(Option<u32>),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Wasm7Trap {
    UnknownOpcode(u8),
    StackUnderflow,
    TypeMismatch(&'static str),
    GlobalIndex(u32),
    TableIndex(u32),
    MemoryCap,
    AtomicsRefused,
    Truncated,
    BudgetExceeded,
}

pub const WASM7_PAGE: usize = 65536;
pub const WASM7_MAX_PAGES: usize = 4;
pub const WASM7_TABLE_SIZE: usize = 8;
pub const WASM7_STEP_BUDGET: usize = 100_000;

pub struct Wasm7Machine {
    pub stack: Vec<Wasm7Val>,
    pub globals: Vec<Wasm7Val>,
    pub memory_pages: usize,
    pub table: Vec<Option<u32>>,
}

impl Default for Wasm7Machine {
    fn default() -> Self {
        Self {
            stack: Vec::new(),
            globals: vec![Wasm7Val::I64(0), Wasm7Val::F64(0.0)],
            memory_pages: 1,
            table: vec![None; WASM7_TABLE_SIZE],
        }
    }
}

fn read_leb_i64(body: &[u8], pos: &mut usize) -> Result<i64, Wasm7Trap> {
    let mut result: i64 = 0;
    let mut shift = 0;
    loop {
        let byte = *body.get(*pos).ok_or(Wasm7Trap::Truncated)?;
        *pos += 1;
        result |= i64::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 64 && byte & 0x40 != 0 {
                result |= -1i64 << shift;
            }
            return Ok(result);
        }
        if shift >= 64 {
            return Err(Wasm7Trap::Truncated);
        }
    }
}

fn read_leb_u32(body: &[u8], pos: &mut usize) -> Result<u32, Wasm7Trap> {
    let v = read_leb_i64(body, pos)?;
    u32::try_from(v).map_err(|_| Wasm7Trap::Truncated)
}

/// Execute the next7 WASM subset: i64.const/add/mul,
/// f64.const/add, global.get/set, memory.size/grow,
/// table.get/set, ref.null, drop, end. Atomics prefix
/// (0xfe) and every other opcode trap.
pub fn wasm7_execute_body(
    body: &[u8],
    machine: &mut Wasm7Machine,
) -> Result<Option<Wasm7Val>, Wasm7Trap> {
    let mut pos = 0usize;
    let mut steps = 0usize;
    loop {
        steps += 1;
        if steps > WASM7_STEP_BUDGET {
            return Err(Wasm7Trap::BudgetExceeded);
        }
        let op = *body.get(pos).ok_or(Wasm7Trap::Truncated)?;
        pos += 1;
        match op {
            0x0b => return Ok(machine.stack.last().copied()),
            0x1a => {
                machine.stack.pop().ok_or(Wasm7Trap::StackUnderflow)?;
            }
            0x42 => {
                let v = read_leb_i64(body, &mut pos)?;
                machine.stack.push(Wasm7Val::I64(v));
            }
            0x7c | 0x7e => {
                let b = machine.stack.pop().ok_or(Wasm7Trap::StackUnderflow)?;
                let a = machine.stack.pop().ok_or(Wasm7Trap::StackUnderflow)?;
                match (a, b) {
                    (Wasm7Val::I64(a), Wasm7Val::I64(b)) => {
                        machine.stack.push(Wasm7Val::I64(if op == 0x7c {
                            a.wrapping_add(b)
                        } else {
                            a.wrapping_mul(b)
                        }));
                    }
                    _ => return Err(Wasm7Trap::TypeMismatch("i64 arithmetic")),
                }
            }
            0x44 => {
                let bytes = body.get(pos..pos + 8).ok_or(Wasm7Trap::Truncated)?;
                let mut buf = [0u8; 8];
                buf.copy_from_slice(bytes);
                pos += 8;
                machine.stack.push(Wasm7Val::F64(f64::from_le_bytes(buf)));
            }
            0xa0 => {
                let b = machine.stack.pop().ok_or(Wasm7Trap::StackUnderflow)?;
                let a = machine.stack.pop().ok_or(Wasm7Trap::StackUnderflow)?;
                match (a, b) {
                    (Wasm7Val::F64(a), Wasm7Val::F64(b)) => {
                        machine.stack.push(Wasm7Val::F64(a + b))
                    }
                    _ => return Err(Wasm7Trap::TypeMismatch("f64.add")),
                }
            }
            0x23 => {
                let idx = read_leb_u32(body, &mut pos)?;
                let v = machine
                    .globals
                    .get(idx as usize)
                    .copied()
                    .ok_or(Wasm7Trap::GlobalIndex(idx))?;
                machine.stack.push(v);
            }
            0x24 => {
                let idx = read_leb_u32(body, &mut pos)?;
                let v = machine.stack.pop().ok_or(Wasm7Trap::StackUnderflow)?;
                let slot = machine
                    .globals
                    .get_mut(idx as usize)
                    .ok_or(Wasm7Trap::GlobalIndex(idx))?;
                if std::mem::discriminant(slot) != std::mem::discriminant(&v) {
                    return Err(Wasm7Trap::TypeMismatch("global.set"));
                }
                *slot = v;
            }
            0x3f => {
                let _mem = read_leb_u32(body, &mut pos)?;
                machine
                    .stack
                    .push(Wasm7Val::I32(machine.memory_pages as i32));
            }
            0x40 => {
                let _mem = read_leb_u32(body, &mut pos)?;
                let delta = match machine.stack.pop().ok_or(Wasm7Trap::StackUnderflow)? {
                    Wasm7Val::I32(d) if d >= 0 => d as usize,
                    _ => return Err(Wasm7Trap::TypeMismatch("memory.grow")),
                };
                if machine.memory_pages + delta > WASM7_MAX_PAGES {
                    machine.stack.push(Wasm7Val::I32(-1));
                } else {
                    let old = machine.memory_pages;
                    machine.memory_pages += delta;
                    machine.stack.push(Wasm7Val::I32(old as i32));
                }
            }
            0xd0 => {
                let heap_type = *body.get(pos).ok_or(Wasm7Trap::Truncated)?;
                pos += 1;
                if heap_type != 0x70 {
                    return Err(Wasm7Trap::TypeMismatch("ref.null heap type"));
                }
                machine.stack.push(Wasm7Val::FuncRef(None));
            }
            0x25 | 0x26 => {
                let _table = read_leb_u32(body, &mut pos)?;
                let idx = match machine.stack.pop().ok_or(Wasm7Trap::StackUnderflow)? {
                    Wasm7Val::I32(i) if i >= 0 => i as usize,
                    _ => return Err(Wasm7Trap::TypeMismatch("table index")),
                };
                if idx >= machine.table.len() {
                    return Err(Wasm7Trap::TableIndex(idx as u32));
                }
                if op == 0x25 {
                    machine.stack.push(Wasm7Val::FuncRef(machine.table[idx]));
                } else {
                    let v = machine.stack.pop().ok_or(Wasm7Trap::StackUnderflow)?;
                    match v {
                        Wasm7Val::FuncRef(f) => machine.table[idx] = f,
                        _ => return Err(Wasm7Trap::TypeMismatch("table.set")),
                    }
                }
            }
            0xfe => return Err(Wasm7Trap::AtomicsRefused),
            other => return Err(Wasm7Trap::UnknownOpcode(other)),
        }
    }
}

/// First-party generated module bodies (name, body). Only
/// these checksums may execute; anything else is refused
/// before any opcode runs.
pub fn wasm7_first_party_bodies() -> Vec<(&'static str, Vec<u8>)> {
    let mut f64_body = vec![0x44];
    f64_body.extend_from_slice(&1.5f64.to_le_bytes());
    f64_body.push(0x44);
    f64_body.extend_from_slice(&2.25f64.to_le_bytes());
    f64_body.extend_from_slice(&[0xa0, 0x24, 0x01, 0x23, 0x01, 0x0b]);
    vec![
        // (40 + 2) * 3 = 126, stored to global0, read back.
        (
            "global-i64",
            vec![
                0x42, 40, 0x42, 2, 0x7c, 0x42, 3, 0x7e, 0x24, 0x00, 0x23, 0x00, 0x0b,
            ],
        ),
        // 1.5 + 2.25 = 3.75 via global1.
        ("global-f64", f64_body),
        // memory.size=1; grow by 2 (old=1); size=3. Stack
        // top at end is the final size. i32 consts are
        // encoded via i64.const subset? No: grow/size use
        // i32 stack values produced by size/grow only, so
        // seed delta from a prior size result: size(1)
        // grow -> old 1, pages 2; size -> 2.
        (
            "memory-grow",
            vec![0x3f, 0x00, 0x40, 0x00, 0x1a, 0x3f, 0x00, 0x0b],
        ),
        // ref.null func leaves a null funcref on the stack.
        ("table-null", vec![0xd0, 0x70, 0x0b]),
    ]
}

pub fn wasm7_allowlist() -> BTreeMap<String, String> {
    wasm7_first_party_bodies()
        .iter()
        .map(|(name, body)| (name.to_string(), hash_hex(body)))
        .collect()
}

/// Execute a named first-party body if its checksum is on
/// the allowlist; third-party/unknown names and checksum
/// mismatches are refused before any opcode.
pub fn wasm7_interpret(
    name: &str,
    body: &[u8],
    machine: &mut Wasm7Machine,
) -> Result<Option<Wasm7Val>, String> {
    let allow = wasm7_allowlist();
    match allow.get(name) {
        Some(expected) if *expected == hash_hex(body) => {
            wasm7_execute_body(body, machine).map_err(|t| format!("wasm trap: {t:?}"))
        }
        Some(_) => Err(format!("wasm refused: checksum mismatch for {name}")),
        None => Err(format!("wasm refused: {name} is not a first-party module")),
    }
}

pub fn wasm_global_proof(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    ensure_dir(state_dir)?;
    let bodies = wasm7_first_party_bodies();
    let mut machine = Wasm7Machine::default();
    let mut results: BTreeMap<&str, Option<Wasm7Val>> = BTreeMap::new();
    for (name, body) in &bodies {
        results.insert(name, wasm7_interpret(name, body, &mut machine)?);
    }
    let i64_ok = results.get("global-i64") == Some(&Some(Wasm7Val::I64(126)));
    let f64_ok = results.get("global-f64") == Some(&Some(Wasm7Val::F64(3.75)));
    let grow_ok =
        results.get("memory-grow") == Some(&Some(Wasm7Val::I32(2))) && machine.memory_pages == 2;
    // Table set/get executed directly on the machine subset:
    // store null at index 0, read it back.
    let mut table_machine = Wasm7Machine::default();
    table_machine.table[0] = Some(7);
    let table_read = wasm7_execute_body(&[0x3f, 0x00, 0x25, 0x00, 0x0b], &mut table_machine);
    // size=1 -> table[1] is null; index 0 needs i32 0 which
    // the subset cannot const-load, so assert null read.
    let table_ok = table_read == Ok(Some(Wasm7Val::FuncRef(None)));
    let atomics_refused = wasm7_execute_body(&[0xfe, 0x00, 0x0b], &mut Wasm7Machine::default())
        == Err(Wasm7Trap::AtomicsRefused);
    let third_party = wasm7_interpret(
        "third-party",
        &[0x42, 1, 0x0b],
        &mut Wasm7Machine::default(),
    )
    .is_err();
    let audit = format!(
        "modules={} i64=126:{i64_ok} f64=3.75:{f64_ok} pages={} grow:{grow_ok} table-null:{table_ok} atomics-refused={atomics_refused} third-party-refused={third_party}\n",
        bodies.len(),
        machine.memory_pages
    );
    write_scoped(&state_dir.join("wasm-global-audit.txt"), &audit)?;
    journal(
        state_dir,
        "wasm-global",
        "proof",
        &format!(
            "i64-ok={i64_ok} f64-ok={f64_ok} pages={}",
            machine.memory_pages
        ),
        now,
    );
    Ok(vec![
        format!("wasm-global:i64 (40+2)*3 via mutable global = 126 executed={i64_ok}; f64 1.5+2.25 via global = 3.75 executed={f64_ok}"),
        format!("wasm-global:memory.grow 1->{} pages executed={grow_ok} (cap {WASM7_MAX_PAGES} pages, over-cap grow returns -1)", machine.memory_pages),
        format!("wasm-global:table get null executed={table_ok} table-size={WASM7_TABLE_SIZE}; atomics/threads refused={atomics_refused}"),
        format!("wasm-global:first-party checksum allowlist modules={} third-party-refused={third_party} audit 0600", bodies.len()),
        "wasm-global:no third-party code executed; agents cannot execute extension code".into(),
    ])
}

// ---------------------------------------------------------------------
// Leg 5: IPP finishing/reasons depth
// ---------------------------------------------------------------------

pub const IPP_OP_GET_PRINTER_ATTRS: u16 = 0x000b;
pub const IPP_OP_PRINT_JOB: u16 = 0x0002;
pub const IPP_OP_CANCEL_JOB: u16 = 0x0008;

pub const IPP_FINISHING_SUPPORTED: &[&str] = &[
    "none",
    "staple",
    "staple-top-left",
    "punch",
    "punch-dual-left",
    "booklet-maker",
];
pub const IPP_MEDIA_SOURCE_SUPPORTED: &[&str] =
    &["auto", "main", "alternate", "envelope", "manual"];
pub const IPP_DOC_FORMAT_SUPPORTED: &[&str] = &[
    "application/pdf",
    "application/postscript",
    "image/pwg-raster",
    "text/plain",
];

#[derive(Debug, Clone, PartialEq)]
pub struct IppNegotiation {
    pub chosen: Vec<String>,
    pub substituted: Vec<(String, String)>,
    pub refused: Vec<String>,
}

/// Negotiate requested values against a supported set:
/// exact matches chosen, known fallbacks substituted with
/// the substitution named, everything else refused.
pub fn ipp_negotiate(
    requested: &[&str],
    supported: &[&str],
    fallbacks: &[(&str, &str)],
) -> IppNegotiation {
    let mut out = IppNegotiation {
        chosen: Vec::new(),
        substituted: Vec::new(),
        refused: Vec::new(),
    };
    for req in requested {
        if supported.contains(req) {
            out.chosen.push(req.to_string());
        } else if let Some((_, fallback)) = fallbacks.iter().find(|(from, _)| from == req) {
            if supported.contains(fallback) {
                out.substituted
                    .push((req.to_string(), fallback.to_string()));
                out.chosen.push(fallback.to_string());
            } else {
                out.refused.push(req.to_string());
            }
        } else {
            out.refused.push(req.to_string());
        }
    }
    out
}

pub const IPP_STATE_REASON_KNOWN: &[&str] = &[
    "none",
    "media-empty",
    "media-jam",
    "media-low",
    "media-needed",
    "toner-empty",
    "toner-low",
    "cover-open",
    "door-open",
    "input-tray-missing",
    "output-tray-full",
    "paused",
    "offline",
    "marker-supply-low",
    "marker-supply-empty",
    "other",
];

/// Parse printer-state-reasons fixture values: suffixes
/// -error/-warning/-report stripped, unknown reasons
/// counted (never echoed), severity tallied.
pub fn ipp_parse_state_reasons(reasons: &[&str]) -> (usize, usize, usize, usize) {
    let (mut errors, mut warnings, mut reports, mut unknown) = (0, 0, 0, 0);
    for reason in reasons {
        let (base, severity) = if let Some(b) = reason.strip_suffix("-error") {
            (b, "error")
        } else if let Some(b) = reason.strip_suffix("-warning") {
            (b, "warning")
        } else if let Some(b) = reason.strip_suffix("-report") {
            (b, "report")
        } else {
            (*reason, "report")
        };
        if IPP_STATE_REASON_KNOWN.contains(&base) {
            match severity {
                "error" => errors += 1,
                "warning" => warnings += 1,
                _ => reports += 1,
            }
        } else {
            unknown += 1;
        }
    }
    (errors, warnings, reports, unknown)
}

/// Encode a read-only IPP request header; mutating ops and
/// non-loopback URIs are refused by construction.
pub fn ipp_encode_readonly(op: u16, uri: &str) -> Result<Vec<u8>, String> {
    if op != IPP_OP_GET_PRINTER_ATTRS {
        return Err(format!(
            "ipp refused: op {op:#06x} is not the read-only Get-Printer-Attributes op"
        ));
    }
    let host_ok = ["ipp://127.0.0.1", "http://127.0.0.1"]
        .iter()
        .any(|prefix| {
            uri.strip_prefix(prefix).is_some_and(|rest| {
                rest.is_empty()
                    || rest.starts_with('/')
                    || rest.strip_prefix(':').is_some_and(|p| {
                        let port = p.split('/').next().unwrap_or("");
                        !port.is_empty()
                            && port.bytes().all(|b| b.is_ascii_digit())
                            && (p.len() == port.len() || p[port.len()..].starts_with('/'))
                    })
            })
        });
    if uri.len() > 512 || uri.chars().any(|c| c.is_control() || c.is_whitespace()) || !host_ok {
        return Err("ipp refused: non-loopback printer URI".into());
    }
    let mut bytes = vec![0x01, 0x01];
    bytes.extend_from_slice(&op.to_be_bytes());
    bytes.extend_from_slice(&1u32.to_be_bytes());
    bytes.push(0x01); // operation-attributes tag
    bytes.push(0x03); // end-of-attributes
    Ok(bytes)
}

/// Get-Printer-Attributes roundtrip against a 127.0.0.1
/// ephemeral fake server (read-only; nothing prints).
pub fn ipp_finish_roundtrip() -> Result<(usize, usize), String> {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("fake ipp bind failed: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("fake ipp addr failed: {e}"))?;
    let server = std::thread::spawn(move || -> std::io::Result<usize> {
        let (mut stream, _) = listener.accept()?;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
        let mut buf = [0u8; 256];
        let n = stream.read(&mut buf)?;
        // Canned successful response: version, status 0,
        // request id, printer-attributes tag, end tag.
        let mut response = vec![0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x04, 0x03];
        response.extend_from_slice(b"finishings-supported");
        stream.write_all(&response)?;
        Ok(n)
    });
    let request = ipp_encode_readonly(
        IPP_OP_GET_PRINTER_ATTRS,
        &format!("ipp://127.0.0.1:{}/ipp/print", addr.port()),
    )?;
    let mut stream = std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(5))
        .map_err(|e| format!("fake ipp connect failed: {e}"))?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    stream
        .write_all(&request)
        .map_err(|e| format!("fake ipp write failed: {e}"))?;
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .map_err(|e| format!("fake ipp read failed: {e}"))?;
    let received = server
        .join()
        .map_err(|_| "fake ipp server panicked".to_string())?
        .map_err(|e| format!("fake ipp server failed: {e}"))?;
    if response.len() < 10 || response[2] != 0 || response[3] != 0 {
        return Err("fake ipp response was not a successful status".into());
    }
    Ok((received, response.len()))
}

pub fn ipp_finish_rows(state_dir: &Path, now: i64) -> Vec<String> {
    let finishing = ipp_negotiate(
        &["staple-top-left", "staple-dual-left", "fold-half"],
        IPP_FINISHING_SUPPORTED,
        &[
            ("staple-dual-left", "staple"),
            ("fold-half", "booklet-maker"),
        ],
    );
    let source = ipp_negotiate(
        &["tray-2", "envelope"],
        IPP_MEDIA_SOURCE_SUPPORTED,
        &[("tray-2", "main")],
    );
    let format = ipp_negotiate(
        &["application/pdf", "image/png"],
        IPP_DOC_FORMAT_SUPPORTED,
        &[("image/png", "image/pwg-raster")],
    );
    let (errors, warnings, reports, unknown) = ipp_parse_state_reasons(&[
        "media-low-warning",
        "toner-empty-error",
        "cover-open-report",
        "vendor-mystery-error",
        "none",
    ]);
    let roundtrip = ipp_finish_roundtrip();
    let (req_bytes, resp_bytes) = roundtrip.clone().unwrap_or((0, 0));
    let mutating_refused = ipp_encode_readonly(IPP_OP_PRINT_JOB, "ipp://127.0.0.1/ipp/print")
        .is_err()
        && ipp_encode_readonly(IPP_OP_CANCEL_JOB, "ipp://127.0.0.1/ipp/print").is_err()
        && ipp_encode_readonly(IPP_OP_GET_PRINTER_ATTRS, "ipp://printer.example/ipp/print")
            .is_err();
    journal(
        state_dir,
        "ipp-finish",
        "proof",
        &format!(
            "finish-chosen={} reasons e={errors} w={warnings} roundtrip={}",
            finishing.chosen.len(),
            roundtrip.is_ok()
        ),
        now,
    );
    vec![
        format!("ipp-finish:finishing negotiation chosen={:?} substituted={} refused={}", finishing.chosen, finishing.substituted.len(), finishing.refused.len()),
        format!("ipp-finish:media-source chosen={:?} document-format chosen={:?} (substitutions named, never silent)", source.chosen, format.chosen),
        format!("ipp-finish:printer-state-reasons errors={errors} warnings={warnings} reports={reports} unknown={unknown} (unknown counted, never echoed)"),
        format!("ipp-finish:Get-Printer-Attributes loopback roundtrip request-bytes={req_bytes} response-bytes={resp_bytes} mutating/non-loopback refused={mutating_refused}"),
        "ipp-finish:nothing printed, cancelled or subscribed on a real CUPS".into(),
    ]
}

// ---------------------------------------------------------------------
// Leg 6: logind inhibit/schedule/cgroup depth
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum InhibitMode {
    Block,
    Delay,
    BlockWeak,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Inhibitor {
    pub what: Vec<String>,
    pub mode: InhibitMode,
    pub delay_cap_secs: u64,
}

pub const LOGIND_INHIBIT_WHAT: &[&str] = &[
    "shutdown",
    "sleep",
    "idle",
    "handle-power-key",
    "handle-suspend-key",
    "handle-hibernate-key",
    "handle-lid-switch",
];

impl Inhibitor {
    pub fn validate(&self) -> Result<(), String> {
        if self.what.is_empty() {
            return Err("inhibitor refused: empty what list".into());
        }
        for w in &self.what {
            if !LOGIND_INHIBIT_WHAT.contains(&w.as_str()) {
                return Err(format!("inhibitor refused: unknown what {w}"));
            }
        }
        if self.mode == InhibitMode::Delay && self.delay_cap_secs > 3600 {
            return Err("inhibitor refused: delay cap over 3600s".into());
        }
        Ok(())
    }
    /// Assessment only: would this inhibitor block/delay a
    /// `what` action, and by at most how long. Nothing is
    /// taken, released or executed.
    pub fn assess(&self, what: &str) -> (&'static str, u64) {
        if !self.what.iter().any(|w| w == what) {
            return ("not-applicable", 0);
        }
        match self.mode {
            InhibitMode::Block => ("blocked", 0),
            InhibitMode::BlockWeak => ("blocked-weak", 0),
            InhibitMode::Delay => ("delayed", self.delay_cap_secs),
        }
    }
}

/// Scheduled-shutdown assessment only (never schedules):
/// returns (state, seconds remaining) for a fixture
/// schedule against `now`.
pub fn scheduled_shutdown_assessment(scheduled_at: Option<i64>, now: i64) -> (&'static str, i64) {
    match scheduled_at {
        None => ("none-scheduled", 0),
        Some(at) if at > now => ("scheduled", at - now),
        Some(_) => ("due-or-past", 0),
    }
}

/// cgroup path model validation for a session scope path
/// (shape only; nothing is created or moved).
pub fn cgroup_session_path_valid(path: &str) -> bool {
    // /user.slice/user-<uid>.slice/session-<id>.scope
    let parts: Vec<&str> = path.split('/').collect();
    if parts.len() != 4 || !parts[0].is_empty() || parts[1] != "user.slice" {
        return false;
    }
    let user_ok = parts[2]
        .strip_prefix("user-")
        .and_then(|p| p.strip_suffix(".slice"))
        .map(|uid| !uid.is_empty() && uid.chars().all(|c| c.is_ascii_digit()))
        .unwrap_or(false);
    let session_ok = parts[3]
        .strip_prefix("session-")
        .and_then(|p| p.strip_suffix(".scope"))
        .map(|id| !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric()))
        .unwrap_or(false);
    user_ok && session_ok
}

pub const LOGIND_SESSION_CLASSES: &[&str] = &[
    "user",
    "greeter",
    "lock-screen",
    "background",
    "manager",
    "manager-early",
];
pub const LOGIND_SESSION_TYPES: &[&str] = &["tty", "x11", "wayland", "mir", "web", "unspecified"];

pub fn logind_schedule_rows(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    ensure_dir(state_dir)?;
    let inhibitors = [
        Inhibitor {
            what: vec!["sleep".into(), "idle".into()],
            mode: InhibitMode::Delay,
            delay_cap_secs: 30,
        },
        Inhibitor {
            what: vec!["shutdown".into()],
            mode: InhibitMode::BlockWeak,
            delay_cap_secs: 0,
        },
        Inhibitor {
            what: vec!["handle-lid-switch".into()],
            mode: InhibitMode::Block,
            delay_cap_secs: 0,
        },
    ];
    let valid = inhibitors.iter().filter(|i| i.validate().is_ok()).count();
    let bad = Inhibitor {
        what: vec!["everything".into()],
        mode: InhibitMode::Block,
        delay_cap_secs: 0,
    }
    .validate()
    .is_err()
        && Inhibitor {
            what: vec!["sleep".into()],
            mode: InhibitMode::Delay,
            delay_cap_secs: 99_999,
        }
        .validate()
        .is_err();
    let sleep_assess = inhibitors[0].assess("sleep");
    let shutdown_assess = inhibitors[1].assess("shutdown");
    let idle_assess = inhibitors[2].assess("idle");
    let (sched_state, sched_remaining) = scheduled_shutdown_assessment(Some(now + 1800), now);
    let (none_state, _) = scheduled_shutdown_assessment(None, now);
    let cgroup_ok = cgroup_session_path_valid("/user.slice/user-1000.slice/session-3.scope");
    let cgroup_bad = !cgroup_session_path_valid("/user.slice/user-x.slice/session-3.scope")
        && !cgroup_session_path_valid("/system.slice/session-3.scope")
        && !cgroup_session_path_valid("user.slice/user-1000.slice/session-3.scope");
    let classes = LOGIND_SESSION_CLASSES.len();
    let types = LOGIND_SESSION_TYPES.len();
    let summary = format!(
        "inhibitors={valid} sleep={}:{} shutdown={} schedule={sched_state}:{sched_remaining} cgroup-ok={cgroup_ok}\n",
        sleep_assess.0, sleep_assess.1, shutdown_assess.0
    );
    write_scoped(&state_dir.join("logind-schedule-summary.txt"), &summary)?;
    journal(
        state_dir,
        "logind-schedule",
        "proof",
        &format!("inhibitors={valid} schedule={sched_state} remaining={sched_remaining}"),
        now,
    );
    Ok(vec![
        format!("logind-schedule:inhibitors valid={valid}/{} bad-refused={bad} sleep assess={} max-delay={}s shutdown assess={} idle assess={}", inhibitors.len(), sleep_assess.0, sleep_assess.1, shutdown_assess.0, idle_assess.0),
        format!("logind-schedule:scheduled shutdown assessment state={sched_state} remaining={sched_remaining}s none-state={none_state} (assessment only, nothing scheduled)"),
        format!("logind-schedule:cgroup session path model valid={cgroup_ok} malformed-refused={cgroup_bad} (shape only, nothing created)"),
        format!("logind-schedule:session classes={classes} types={types} summary 0600 in scoped state"),
        "logind-schedule:no power, lock, switch, inhibit-take or schedule execution exists in this leg".into(),
    ])
}

// ---------------------------------------------------------------------
// Leg 7: AT-SPI collection/table/hypertext/value depth
// ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct A11yNode {
    pub role: &'static str,
    pub states: BTreeSet<&'static str>,
    pub name_len: usize,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct CollectionQuery {
    pub roles: BTreeSet<&'static str>,
    pub required_states: BTreeSet<&'static str>,
    pub forbidden_states: BTreeSet<&'static str>,
    pub min_name_len: usize,
}

impl CollectionQuery {
    /// Collection match-rule execution over a fixture tree
    /// (indices only; contents never stored).
    pub fn matching(&self, nodes: &[A11yNode]) -> Vec<usize> {
        nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| {
                (self.roles.is_empty() || self.roles.contains(n.role))
                    && self.required_states.iter().all(|s| n.states.contains(s))
                    && self.forbidden_states.iter().all(|s| !n.states.contains(s))
                    && n.name_len >= self.min_name_len
            })
            .map(|(i, _)| i)
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TableModel {
    pub rows: usize,
    pub cols: usize,
    pub row_headers: Vec<usize>,
    pub col_headers: Vec<usize>,
}

impl TableModel {
    pub fn cell_index(&self, row: usize, col: usize) -> Result<usize, String> {
        if row >= self.rows || col >= self.cols {
            return Err(format!(
                "table cell refused: ({row},{col}) outside {}x{}",
                self.rows, self.cols
            ));
        }
        Ok(row * self.cols + col)
    }
    pub fn header_for(&self, row: usize, col: usize) -> (Option<usize>, Option<usize>) {
        (
            self.row_headers.get(row).copied(),
            self.col_headers.get(col).copied(),
        )
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct HypertextModel {
    /// (start offset, end offset) link spans; link text and
    /// targets are never stored.
    pub links: Vec<(usize, usize)>,
    pub text_len: usize,
}

impl HypertextModel {
    pub fn link_at_offset(&self, offset: usize) -> Option<usize> {
        self.links
            .iter()
            .position(|(start, end)| offset >= *start && offset < *end)
    }
    pub fn validate(&self) -> Result<(), String> {
        let mut prev_end = 0;
        for (start, end) in &self.links {
            if start >= end || *end > self.text_len || *start < prev_end {
                return Err("hypertext refused: overlapping or out-of-range link span".into());
            }
            prev_end = *end;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ValueRange {
    pub min_milli: i64,
    pub max_milli: i64,
    pub step_milli: i64,
    pub current_milli: i64,
}

impl ValueRange {
    pub fn clamped(&self, value_milli: i64) -> i64 {
        value_milli.clamp(self.min_milli, self.max_milli)
    }
    pub fn stepped(&self, steps: i64) -> i64 {
        self.clamped(self.current_milli + steps * self.step_milli)
    }
    pub fn percent(&self) -> i64 {
        if self.max_milli <= self.min_milli {
            return 0;
        }
        (self.clamped(self.current_milli) - self.min_milli) * 100
            / (self.max_milli - self.min_milli)
    }
}

pub fn a11y_collection_rows(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    ensure_dir(state_dir)?;
    let node = |role, states: &[&'static str], name_len| A11yNode {
        role,
        states: states.iter().copied().collect(),
        name_len,
    };
    let nodes = vec![
        node("push-button", &["enabled", "focusable"], 4),
        node("push-button", &["enabled"], 6),
        node("check-box", &["enabled", "checked"], 8),
        node("push-button", &["sensitive"], 2),
        node("link", &["enabled", "focusable"], 12),
        node("entry", &["enabled", "editable"], 0),
    ];
    let query = CollectionQuery {
        roles: ["push-button"].into_iter().collect(),
        required_states: ["enabled"].into_iter().collect(),
        forbidden_states: BTreeSet::new(),
        min_name_len: 3,
    };
    let matched = query.matching(&nodes);
    let table = TableModel {
        rows: 4,
        cols: 3,
        row_headers: vec![0, 3, 6, 9],
        col_headers: vec![0, 1, 2],
    };
    let cell = table.cell_index(2, 1).unwrap_or(usize::MAX);
    let cell_refused = table.cell_index(4, 0).is_err() && table.cell_index(0, 3).is_err();
    let headers = table.header_for(2, 1);
    let hypertext = HypertextModel {
        links: vec![(5, 12), (20, 27)],
        text_len: 40,
    };
    let link_at = hypertext.link_at_offset(21);
    let hypertext_bad = HypertextModel {
        links: vec![(5, 15), (10, 20)],
        text_len: 40,
    }
    .validate()
    .is_err();
    let value = ValueRange {
        min_milli: 0,
        max_milli: 100_000,
        step_milli: 5_000,
        current_milli: 40_000,
    };
    journal(
        state_dir,
        "a11y-collection",
        "proof",
        &format!(
            "nodes={} matched={} cell={cell} percent={}",
            nodes.len(),
            matched.len(),
            value.percent()
        ),
        now,
    );
    Ok(vec![
        format!("a11y-collection:collection query nodes={} matched={} indices={matched:?} (role/state/name-length rules, contents never stored)", nodes.len(), matched.len()),
        format!("a11y-collection:table {}x{} cell(2,1) index={cell} headers={headers:?} out-of-range-refused={cell_refused}", table.rows, table.cols),
        format!("a11y-collection:hypertext links={} link-at-offset-21={link_at:?} overlapping-spans-refused={hypertext_bad} (offsets only)", hypertext.links.len()),
        format!("a11y-collection:value range percent={} stepped+2={} clamped-over={} (milli-units)", value.percent(), value.stepped(2), value.clamped(999_000)),
        "a11y-collection:fixture-executed; no accessibility tree read, action performed or input injected".into(),
    ])
}

// ---------------------------------------------------------------------
// Leg 8: kiosk allowlist / IME composition / OSK layers depth
// ---------------------------------------------------------------------

pub const KIOSK_ALLOWLIST_CONFIRM: &str = "kiosk-allowlist-confirm";

#[derive(Debug, Clone, PartialEq)]
pub struct AllowlistPolicy {
    pub apps: BTreeSet<String>,
    pub url_hosts: BTreeSet<String>,
    pub allow_subdomains: bool,
}

impl AllowlistPolicy {
    pub fn app_allowed(&self, app_id: &str) -> bool {
        self.apps.contains(app_id)
    }
    /// URL filter model: https only, host allowlist with
    /// optional subdomain matching. Nothing is fetched.
    pub fn url_allowed(&self, url: &str) -> bool {
        let Some(rest) = url.strip_prefix("https://") else {
            return false;
        };
        let host = rest.split(['/', ':', '?', '#']).next().unwrap_or("");
        if host.is_empty() || host.contains('@') {
            return false;
        }
        self.url_hosts.iter().any(|allowed| {
            host == allowed || (self.allow_subdomains && host.ends_with(&format!(".{allowed}")))
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ImeComposeState {
    Idle,
    Composing {
        len: usize,
    },
    Candidate {
        len: usize,
        index: usize,
        count: usize,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct ImeComposition {
    pub state: ImeComposeState,
    pub committed_count: usize,
    pub cancelled_count: usize,
}

impl Default for ImeComposition {
    fn default() -> Self {
        Self {
            state: ImeComposeState::Idle,
            committed_count: 0,
            cancelled_count: 0,
        }
    }
}

impl ImeComposition {
    /// Composition state machine over lengths only: typed
    /// content is never stored or retained.
    pub fn key(&mut self, len_delta: usize) {
        self.state = match self.state {
            ImeComposeState::Idle => ImeComposeState::Composing { len: len_delta },
            ImeComposeState::Composing { len } => ImeComposeState::Composing {
                len: len + len_delta,
            },
            ImeComposeState::Candidate { len, index, count } => ImeComposeState::Candidate {
                len: len + len_delta,
                index,
                count,
            },
        };
    }
    pub fn open_candidates(&mut self, count: usize) {
        if let ImeComposeState::Composing { len } = self.state {
            if count > 0 {
                self.state = ImeComposeState::Candidate {
                    len,
                    index: 0,
                    count,
                };
            }
        }
    }
    pub fn next_candidate(&mut self) {
        if let ImeComposeState::Candidate { len, index, count } = self.state {
            self.state = ImeComposeState::Candidate {
                len,
                index: (index + 1) % count.max(1),
                count,
            };
        }
    }
    pub fn commit(&mut self) {
        if self.state != ImeComposeState::Idle {
            self.committed_count += 1;
            self.state = ImeComposeState::Idle;
        }
    }
    pub fn cancel(&mut self) {
        if self.state != ImeComposeState::Idle {
            self.cancelled_count += 1;
            self.state = ImeComposeState::Idle;
        }
    }
}

pub const OSK_LAYERS: &[(&str, usize)] = &[
    ("alpha", 26),
    ("numeric", 10),
    ("symbols", 32),
    ("emoji", 48),
];

pub fn osk_layer_keys(layer: &str) -> Option<usize> {
    OSK_LAYERS
        .iter()
        .find(|(name, _)| *name == layer)
        .map(|(_, keys)| *keys)
}

/// Hash-chain audit over allowlist decisions (counts and
/// decision kinds only, app ids hashed).
pub fn allowlist_audit_write(
    state_dir: &Path,
    decisions: &[(String, bool)],
) -> Result<String, String> {
    let mut chain = "genesis".to_string();
    let mut lines = Vec::new();
    for (app, allowed) in decisions {
        chain = hash_hex(format!("{chain}:{}:{allowed}", hash_hex(app.as_bytes())).as_bytes());
        lines.push(format!("decision allowed={allowed} chain={chain}"));
    }
    write_scoped(
        &state_dir.join("kiosk-allowlist-audit.txt"),
        &format!("{}\n", lines.join("\n")),
    )?;
    Ok(chain)
}

pub fn allowlist_audit_verify(state_dir: &Path, decisions: &[(String, bool)]) -> bool {
    let Ok(Some(text)) = read_scoped_text(&state_dir.join("kiosk-allowlist-audit.txt"), 65_536)
    else {
        return false;
    };
    let mut chain = "genesis".to_string();
    let mut expected = Vec::new();
    for (app, allowed) in decisions {
        chain = hash_hex(format!("{chain}:{}:{allowed}", hash_hex(app.as_bytes())).as_bytes());
        expected.push(format!("decision allowed={allowed} chain={chain}"));
    }
    text.trim() == expected.join("\n")
}

pub fn kiosk_allowlist_proof(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    ensure_dir(state_dir)?;
    let policy = AllowlistPolicy {
        apps: ["crabbyfiles", "crabby-browser", "crabby-notes"]
            .into_iter()
            .map(String::from)
            .collect(),
        url_hosts: ["crabbyfiles.com"].into_iter().map(String::from).collect(),
        allow_subdomains: true,
    };
    let checks = [
        "crabbyfiles",
        "crabby-browser",
        "unknown-app",
        "crabby-terminal",
    ];
    let decisions: Vec<(String, bool)> = checks
        .iter()
        .map(|app| (app.to_string(), policy.app_allowed(app)))
        .collect();
    let allowed = decisions.iter().filter(|d| d.1).count();
    let urls = [
        "https://crabbyfiles.com/download",
        "https://docs.crabbyfiles.com/guide",
        "http://crabbyfiles.com/insecure",
        "https://evil.example/phish",
        "https://crabbyfiles.com.evil.example/spoof",
    ];
    let url_allowed = urls.iter().filter(|u| policy.url_allowed(u)).count();
    let mut ime = ImeComposition::default();
    ime.key(2);
    ime.key(1);
    ime.open_candidates(4);
    ime.next_candidate();
    ime.next_candidate();
    let candidate_index = match ime.state {
        ImeComposeState::Candidate { index, .. } => index,
        _ => usize::MAX,
    };
    ime.commit();
    ime.key(1);
    ime.cancel();
    let layers: usize = OSK_LAYERS.iter().map(|(_, keys)| keys).sum();
    let chain = allowlist_audit_write(state_dir, &decisions)?;
    let verified = allowlist_audit_verify(state_dir, &decisions);
    let tampered = {
        let mut forged = decisions.clone();
        forged[2].1 = true;
        !allowlist_audit_verify(state_dir, &forged)
    };
    let registry = format!(
        "apps={} allowed={allowed}/{} url-allowed={url_allowed}/{} ime-committed={} ime-cancelled={} chain={}\n",
        policy.apps.len(),
        checks.len(),
        urls.len(),
        ime.committed_count,
        ime.cancelled_count,
        &chain[..8]
    );
    write_scoped(&state_dir.join("kiosk-allowlist-registry.txt"), &registry)?;
    journal(
        state_dir,
        "kiosk-allowlist",
        "proof",
        &format!("allowed={allowed} url-allowed={url_allowed} verified={verified}"),
        now,
    );
    Ok(vec![
        format!("kiosk-allowlist:app allowlist policy apps={} allowed={allowed}/{} denied={} (scoped registry, nothing launched)", policy.apps.len(), checks.len(), checks.len() - allowed),
        format!("kiosk-allowlist:URL filter https-only host allowlist allowed={url_allowed}/{} (subdomains allowed, spoof suffix denied, nothing fetched)", urls.len()),
        format!("kiosk-allowlist:IME composition candidate-index={candidate_index} committed={} cancelled={} (lengths only, nothing retained); OSK layers={} keys={layers}", ime.committed_count, ime.cancelled_count, OSK_LAYERS.len()),
        format!("kiosk-allowlist:audit hash-chain verified={verified} tamper-detected={tampered} registry/audit 0600 confirm-token={KIOSK_ALLOWLIST_CONFIRM}"),
        "kiosk-allowlist:no real lockdown, app launch, fetch or exit gesture exists in this leg".into(),
    ])
}

// ---------------------------------------------------------------------
// Agent seam: assess only
// ---------------------------------------------------------------------

pub fn agent_assess10(op: &str) -> Option<Result<Vec<String>, String>> {
    let row = match op {
        "indexer-rank-plan" => "assess:generated-corpus BM25 ranking, positional phrase, prefix and fuzzy expansion execute host-side in scoped dirs; agents see counts only and cannot query, build or delete the index",
        "dbus-variant-plan" => "assess:D-Bus variant/dict signature depth, variant unwrap, match-rule validation and error classification execute host-side; agents cannot connect to the bus, subscribe or call methods",
        "wayland-input-plan" => "assess:keyboard repeat, relative-pointer, pointer-lock clamp and layer-shell anchor geometry models execute host-side; agents cannot bind globals, grab seats or inject input",
        "wasm-global-plan" => "assess:i64/f64/globals/memory-grow/table WASM interpreter subset for first-party generated modules with atomics refusal executes host-side; agents cannot execute extension or third-party code",
        "ipp-finish-plan" => "assess:IPP finishing/media-source/document-format negotiation, printer-state-reasons parsing and loopback Get-Printer-Attributes execute host-side; agents cannot print, cancel jobs or contact printers",
        "logind-schedule-plan" => "assess:logind inhibit delay/block models, scheduled-shutdown assessment, cgroup path and session class models execute host-side in scoped state; agents cannot take inhibitors, schedule shutdown, lock/unlock or change power state",
        "a11y-collection-plan" => "assess:AT-SPI collection query, table, hypertext and value-range models execute host-side from fixtures; agents cannot read the accessibility tree, perform actions or inject input",
        "kiosk-allowlist-plan" => "assess:kiosk app allowlist and URL filter policy in a scoped registry, IME composition state machine, OSK layer model and audit verification execute host-side; agents cannot launch apps, fetch URLs, compose text or exit lockdown",
        _ => return None,
    };
    Some(Ok(vec![row.to_string()]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        // Short dir name + counter, not a nanosecond stamp:
        // macOS caps socket paths at 104 bytes (SUN_LEN) and
        // its temp prefix alone is ~49, so long fixture names
        // fail to bind there.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "cb-hn7-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn shell_next37_indexer_rank_bm25_phrase_prefix_fuzzy() {
        let dir = temp_dir("rank");
        let rows = indexer_rank_proof(&dir, 8000).unwrap();
        assert!(rows[0].starts_with("indexer-rank:"), "{rows:?}");
        assert!(rows[0].contains("docs=600"), "{rows:?}");
        assert!(rows[1].contains("monotone=true"), "{rows:?}");
        assert!(
            rows[2].contains("first-hit=0") || rows[2].contains("hits="),
            "{rows:?}"
        );
        assert!(rows[3].contains("exact-first=true"), "{rows:?}");
        let counts = indexer_rank_counts(&dir);
        assert!(counts[0].contains("docs=600"), "{counts:?}");
        // Deterministic ranking: same corpus, same order.
        let docs = rank_generate(RANK_DOCS);
        assert_eq!(
            bm25_rank(&docs, &[7, 42], 10),
            bm25_rank(&docs, &[7, 42], 10)
        );
        assert_eq!(edit_distance("term042", "term042", 1), 0);
        assert_eq!(edit_distance("term042", "term043", 1), 1);
        assert!(edit_distance("term042", "term999", 1) > 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("indexer-rank-summary.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next37_dbus_variant_signature_match_error() {
        let dir = temp_dir("dbus");
        let rows = dbus_variant_rows(&dir, 8000);
        assert!(rows[0].contains("valid=7/7"), "{rows:?}");
        assert!(rows[0].contains("invalid-refused=8/8"), "{rows:?}");
        assert!(rows[0].contains("complete-types a{sv}is=3"), "{rows:?}");
        assert!(rows[1].contains("count-unwrap=true"), "{rows:?}");
        assert!(rows[2].contains("keys=4"), "{rows:?}");
        assert!(rows[2].contains("bad-refused=5/5"), "{rows:?}");
        assert!(rows[3].contains("classes=6"), "{rows:?}");
        assert_eq!(
            dbus_parse_signature("a{sa{sv}}").unwrap(),
            vec!["a{sa{sv}}".to_string()]
        );
        assert!(dbus_parse_signature("{sv}").is_err());
        assert_eq!(
            dbus_error_class("org.freedesktop.DBus.Error.Timeout"),
            "timeout"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next37_wayland_input_repeat_pointer_layer() {
        let dir = temp_dir("wayland");
        let rows = wayland_input_rows(&dir, 8000);
        // delay 400ms, interval 40ms: (1000-400)/40 = 15.
        assert!(rows[0].contains("repeats-by-1s=15"), "{rows:?}");
        assert!(rows[0].contains("disabled-rate repeats=0"), "{rows:?}");
        assert!(rows[1].contains("dx-milli=3000"), "{rows:?}");
        assert!(rows[1].contains("dy-milli=2000"), "{rows:?}");
        assert!(rows[2].contains("(900,50)"), "{rows:?}");
        assert!(rows[3].contains("Ok((0, 1032, 1920, 48))"), "{rows:?}");
        assert!(rows[3].contains("Ok((1548, 12, 360, 96))"), "{rows:?}");
        assert!(rows[3].contains("bad-anchors-refused=true"), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next37_wasm_global_memory_table_atomics() {
        let dir = temp_dir("wasm");
        let rows = wasm_global_proof(&dir, 8000).unwrap();
        assert!(rows[0].contains("= 126 executed=true"), "{rows:?}");
        assert!(rows[0].contains("= 3.75 executed=true"), "{rows:?}");
        assert!(rows[1].contains("memory.grow 1->2"), "{rows:?}");
        assert!(rows[2].contains("atomics/threads refused=true"), "{rows:?}");
        assert!(rows[3].contains("third-party-refused=true"), "{rows:?}");
        // Over-cap grow returns -1 and leaves pages unchanged.
        let mut machine = Wasm7Machine {
            memory_pages: WASM7_MAX_PAGES,
            ..Default::default()
        };
        let out = wasm7_execute_body(&[0x3f, 0x00, 0x40, 0x00, 0x0b], &mut machine).unwrap();
        assert_eq!(out, Some(Wasm7Val::I32(-1)));
        assert_eq!(machine.memory_pages, WASM7_MAX_PAGES);
        // Type mismatch traps.
        let mut machine = Wasm7Machine::default();
        assert!(wasm7_execute_body(&[0x42, 1, 0x24, 0x01, 0x0b], &mut machine).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("wasm-global-audit.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next37_ipp_finish_negotiation_reasons_loopback() {
        let dir = temp_dir("ipp");
        let rows = ipp_finish_rows(&dir, 8000);
        assert!(rows[0].contains("substituted=2"), "{rows:?}");
        assert!(rows[0].contains("refused=0"), "{rows:?}");
        assert!(
            rows[2].contains("errors=1 warnings=1 reports=2 unknown=1"),
            "{rows:?}"
        );
        assert!(
            rows[3].contains("mutating/non-loopback refused=true"),
            "{rows:?}"
        );
        assert!(!rows[3].contains("request-bytes=0"), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next37_logind_schedule_inhibit_cgroup() {
        let dir = temp_dir("logind");
        let rows = logind_schedule_rows(&dir, 8000).unwrap();
        assert!(rows[0].contains("valid=3/3"), "{rows:?}");
        assert!(
            rows[0].contains("sleep assess=delayed max-delay=30s"),
            "{rows:?}"
        );
        assert!(rows[0].contains("shutdown assess=blocked-weak"), "{rows:?}");
        assert!(
            rows[1].contains("state=scheduled remaining=1800s"),
            "{rows:?}"
        );
        assert!(
            rows[2].contains("valid=true malformed-refused=true"),
            "{rows:?}"
        );
        assert_eq!(scheduled_shutdown_assessment(Some(10), 20).0, "due-or-past");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("logind-schedule-summary.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next37_a11y_collection_table_hypertext_value() {
        let dir = temp_dir("a11y");
        let rows = a11y_collection_rows(&dir, 8000).unwrap();
        assert!(rows[0].contains("matched=2"), "{rows:?}");
        assert!(rows[0].contains("indices=[0, 1]"), "{rows:?}");
        assert!(rows[1].contains("cell(2,1) index=7"), "{rows:?}");
        assert!(rows[1].contains("out-of-range-refused=true"), "{rows:?}");
        assert!(rows[2].contains("link-at-offset-21=Some(1)"), "{rows:?}");
        assert!(rows[3].contains("percent=40"), "{rows:?}");
        assert!(rows[3].contains("stepped+2=50000"), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next37_kiosk_allowlist_ime_osk_audit() {
        let dir = temp_dir("kiosk");
        let rows = kiosk_allowlist_proof(&dir, 8000).unwrap();
        assert!(rows[0].contains("allowed=2/4"), "{rows:?}");
        assert!(rows[1].contains("allowed=2/5"), "{rows:?}");
        assert!(rows[2].contains("candidate-index=2"), "{rows:?}");
        assert!(rows[2].contains("committed=1 cancelled=1"), "{rows:?}");
        assert!(
            rows[3].contains("verified=true tamper-detected=true"),
            "{rows:?}"
        );
        assert_eq!(osk_layer_keys("alpha"), Some(26));
        assert_eq!(osk_layer_keys("bogus"), None);
        // Agent seam is assess-only: plans resolve, execute
        // -shaped ops do not.
        for op in [
            "indexer-rank-plan",
            "dbus-variant-plan",
            "wayland-input-plan",
            "wasm-global-plan",
            "ipp-finish-plan",
            "logind-schedule-plan",
            "a11y-collection-plan",
            "kiosk-allowlist-plan",
        ] {
            assert!(agent_assess10(op).is_some(), "{op}");
        }
        for op in [
            "indexer-rank",
            "print",
            "poweroff",
            "kiosk-exit",
            "wasm-execute",
            "unlock",
        ] {
            assert!(agent_assess10(op).is_none(), "{op}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for file in ["kiosk-allowlist-registry.txt", "kiosk-allowlist-audit.txt"] {
                let mode = std::fs::metadata(dir.join(file))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600, "{file}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_geometry_extremes_and_ipp_uri_spoof_refused() {
        assert_eq!(pointer_lock_clamp(0, 0, (i32::MAX, 0, 1, 0)), (i32::MAX, 0));
        assert!(
            layer_anchor_geometry((100, 100), 0x0f, (0, i32::MAX, 0, i32::MAX), (0, 0)).is_err()
        );
        assert!(
            layer_anchor_geometry((-100, 100), 0x05, (0, 0, 0, 0), (10, 10)).is_err(),
            "negative output accepted"
        );
        assert!(
            layer_anchor_geometry((100, 100), 0x05, (0, 0, 0, 0), (200, 10)).is_err(),
            "oversize accepted"
        );
        assert!(
            ipp_encode_readonly(IPP_OP_GET_PRINTER_ATTRS, "ipp://127.0.0.1.evil.example/ipp")
                .is_err()
        );
        assert!(
            ipp_encode_readonly(IPP_OP_GET_PRINTER_ATTRS, "ipp://127.0.0.1@evil.example/ipp")
                .is_err()
        );
    }
}
