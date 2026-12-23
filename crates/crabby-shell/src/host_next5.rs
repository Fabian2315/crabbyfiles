//! Host-leg next5-depth executors (shell-next35): seventh
//! depth layer over the shell-next28..34 host legs. Eight
//! legs, executed for real where provable offline / in
//! scoped dirs, fixture/modelled where labelled, honestly
//! unavailable where a host service would be required:
//!
//! 1. Indexer query depth: phrase/prefix/field query
//!    execution over a scoped positional corpus, snippet
//!    model (offsets/lengths/hash only, text never retained
//!    beyond the scoped corpus), index stats + segment
//!    merge execution (0600 segment files), watch-driven
//!    incremental update via snapshot diff. Document names
//!    hashed; queries never logged.
//! 2. D-Bus depth: signal emission encoder model (bytes
//!    built, never sent to a live bus; only to a scoped
//!    fake peer), Properties.Set refusal encoder (refuses
//!    before any byte exists), peer-to-peer fake-socket
//!    roundtrip, nested variant depth (a{sv} holding ao and
//!    a nested variant), error-name mapping model. Names
//!    redacted; no mutating live call exists.
//! 3. Wayland depth: wl_data_device drag-and-drop model
//!    (mime types counted, drop contents hashed+counted,
//!    never stored), wl_subsurface stacking model with
//!    cycle refusal, xdg_popup positioning model (anchor/
//!    gravity/constraint flip+slide), keyboard repeat and
//!    pointer axis models, fake-compositor depth roundtrip
//!    over a scoped Unix socket.
//! 4. WASM depth: SIMD v128 subset executed (v128.const,
//!    i32x4.splat/add/sub/mul, extract/replace lane,
//!    i8x16 shuffle subset), exception-handling try/catch
//!    refusal depth, tail-call return_call subset executed,
//!    threads/atomics and GC prefix refusal depth.
//!    First-party checksum allowlist only; third-party
//!    refused before any opcode; audit 0600.
//! 5. IPP depth: job template attributes model validated
//!    against printer-supported sets, printer defaults
//!    negotiation, subscription renewal model (plan only),
//!    fake-server Get-Printer-Attributes depth with typed
//!    groups (127.0.0.1 ephemeral). Encoder refuses
//!    mutating ops and non-loopback URIs; nothing prints,
//!    subscribes or cancels on a real CUPS.
//! 6. logind depth: session class/type model, user runtime
//!    dir model (paths hashed), inhibitor who/why redaction
//!    model, scheduled power plan assessment only (calendar
//!    spec next-elapse model). No power/lock/switch runs.
//! 7. AT-SPI depth: hyperlink/image/value interface models
//!    (contents never stored), document attributes model,
//!    focus tracking execution in a fixture tree,
//!    announcement dedupe depth. Fixture-executed.
//! 8. Kiosk/IME depth: multi-app session policy execution
//!    in a scoped registry, IME language switching model,
//!    OSK prediction model (lengths only, nothing
//!    retained), lockdown audit export plan (hash-chained
//!    0600 export, counts only).
//!
//! Safety: scoped dirs only (absolute, no parent components,
//! symlinks refused), fixed allowlists, caps/timeouts,
//! counts-only journal/agent forms, network limited to the
//! 127.0.0.1 ephemeral fake IPP server and scoped Unix
//! sockets. Agent seam is plan/assess only; no credential/
//! unlock/power/print/extension-execute verb or CLI op exists.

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
            if md.file_type().is_symlink() {
                return Err("symlink-refused".into());
            }
            if !md.is_file() || md.len() as usize > cap {
                return Err("not-a-regular-file-or-oversize".into());
            }
            std::fs::read_to_string(path)
                .map(Some)
                .map_err(|e| format!("read failed: {e}"))
        }
        Err(_) => Ok(None),
    }
}

// ------------------------------------------------------------ leg 1: indexer query depth

pub const QUERY_MAX_DOCS: usize = 128;
pub const QUERY_MAX_TERMS_PER_DOC: usize = 512;
pub const QUERY_FIELDS: &[&str] = &["title", "body", "ext"];

/// One positional document. Name hashed; body terms keep
/// positions for phrase queries. Contents are the scoped
/// fixture corpus only and are never journalled.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueryDoc {
    pub name_hash: String,
    pub ext: String,
    pub title_terms: Vec<String>,
    pub body_terms: Vec<String>,
}

fn tokenize(text: &str) -> Vec<String> {
    text.to_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty() && t.len() <= 32)
        .take(QUERY_MAX_TERMS_PER_DOC)
        .map(str::to_string)
        .collect()
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueryIndex {
    pub docs: Vec<QueryDoc>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueryKind {
    Phrase(Vec<String>),
    Prefix(String),
    Field(String, String),
    Term(String),
}

/// Parse the fixed query grammar: `"two words"` phrase,
/// `pre*` prefix, `title:x|body:x|ext:txt` field, else a
/// single term. Anything else (operators, wildcards inside,
/// empty) is refused, never guessed.
pub fn query_parse(raw: &str) -> Result<QueryKind, String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > 128 {
        return Err("query refused: empty or oversize".into());
    }
    if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let terms = tokenize(inner);
        if terms.len() < 2 || terms.len() > 8 {
            return Err("query refused: phrase needs 2..=8 terms".into());
        }
        return Ok(QueryKind::Phrase(terms));
    }
    if let Some((field, value)) = raw.split_once(':') {
        if !QUERY_FIELDS.contains(&field) {
            return Err(format!("query refused: field {field:?} not allowlisted"));
        }
        let value = value.to_lowercase();
        if value.is_empty() || value.len() > 32 || !value.chars().all(|c| c.is_ascii_alphanumeric())
        {
            return Err("query refused: field value malformed".into());
        }
        return Ok(QueryKind::Field(field.to_string(), value));
    }
    if let Some(prefix) = raw.strip_suffix('*') {
        let prefix = prefix.to_lowercase();
        if prefix.len() < 2
            || prefix.len() > 32
            || !prefix.chars().all(|c| c.is_ascii_alphanumeric())
        {
            return Err("query refused: prefix malformed".into());
        }
        return Ok(QueryKind::Prefix(prefix));
    }
    let terms = tokenize(raw);
    if terms.len() != 1 {
        return Err("query refused: single term, phrase, prefix or field only".into());
    }
    Ok(QueryKind::Term(terms.into_iter().next().unwrap()))
}

/// Execute a parsed query; returns (name_hash, score) ranked
/// by score desc then hash asc, capped. Phrase requires
/// consecutive body positions; prefix matches term starts.
pub fn query_execute(index: &QueryIndex, query: &QueryKind, cap: usize) -> Vec<(String, u32)> {
    let mut hits: Vec<(String, u32)> = Vec::new();
    for doc in &index.docs {
        let score: u32 = match query {
            QueryKind::Term(term) => {
                let body = doc.body_terms.iter().filter(|t| *t == term).count() as u32;
                let title = doc.title_terms.iter().filter(|t| *t == term).count() as u32;
                body + title * 3
            }
            QueryKind::Prefix(prefix) => doc
                .body_terms
                .iter()
                .chain(doc.title_terms.iter())
                .filter(|t| t.starts_with(prefix.as_str()))
                .count() as u32,
            QueryKind::Field(field, value) => match field.as_str() {
                "title" => doc.title_terms.iter().filter(|t| *t == value).count() as u32 * 3,
                "body" => doc.body_terms.iter().filter(|t| *t == value).count() as u32,
                "ext" => u32::from(doc.ext == *value),
                _ => 0,
            },
            QueryKind::Phrase(terms) => {
                let mut count = 0u32;
                if doc.body_terms.len() >= terms.len() {
                    for start in 0..=doc.body_terms.len() - terms.len() {
                        if &doc.body_terms[start..start + terms.len()] == terms.as_slice() {
                            count += 1;
                        }
                    }
                }
                count * 5
            }
        };
        if score > 0 {
            hits.push((doc.name_hash.clone(), score));
        }
    }
    hits.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    hits.truncate(cap.min(64));
    hits
}

/// Snippet model: for the first phrase/term occurrence,
/// report byte-offset window + length + hash of the window.
/// The snippet text itself is never returned or stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snippet {
    pub term_index: usize,
    pub window_terms: usize,
    pub window_hash: String,
}

pub fn query_snippet(doc: &QueryDoc, term: &str, radius: usize) -> Option<Snippet> {
    let at = doc.body_terms.iter().position(|t| t == term)?;
    let lo = at.saturating_sub(radius.min(8));
    let hi = (at + radius.min(8) + 1).min(doc.body_terms.len());
    Some(Snippet {
        term_index: at,
        window_terms: hi - lo,
        window_hash: hash_hex(doc.body_terms[lo..hi].join(" ").as_bytes()),
    })
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IndexStats {
    pub docs: usize,
    pub distinct_terms: usize,
    pub postings: usize,
    pub avg_body_terms_x10: usize,
}

pub fn query_stats(index: &QueryIndex) -> IndexStats {
    let mut distinct = BTreeSet::new();
    let mut postings = 0usize;
    let mut body_total = 0usize;
    for doc in &index.docs {
        body_total += doc.body_terms.len();
        for term in doc.body_terms.iter().chain(doc.title_terms.iter()) {
            distinct.insert(term.clone());
            postings += 1;
        }
    }
    IndexStats {
        docs: index.docs.len(),
        distinct_terms: distinct.len(),
        postings,
        avg_body_terms_x10: if index.docs.is_empty() {
            0
        } else {
            body_total * 10 / index.docs.len()
        },
    }
}

/// Segment merge execution: two segment indexes merge into
/// one; on name_hash collision the later segment wins
/// (newer write), tombstone-by-absence is not inferred.
/// Returns (merged, collisions_resolved).
pub fn query_merge_segments(a: &QueryIndex, b: &QueryIndex) -> (QueryIndex, usize) {
    let mut by_hash: BTreeMap<String, QueryDoc> = BTreeMap::new();
    for doc in &a.docs {
        by_hash.insert(doc.name_hash.clone(), doc.clone());
    }
    let mut collisions = 0usize;
    for doc in &b.docs {
        if by_hash.insert(doc.name_hash.clone(), doc.clone()).is_some() {
            collisions += 1;
        }
    }
    let mut docs: Vec<QueryDoc> = by_hash.into_values().collect();
    docs.truncate(QUERY_MAX_DOCS);
    (QueryIndex { docs }, collisions)
}

/// Watch-driven incremental update: diff a fresh scoped
/// snapshot (name_hash -> content hash) against the indexed
/// snapshot; returns (added, changed, removed) hashes.
pub fn query_watch_diff(
    indexed: &BTreeMap<String, String>,
    fresh: &BTreeMap<String, String>,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut added = Vec::new();
    let mut changed = Vec::new();
    let mut removed = Vec::new();
    for (name, hash) in fresh {
        match indexed.get(name) {
            None => added.push(name.clone()),
            Some(old) if old != hash => changed.push(name.clone()),
            _ => {}
        }
    }
    for name in indexed.keys() {
        if !fresh.contains_key(name) {
            removed.push(name.clone());
        }
    }
    (added, changed, removed)
}

fn query_fixture_index() -> QueryIndex {
    let doc = |name: &str, ext: &str, title: &str, body: &str| QueryDoc {
        name_hash: hash_hex(name.as_bytes()),
        ext: ext.to_string(),
        title_terms: tokenize(title),
        body_terms: tokenize(body),
    };
    QueryIndex {
        docs: vec![
            doc(
                "alpha.txt",
                "txt",
                "crab shell notes",
                "the quick crab walks the quick shore crab",
            ),
            doc(
                "beta.md",
                "md",
                "shore guide",
                "quick brown fox near the shore",
            ),
            doc(
                "gamma.txt",
                "txt",
                "crab recipes",
                "slow crab soup and crab cakes",
            ),
            doc(
                "delta.log",
                "log",
                "system log",
                "daemon started daemon ready",
            ),
        ],
    }
}

pub fn indexer_query_proof(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    ensure_dir(state_dir)?;
    let index = query_fixture_index();
    // Query execution: phrase / prefix / field / term + refusals.
    let phrase = query_execute(&index, &query_parse("\"quick crab\"")?, 8);
    let phrase_miss = query_execute(&index, &query_parse("\"crab quick\"")?, 8);
    let prefix = query_execute(&index, &query_parse("cra*")?, 8);
    let field_title = query_execute(&index, &query_parse("title:crab")?, 8);
    let field_ext = query_execute(&index, &query_parse("ext:txt")?, 8);
    let refused = ["title:", "owner:x", "a b", "\"one\"", "c*", ""]
        .iter()
        .filter(|q| query_parse(q).is_err())
        .count();
    // Snippet model: offsets/hash only.
    let snippet = query_snippet(&index.docs[0], "crab", 2);
    // Segment merge execution with 0600 segment files.
    let seg_a = QueryIndex {
        docs: index.docs[..3].to_vec(),
    };
    let mut seg_b_docs = vec![index.docs[3].clone()];
    let mut updated = index.docs[0].clone();
    updated.body_terms = tokenize("quick crab updated segment wins");
    seg_b_docs.push(updated);
    let seg_b = QueryIndex { docs: seg_b_docs };
    let seg_line = |idx: &QueryIndex| {
        idx.docs
            .iter()
            .map(|d| format!("{} {} {}", d.name_hash, d.ext, d.body_terms.len()))
            .collect::<Vec<_>>()
            .join("\n")
    };
    write_scoped(
        &state_dir.join("indexer-query/segment-a.txt"),
        &format!("{}\n", seg_line(&seg_a)),
    )?;
    write_scoped(
        &state_dir.join("indexer-query/segment-b.txt"),
        &format!("{}\n", seg_line(&seg_b)),
    )?;
    let (merged, collisions) = query_merge_segments(&seg_a, &seg_b);
    let merged_stats = query_stats(&merged);
    write_scoped(
        &state_dir.join("indexer-query/merged.txt"),
        &format!("{}\n", seg_line(&merged)),
    )?;
    // Watch-driven incremental update via snapshot diff.
    let indexed_snap: BTreeMap<String, String> = index
        .docs
        .iter()
        .map(|d| {
            (
                d.name_hash.clone(),
                hash_hex(d.body_terms.join(" ").as_bytes()),
            )
        })
        .collect();
    let mut fresh_snap = indexed_snap.clone();
    fresh_snap.insert(index.docs[1].name_hash.clone(), hash_hex(b"changed body"));
    fresh_snap.remove(&index.docs[3].name_hash);
    fresh_snap.insert(hash_hex(b"epsilon.txt"), hash_hex(b"new doc"));
    let (added, changed, removed) = query_watch_diff(&indexed_snap, &fresh_snap);
    let rows = vec![
        format!(
            "indexer-query:phrase/prefix/field queries executed scoped (phrase hits={} reversed-phrase hits={} prefix hits={} title-field hits={} ext-field hits={}; malformed refused={refused}/6, queries never logged)",
            phrase.len(),
            phrase_miss.len(),
            prefix.len(),
            field_title.len(),
            field_ext.len()
        ),
        format!(
            "indexer-query:snippet model executed (term-index={} window-terms={} window-hash={}; snippet text never retained)",
            snippet.as_ref().map(|s| s.term_index).unwrap_or(0),
            snippet.as_ref().map(|s| s.window_terms).unwrap_or(0),
            snippet
                .as_ref()
                .map(|s| s.window_hash.as_str())
                .unwrap_or("none")
        ),
        format!(
            "indexer-query:segment merge executed (segments 3+2 docs -> merged docs={} collisions-resolved={collisions}; stats distinct-terms={} postings={} avg-body-x10={}; segment files 0600)",
            merged.docs.len(),
            merged_stats.distinct_terms,
            merged_stats.postings,
            merged_stats.avg_body_terms_x10
        ),
        format!(
            "indexer-query:watch incremental diff executed (added={} changed={} removed={}; snapshot hashes only, names hashed)",
            added.len(),
            changed.len(),
            removed.len()
        ),
    ];
    journal(
        state_dir,
        "indexer-query",
        "proof",
        &format!(
            "phrase={} prefix={} merged={} diff={}/{}/{}",
            phrase.len(),
            prefix.len(),
            merged.docs.len(),
            added.len(),
            changed.len(),
            removed.len()
        ),
        now,
    );
    Ok(rows)
}

pub fn indexer_query_counts(state_dir: &Path) -> Vec<String> {
    let merged = read_scoped_text(&state_dir.join("indexer-query/merged.txt"), 64 * 1024)
        .ok()
        .flatten()
        .map(|t| t.lines().count())
        .unwrap_or(0);
    vec![format!(
        "indexer-query-counts:merged-segment docs={merged} (counts only)"
    )]
}

// ------------------------------------------------------------ leg 2: D-Bus signal depth

pub const DBUS_SIGNAL_ALLOWLIST: &[(&str, &str)] = &[
    ("org.freedesktop.DBus.Properties", "PropertiesChanged"),
    ("org.freedesktop.DBus", "NameOwnerChanged"),
    ("org.freedesktop.DBus", "NameLost"),
];

/// Signal emission encoder model: builds wire bytes for an
/// allowlisted signal. The bytes are never sent to a live
/// bus by this code; the only consumer is the scoped fake
/// peer roundtrip below (and tests).
pub fn dbus_encode_signal(
    serial: u32,
    path: &str,
    interface: &str,
    member: &str,
    signature: &str,
    body: &[u8],
) -> Result<Vec<u8>, String> {
    if !DBUS_SIGNAL_ALLOWLIST.contains(&(interface, member)) {
        return Err(format!(
            "signal refused: {interface}.{member} not in emission allowlist"
        ));
    }
    if !crate::host_next4::dbus_valid_object_path(path) {
        return Err("signal refused: object path malformed".into());
    }
    if body.len() > 64 * 1024 || signature.len() > 64 {
        return Err("signal refused: body/signature oversize".into());
    }
    fn pad(buf: &mut Vec<u8>, align: usize) {
        while buf.len() % align != 0 {
            buf.push(0);
        }
    }
    fn put_string(buf: &mut Vec<u8>, s: &str) {
        buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
    }
    let mut probe = vec![0u8; 16];
    let start = probe.len();
    let field = |probe: &mut Vec<u8>, code: u8, sig: &str, value: &str| {
        pad(probe, 8);
        probe.push(code);
        probe.push(sig.len() as u8);
        probe.extend_from_slice(sig.as_bytes());
        probe.push(0);
        if sig == "g" {
            probe.push(value.len() as u8);
            probe.extend_from_slice(value.as_bytes());
            probe.push(0);
        } else {
            pad(probe, 4);
            put_string(probe, value);
        }
    };
    field(&mut probe, 1, "o", path);
    field(&mut probe, 2, "s", interface);
    field(&mut probe, 3, "s", member);
    if !signature.is_empty() {
        field(&mut probe, 8, "g", signature);
    }
    let fields = probe[start..].to_vec();
    let mut msg = vec![b'l', 4, 0, 1]; // little-endian, SIGNAL, flags 0, v1
    msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
    msg.extend_from_slice(&serial.to_le_bytes());
    msg.extend_from_slice(&(fields.len() as u32).to_le_bytes());
    msg.extend_from_slice(&fields);
    pad(&mut msg, 8);
    msg.extend_from_slice(body);
    Ok(msg)
}

/// Properties.Set refusal encoder: the mutating member is
/// refused before any byte is produced. There is no code
/// path that encodes a Set call.
pub fn dbus_encode_properties_set(
    _serial: u32,
    _path: &str,
    _interface: &str,
    _property: &str,
) -> Result<Vec<u8>, String> {
    Err("Properties.Set refused: mutating D-Bus calls are not encodable by this executor".into())
}

/// Nested variant depth parser over a fixture body:
/// a{sv} where values may be `ao` (array of object paths)
/// or `v` (nested variant holding `u`/`s`). Returns
/// (keys, object_paths, nested_variants, scalars).
/// Values counted, never retained; paths validated only.
pub fn dbus_parse_nested_variant_body(body: &[u8]) -> Option<(usize, usize, usize, usize)> {
    fn get_u32(body: &[u8], at: usize) -> Option<u32> {
        body.get(at..at + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn align(at: &mut usize, n: usize) {
        while *at % n != 0 {
            *at += 1;
        }
    }
    fn read_string(body: &[u8], at: &mut usize) -> Option<String> {
        align(at, 4);
        let len = get_u32(body, *at)? as usize;
        *at += 4;
        if len > 4096 || *at + len + 1 > body.len() {
            return None;
        }
        let value = std::str::from_utf8(body.get(*at..*at + len)?)
            .ok()?
            .to_string();
        *at += len + 1;
        Some(value)
    }
    fn read_sig(body: &[u8], at: &mut usize) -> Option<String> {
        let len = *body.get(*at)? as usize;
        *at += 1;
        if len > 64 || *at + len + 1 > body.len() {
            return None;
        }
        let sig = std::str::from_utf8(body.get(*at..*at + len)?)
            .ok()?
            .to_string();
        *at += len + 1;
        Some(sig)
    }
    let array_len = get_u32(body, 0)? as usize;
    if array_len > 256 * 1024 {
        return None;
    }
    let end = (4 + array_len).min(body.len());
    let mut at = 4usize;
    let (mut keys, mut paths, mut nested, mut scalars) = (0, 0, 0, 0);
    while at < end {
        align(&mut at, 8);
        if at >= end {
            break;
        }
        let _key = read_string(body, &mut at)?;
        let sig = read_sig(body, &mut at)?;
        match sig.as_str() {
            "ao" => {
                align(&mut at, 4);
                let bytes = get_u32(body, at)? as usize;
                at += 4;
                if bytes > 64 * 1024 {
                    return None;
                }
                let arr_end = (at + bytes).min(body.len());
                while at < arr_end {
                    let path = read_string(body, &mut at)?;
                    if !crate::host_next4::dbus_valid_object_path(&path) {
                        return None;
                    }
                    paths += 1;
                    if paths > 256 {
                        return None;
                    }
                }
            }
            "v" => {
                let inner = read_sig(body, &mut at)?;
                match inner.as_str() {
                    "u" | "b" => {
                        align(&mut at, 4);
                        at += 4;
                        if at > body.len() {
                            return None;
                        }
                    }
                    "s" | "o" => {
                        let _ = read_string(body, &mut at)?;
                    }
                    _ => return None,
                }
                nested += 1;
            }
            "u" | "b" => {
                align(&mut at, 4);
                at += 4;
                if at > body.len() {
                    return None;
                }
                scalars += 1;
            }
            "s" | "o" => {
                let _ = read_string(body, &mut at)?;
                scalars += 1;
            }
            _ => return None,
        }
        keys += 1;
        if keys > 256 {
            return None;
        }
    }
    Some((keys, paths, nested, scalars))
}

fn dbus_fixture_nested_body() -> Vec<u8> {
    fn pad(buf: &mut Vec<u8>, align: usize) {
        while buf.len() % align != 0 {
            buf.push(0);
        }
    }
    fn put_string(buf: &mut Vec<u8>, s: &str) {
        pad(buf, 4);
        buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
    }
    fn put_sig(buf: &mut Vec<u8>, sig: &str) {
        buf.push(sig.len() as u8);
        buf.extend_from_slice(sig.as_bytes());
        buf.push(0);
    }
    // Build with a 4-byte length prefix placeholder so
    // 8-alignment matches the parser's body offsets.
    let mut probe = vec![0u8; 4];
    // entry 1: "Objects" -> variant ao [/a, /b/c]
    pad(&mut probe, 8);
    put_string(&mut probe, "Objects");
    put_sig(&mut probe, "ao");
    pad(&mut probe, 4);
    let len_at = probe.len();
    probe.extend_from_slice(&0u32.to_le_bytes());
    let arr_start = probe.len();
    put_string(&mut probe, "/org/example/One");
    put_string(&mut probe, "/org/example/Two");
    let arr_len = (probe.len() - arr_start) as u32;
    probe[len_at..len_at + 4].copy_from_slice(&arr_len.to_le_bytes());
    // entry 2: "Nested" -> variant v holding u=9
    pad(&mut probe, 8);
    put_string(&mut probe, "Nested");
    put_sig(&mut probe, "v");
    put_sig(&mut probe, "u");
    pad(&mut probe, 4);
    probe.extend_from_slice(&9u32.to_le_bytes());
    // entry 3: "Ready" -> variant b=1
    pad(&mut probe, 8);
    put_string(&mut probe, "Ready");
    put_sig(&mut probe, "b");
    pad(&mut probe, 4);
    probe.extend_from_slice(&1u32.to_le_bytes());
    let entries_len = (probe.len() - 4) as u32;
    probe[0..4].copy_from_slice(&entries_len.to_le_bytes());
    probe
}

/// Error-name mapping model: allowlisted error names map to
/// coarse categories for UI; unknown names map to
/// "unknown" and are never echoed back.
pub fn dbus_error_category(name: &str) -> &'static str {
    match name {
        "org.freedesktop.DBus.Error.UnknownMethod"
        | "org.freedesktop.DBus.Error.UnknownInterface"
        | "org.freedesktop.DBus.Error.UnknownObject" => "not-found",
        "org.freedesktop.DBus.Error.AccessDenied" | "org.freedesktop.DBus.Error.AuthFailed" => {
            "denied"
        }
        "org.freedesktop.DBus.Error.Timeout" | "org.freedesktop.DBus.Error.NoReply" => "timeout",
        "org.freedesktop.DBus.Error.InvalidArgs" => "invalid-args",
        "org.freedesktop.DBus.Error.ServiceUnknown"
        | "org.freedesktop.DBus.Error.NameHasNoOwner" => "unavailable",
        _ => "unknown",
    }
}

/// Peer-to-peer fake-socket roundtrip: client sends an
/// allowlisted signal frame to a scoped fake peer; peer
/// validates type/interface/member and replies with a
/// method-return fixture. No bus daemon is contacted.
#[cfg(unix)]
pub fn dbus_fake_peer_roundtrip(state_dir: &Path) -> Result<(u8, String), String> {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    let dir = state_dir.join("db5");
    ensure_dir(&dir)?;
    let sock = dir.join("p.sock");
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).map_err(|e| format!("fake peer bind failed: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("fake peer nonblocking failed: {e}"))?;
    let server = std::thread::spawn(move || -> Result<(), String> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut stream = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() > deadline {
                        return Err("fake peer accept timeout".into());
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => return Err(format!("fake peer accept failed: {e}")),
            }
        };
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .ok();
        let mut buf = vec![0u8; 8192];
        let n = stream
            .read(&mut buf)
            .map_err(|e| format!("fake peer read failed: {e}"))?;
        buf.truncate(n);
        let header = crate::host_next4::dbus_parse_header_fields(&buf)
            .ok_or("fake peer: signal unparseable")?;
        if header.msg_type != 4
            || header.interface.as_deref() != Some("org.freedesktop.DBus.Properties")
            || header.member.as_deref() != Some("PropertiesChanged")
            || !header.path_ok
        {
            return Err("fake peer: frame outside signal allowlist refused".into());
        }
        let reply = crate::host_next4::dbus_fixture_message(2, 77, header.serial, None, "", &[]);
        stream
            .write_all(&reply)
            .map_err(|e| format!("fake peer write failed: {e}"))?;
        Ok(())
    });
    let signal = dbus_encode_signal(
        11,
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus.Properties",
        "PropertiesChanged",
        "sa{sv}as",
        &[],
    )?;
    let mut client =
        UnixStream::connect(&sock).map_err(|e| format!("fake peer connect failed: {e}"))?;
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .ok();
    client
        .write_all(&signal)
        .map_err(|e| format!("fake peer signal write failed: {e}"))?;
    let mut buf = vec![0u8; 8192];
    let n = client
        .read(&mut buf)
        .map_err(|e| format!("fake peer reply read failed: {e}"))?;
    buf.truncate(n);
    let server_result = server.join().map_err(|_| "fake peer thread panicked")?;
    let _ = std::fs::remove_file(&sock);
    server_result?;
    let header =
        crate::host_next4::dbus_parse_header_fields(&buf).ok_or("fake peer reply unparseable")?;
    if header.msg_type != 2 || header.reply_serial != Some(11) {
        return Err("fake peer reply header mismatch".into());
    }
    Ok((header.msg_type, "PropertiesChanged".to_string()))
}

pub fn dbus_signal_rows(state_dir: &Path, now: i64) -> Vec<String> {
    let signal = dbus_encode_signal(
        11,
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus.Properties",
        "PropertiesChanged",
        "sa{sv}as",
        &[],
    );
    let signal_parsed = signal
        .as_ref()
        .ok()
        .and_then(|bytes| crate::host_next4::dbus_parse_header_fields(bytes));
    let signal_refused = [
        ("com.example.Secret", "Leak"),
        ("org.freedesktop.DBus.Properties", "Set"),
    ]
    .iter()
    .filter(|(iface, member)| {
        dbus_encode_signal(1, "/org/freedesktop/DBus", iface, member, "", &[]).is_err()
    })
    .count();
    let set_refused = dbus_encode_properties_set(
        1,
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus.Properties",
        "Fixture",
    )
    .is_err();
    let nested = dbus_parse_nested_variant_body(&dbus_fixture_nested_body());
    let categories: Vec<&str> = [
        "org.freedesktop.DBus.Error.UnknownMethod",
        "org.freedesktop.DBus.Error.AccessDenied",
        "org.freedesktop.DBus.Error.Timeout",
        "com.example.PrivateError",
    ]
    .iter()
    .map(|n| dbus_error_category(n))
    .collect();
    #[cfg(unix)]
    let peer = dbus_fake_peer_roundtrip(state_dir);
    #[cfg(not(unix))]
    let peer: Result<(u8, String), String> = Err("unix sockets unavailable on this host".into());
    let peer_row = match &peer {
        Ok((msg_type, member)) => format!(
            "dbus-signal:peer-to-peer fake-socket roundtrip executed scoped (signal {member} acked type={msg_type}; never sent to a live bus, names redacted)"
        ),
        Err(e) => format!(
            "dbus-signal:peer-to-peer fake-socket roundtrip unavailable ({e}); encoder models still executed"
        ),
    };
    let rows = vec![
        format!(
            "dbus-signal:signal emission encoder executed (type={} interface={} member={} bytes={}; non-allowlisted refused={signal_refused}/2, emission is model+fake-peer only)",
            signal_parsed.as_ref().map(|h| h.msg_type).unwrap_or(0),
            signal_parsed
                .as_ref()
                .and_then(|h| h.interface.as_deref())
                .unwrap_or("none"),
            signal_parsed
                .as_ref()
                .and_then(|h| h.member.as_deref())
                .unwrap_or("none"),
            signal.as_ref().map(|b| b.len()).unwrap_or(0)
        ),
        format!(
            "dbus-signal:Properties.Set refusal encoder executed (refused before any byte={set_refused}; no mutating call is encodable)"
        ),
        format!(
            "dbus-signal:nested variant depth parsed (a{{sv}} keys={} ao-paths={} nested-variants={} scalars={}; error categories {} ; unknown names never echoed)",
            nested.map(|n| n.0).unwrap_or(0),
            nested.map(|n| n.1).unwrap_or(0),
            nested.map(|n| n.2).unwrap_or(0),
            nested.map(|n| n.3).unwrap_or(0),
            categories.join("/")
        ),
        peer_row,
    ];
    journal(
        state_dir,
        "dbus-signal",
        "proof",
        &format!(
            "signal_bytes={} set_refused={set_refused} peer={}",
            signal.map(|b| b.len()).unwrap_or(0),
            peer.is_ok()
        ),
        now,
    );
    rows
}

// ------------------------------------------------------------ leg 3: Wayland DnD depth

pub const DND_MIME_ALLOWLIST: &[&str] = &[
    "text/plain;charset=utf-8",
    "text/uri-list",
    "image/png",
    "application/x-crabby-files",
];

/// wl_data_device drag model. Offer mime types counted;
/// drop payload is hashed + counted, never stored.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DragModel {
    pub offered: Vec<String>,
    pub accepted: Option<String>,
    pub entered: bool,
    pub dropped_bytes: usize,
    pub dropped_hash: String,
    pub finished: bool,
}

impl DragModel {
    pub fn offer(&mut self, mime: &str) -> Result<(), String> {
        if !DND_MIME_ALLOWLIST.contains(&mime) {
            return Err(format!("drag offer refused: mime {mime:?} not allowlisted"));
        }
        if self.offered.len() >= 16 {
            return Err("drag offer refused: mime cap".into());
        }
        if !self.offered.iter().any(|m| m == mime) {
            self.offered.push(mime.to_string());
        }
        Ok(())
    }
    pub fn enter(&mut self) {
        self.entered = true;
    }
    pub fn accept(&mut self, mime: Option<&str>) -> Result<(), String> {
        if !self.entered {
            return Err("drag accept refused: no enter".into());
        }
        match mime {
            None => {
                self.accepted = None;
                Ok(())
            }
            Some(m) if self.offered.iter().any(|o| o == m) => {
                self.accepted = Some(m.to_string());
                Ok(())
            }
            Some(_) => Err("drag accept refused: mime not offered".into()),
        }
    }
    pub fn drop_payload(&mut self, payload: &[u8]) -> Result<(), String> {
        if self.accepted.is_none() {
            return Err("drag drop refused: nothing accepted".into());
        }
        if payload.len() > 1024 * 1024 {
            return Err("drag drop refused: payload oversize".into());
        }
        self.dropped_bytes = payload.len();
        self.dropped_hash = hash_hex(payload);
        Ok(())
    }
    pub fn finish(&mut self) -> Result<(), String> {
        if self.dropped_hash.is_empty() {
            return Err("drag finish refused: no drop".into());
        }
        self.finished = true;
        Ok(())
    }
}

/// wl_subsurface stacking model: ordered child list per
/// parent; place_above/below reorders; a surface cannot be
/// its own ancestor (cycle refused).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubsurfaceStack {
    pub parent_of: BTreeMap<u32, u32>,
    pub order: BTreeMap<u32, Vec<u32>>,
}

impl SubsurfaceStack {
    pub fn add(&mut self, child: u32, parent: u32) -> Result<(), String> {
        if child == parent {
            return Err("subsurface refused: self-parent cycle".into());
        }
        // Walk ancestors of parent; child must not appear.
        let mut cur = parent;
        for _ in 0..64 {
            if cur == child {
                return Err("subsurface refused: ancestor cycle".into());
            }
            match self.parent_of.get(&cur) {
                Some(next) => cur = *next,
                None => break,
            }
        }
        if self.parent_of.contains_key(&child) {
            return Err("subsurface refused: already has a parent".into());
        }
        self.parent_of.insert(child, parent);
        self.order.entry(parent).or_default().push(child);
        Ok(())
    }
    pub fn place(&mut self, child: u32, sibling: u32, above: bool) -> Result<(), String> {
        let parent = *self
            .parent_of
            .get(&child)
            .ok_or("subsurface place refused: unknown child")?;
        if sibling != parent && self.parent_of.get(&sibling) != Some(&parent) {
            return Err("subsurface place refused: sibling not in same parent".into());
        }
        let list = self.order.entry(parent).or_default();
        list.retain(|c| *c != child);
        let at = if sibling == parent {
            if above {
                0
            } else {
                list.len()
            }
        } else {
            let pos = list
                .iter()
                .position(|c| *c == sibling)
                .ok_or("subsurface place refused: sibling missing")?;
            if above {
                pos + 1
            } else {
                pos
            }
        };
        list.insert(at.min(list.len()), child);
        Ok(())
    }
    pub fn stacking(&self, parent: u32) -> Vec<u32> {
        self.order.get(&parent).cloned().unwrap_or_default()
    }
}

/// xdg_popup positioning model: anchor rect + gravity +
/// constraint adjustment (flip_x/flip_y/slide_x/slide_y)
/// against output bounds. Pure geometry, executed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PopupPositioner {
    pub anchor: (i32, i32, i32, i32), // x, y, w, h
    pub size: (i32, i32),
    pub gravity: (i32, i32), // -1/0/1 per axis
    pub flip_x: bool,
    pub flip_y: bool,
    pub slide_x: bool,
    pub slide_y: bool,
}

impl PopupPositioner {
    pub fn place(&self, output: (i32, i32)) -> (i32, i32, bool, bool) {
        let (ax, ay, aw, ah) = self.anchor;
        let (w, h) = self.size;
        let mut x = match self.gravity.0 {
            1 => ax + aw,
            -1 => ax - w,
            _ => ax + (aw - w) / 2,
        };
        let mut y = match self.gravity.1 {
            1 => ay + ah,
            -1 => ay - h,
            _ => ay + (ah - h) / 2,
        };
        let (mut flipped_x, mut flipped_y) = (false, false);
        if self.flip_x && (x < 0 || x + w > output.0) {
            let alt = if self.gravity.0 >= 0 { ax - w } else { ax + aw };
            if alt >= 0 && alt + w <= output.0 {
                x = alt;
                flipped_x = true;
            }
        }
        if self.flip_y && (y < 0 || y + h > output.1) {
            let alt = if self.gravity.1 >= 0 { ay - h } else { ay + ah };
            if alt >= 0 && alt + h <= output.1 {
                y = alt;
                flipped_y = true;
            }
        }
        if self.slide_x {
            x = x.clamp(0, (output.0 - w).max(0));
        }
        if self.slide_y {
            y = y.clamp(0, (output.1 - h).max(0));
        }
        (x, y, flipped_x, flipped_y)
    }
}

/// Keyboard repeat model: wl_keyboard repeat_info rate/delay
/// produce a deterministic repeat schedule (counts only;
/// key contents never stored).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyRepeat {
    pub rate_per_sec: u32,
    pub delay_ms: u32,
}

impl KeyRepeat {
    pub fn validate(&self) -> Result<(), String> {
        if self.rate_per_sec > 100 || self.delay_ms > 5000 {
            return Err("key repeat refused: rate/delay outside caps".into());
        }
        Ok(())
    }
    /// Repeats emitted while held for `held_ms`.
    pub fn repeats(&self, held_ms: u32) -> u32 {
        if self.rate_per_sec == 0 || held_ms <= self.delay_ms {
            return 0;
        }
        ((held_ms - self.delay_ms) as u64 * self.rate_per_sec as u64 / 1000) as u32
    }
}

/// Pointer axis model: discrete scroll steps accumulate
/// with a remainder so fractional deltas are not lost.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PointerAxis {
    pub steps: i64,
    pub remainder_milli: i64,
}

impl PointerAxis {
    pub fn accumulate(&mut self, delta_milli: i64, step_milli: i64) -> Result<i64, String> {
        // checked_abs: i64::MIN.abs() panics in debug and wraps
        // negative in release, slipping past the cap.
        if step_milli <= 0
            || delta_milli.checked_abs().is_none_or(|d| d > 1_000_000)
            || self
                .remainder_milli
                .checked_abs()
                .is_none_or(|r| r > 1_000_000)
        {
            return Err("pointer axis refused: delta/step outside caps".into());
        }
        let remainder = self
            .remainder_milli
            .checked_add(delta_milli)
            .ok_or("pointer axis refused: remainder overflow")?;
        let whole = remainder / step_milli;
        self.remainder_milli = remainder - whole * step_milli;
        self.steps = self
            .steps
            .checked_add(whole)
            .ok_or("pointer axis refused: steps overflow")?;
        Ok(whole)
    }
}

/// Fake-compositor depth roundtrip: length-prefixed frames
/// (offer/enter/accept/drop/finish) over a scoped Unix
/// socket; server validates order + mime allowlist and
/// replies with counts only.
#[cfg(unix)]
pub fn wayland_fake_dnd_roundtrip(state_dir: &Path) -> Result<(usize, usize), String> {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    let dir = state_dir.join("wl5");
    ensure_dir(&dir)?;
    let sock = dir.join("c.sock");
    let _ = std::fs::remove_file(&sock);
    let listener =
        UnixListener::bind(&sock).map_err(|e| format!("fake compositor bind failed: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("fake compositor nonblocking failed: {e}"))?;
    let server = std::thread::spawn(move || -> Result<(), String> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut stream = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() > deadline {
                        return Err("fake compositor accept timeout".into());
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => return Err(format!("fake compositor accept failed: {e}")),
            }
        };
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .ok();
        let mut drag = DragModel::default();
        let mut frames = 0usize;
        loop {
            let mut len_buf = [0u8; 4];
            stream
                .read_exact(&mut len_buf)
                .map_err(|e| format!("fake compositor frame read failed: {e}"))?;
            let len = u32::from_le_bytes(len_buf) as usize;
            if len == 0 || len > 8192 {
                return Err("fake compositor refused: frame size outside caps".into());
            }
            let mut buf = vec![0u8; len];
            stream
                .read_exact(&mut buf)
                .map_err(|e| format!("fake compositor payload read failed: {e}"))?;
            let text =
                std::str::from_utf8(&buf).map_err(|_| "fake compositor refused: non-utf8 frame")?;
            let mut parts = text.splitn(2, ':');
            let op = parts.next().unwrap_or("");
            let arg = parts.next().unwrap_or("");
            match op {
                "offer" => drag.offer(arg)?,
                "enter" => drag.enter(),
                "accept" => drag.accept(Some(arg))?,
                "drop" => drag.drop_payload(arg.as_bytes())?,
                "finish" => {
                    drag.finish()?;
                    frames += 1;
                    break;
                }
                _ => {
                    return Err(format!(
                        "fake compositor refused: op {op:?} not allowlisted"
                    ))
                }
            }
            frames += 1;
            if frames > 32 {
                return Err("fake compositor refused: frame cap".into());
            }
        }
        let reply = format!(
            "frames={frames} offered={} dropped-bytes={}",
            drag.offered.len(),
            drag.dropped_bytes
        );
        stream
            .write_all(&(reply.len() as u32).to_le_bytes())
            .and_then(|_| stream.write_all(reply.as_bytes()))
            .map_err(|e| format!("fake compositor reply failed: {e}"))?;
        Ok(())
    });
    let mut client =
        UnixStream::connect(&sock).map_err(|e| format!("fake compositor connect failed: {e}"))?;
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .ok();
    for frame in [
        "offer:text/plain;charset=utf-8",
        "offer:text/uri-list",
        "enter:",
        "accept:text/uri-list",
        "drop:file:///fixture-redacted",
        "finish:",
    ] {
        client
            .write_all(&(frame.len() as u32).to_le_bytes())
            .and_then(|_| client.write_all(frame.as_bytes()))
            .map_err(|e| format!("fake compositor frame write failed: {e}"))?;
    }
    let mut len_buf = [0u8; 4];
    client
        .read_exact(&mut len_buf)
        .map_err(|e| format!("fake compositor reply read failed: {e}"))?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > 8192 {
        return Err("fake compositor reply oversize".into());
    }
    let mut buf = vec![0u8; len];
    client
        .read_exact(&mut buf)
        .map_err(|e| format!("fake compositor reply payload failed: {e}"))?;
    let server_result = server
        .join()
        .map_err(|_| "fake compositor thread panicked")?;
    let _ = std::fs::remove_file(&sock);
    server_result?;
    let text = String::from_utf8_lossy(&buf).to_string();
    let frames = text
        .split_whitespace()
        .find_map(|p| p.strip_prefix("frames="))
        .and_then(|v| v.parse::<usize>().ok())
        .ok_or("fake compositor reply malformed")?;
    let offered = text
        .split_whitespace()
        .find_map(|p| p.strip_prefix("offered="))
        .and_then(|v| v.parse::<usize>().ok())
        .ok_or("fake compositor reply malformed")?;
    Ok((frames, offered))
}

pub fn wayland_dnd_rows(state_dir: &Path, now: i64) -> Vec<String> {
    let mut drag = DragModel::default();
    let _ = drag.offer("text/plain;charset=utf-8");
    let _ = drag.offer("text/uri-list");
    let mime_refused = drag.offer("application/x-msdownload").is_err();
    drag.enter();
    let accept_unoffered_refused = drag.accept(Some("image/png")).is_err();
    let _ = drag.accept(Some("text/uri-list"));
    let _ = drag.drop_payload(b"file:///fixture-redacted");
    let _ = drag.finish();
    let mut stack = SubsurfaceStack::default();
    let _ = stack.add(2, 1);
    let _ = stack.add(3, 1);
    let _ = stack.add(4, 1);
    let _ = stack.place(4, 2, false);
    let cycle_refused = stack.add(1, 2).is_err();
    let popup = PopupPositioner {
        anchor: (700, 500, 80, 24),
        size: (200, 120),
        gravity: (1, 1),
        flip_x: true,
        flip_y: true,
        slide_x: true,
        slide_y: true,
    };
    let (px, py, fx, fy) = popup.place((800, 600));
    let repeat = KeyRepeat {
        rate_per_sec: 25,
        delay_ms: 400,
    };
    let repeats = repeat.repeats(1400);
    let mut axis = PointerAxis::default();
    let _ = axis.accumulate(40_000, 15_000);
    let _ = axis.accumulate(40_000, 15_000);
    #[cfg(unix)]
    let roundtrip = wayland_fake_dnd_roundtrip(state_dir);
    #[cfg(not(unix))]
    let roundtrip: Result<(usize, usize), String> =
        Err("unix sockets unavailable on this host".into());
    let roundtrip_row = match &roundtrip {
        Ok((frames, offered)) => format!(
            "wayland-dnd:fake-compositor depth roundtrip executed scoped (frames={frames} offered-mimes={offered}; drop contents hashed+counted, never stored)"
        ),
        Err(e) => format!(
            "wayland-dnd:fake-compositor depth roundtrip unavailable ({e}); models still executed"
        ),
    };
    let rows = vec![
        format!(
            "wayland-dnd:wl_data_device drag model executed (offered={} accepted={} dropped-bytes={} dropped-hash={} finished={}; mime refused={mime_refused} unoffered-accept refused={accept_unoffered_refused})",
            drag.offered.len(),
            drag.accepted.as_deref().unwrap_or("none"),
            drag.dropped_bytes,
            drag.dropped_hash,
            drag.finished
        ),
        format!(
            "wayland-dnd:wl_subsurface stacking executed (order={:?} ancestor-cycle refused={cycle_refused}); xdg_popup positioning executed (placed=({px},{py}) flip-x={fx} flip-y={fy} in 800x600)",
            stack.stacking(1)
        ),
        format!(
            "wayland-dnd:keyboard repeat + pointer axis models executed (repeat 25/s after 400ms held 1400ms -> repeats={repeats}; axis steps={} remainder-milli={})",
            axis.steps, axis.remainder_milli
        ),
        roundtrip_row,
    ];
    journal(
        state_dir,
        "wayland-dnd",
        "proof",
        &format!(
            "offered={} dropped={} roundtrip={}",
            drag.offered.len(),
            drag.dropped_bytes,
            roundtrip.is_ok()
        ),
        now,
    );
    rows
}

// ------------------------------------------------------------ leg 4: WASM SIMD depth

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wasm5Val {
    I32(i32),
    V128([u8; 16]),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Wasm5Trap {
    ThirdPartyRefused,
    ComponentModelRefused,
    ExceptionHandlingRefused,
    AtomicsRefused,
    GcRefused,
    UnsupportedOpcode(String),
    Malformed(String),
    FuelExhausted,
    StackUnderflow,
    TypeMismatch,
}

impl std::fmt::Display for Wasm5Trap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Wasm5Trap::ThirdPartyRefused => {
                write!(
                    f,
                    "third-party module refused before any opcode (checksum not allowlisted)"
                )
            }
            Wasm5Trap::ComponentModelRefused => write!(f, "component-model module refused"),
            Wasm5Trap::ExceptionHandlingRefused => {
                write!(
                    f,
                    "exception-handling opcode refused (try/catch/throw not in subset)"
                )
            }
            Wasm5Trap::AtomicsRefused => {
                write!(
                    f,
                    "threads/atomics prefix refused (shared memory not in subset)"
                )
            }
            Wasm5Trap::GcRefused => write!(f, "GC prefix refused (gc types not in subset)"),
            Wasm5Trap::UnsupportedOpcode(op) => write!(f, "unsupported opcode {op} refused"),
            Wasm5Trap::Malformed(why) => write!(f, "malformed module: {why}"),
            Wasm5Trap::FuelExhausted => write!(f, "fuel exhausted"),
            Wasm5Trap::StackUnderflow => write!(f, "operand stack underflow"),
            Wasm5Trap::TypeMismatch => write!(f, "operand type mismatch"),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Wasm5Module {
    pub types: Vec<(Vec<u8>, Vec<u8>)>,
    pub func_types: Vec<u32>,
    pub exports: Vec<(String, u32)>,
    pub bodies: Vec<Vec<u8>>,
}

fn wasm5_leb_u32(buf: &[u8], at: &mut usize) -> Result<u32, Wasm5Trap> {
    let mut result: u64 = 0;
    let mut shift = 0;
    loop {
        let byte = *buf
            .get(*at)
            .ok_or_else(|| Wasm5Trap::Malformed("leb truncated".into()))?;
        *at += 1;
        result |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift > 28 {
            return Err(Wasm5Trap::Malformed("leb oversize".into()));
        }
    }
    u32::try_from(result).map_err(|_| Wasm5Trap::Malformed("leb overflow".into()))
}

fn wasm5_leb_i32(buf: &[u8], at: &mut usize) -> Result<i32, Wasm5Trap> {
    let mut result: i64 = 0;
    let mut shift = 0;
    loop {
        let byte = *buf
            .get(*at)
            .ok_or_else(|| Wasm5Trap::Malformed("leb truncated".into()))?;
        *at += 1;
        result |= i64::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 64 && byte & 0x40 != 0 {
                result |= -1i64 << shift;
            }
            break;
        }
        if shift > 35 {
            return Err(Wasm5Trap::Malformed("leb oversize".into()));
        }
    }
    Ok(result as i32)
}

pub fn wasm5_is_component(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && &bytes[0..4] == b"\0asm" && bytes[4] == 0x0d
}

/// Parse the core-module subset: type/function/export/code
/// sections; valtypes i32 (0x7f) and v128 (0x7b) only.
pub fn wasm5_parse(bytes: &[u8]) -> Result<Wasm5Module, Wasm5Trap> {
    if bytes.len() < 8 || &bytes[0..4] != b"\0asm" {
        return Err(Wasm5Trap::Malformed("bad magic".into()));
    }
    if wasm5_is_component(bytes) {
        return Err(Wasm5Trap::ComponentModelRefused);
    }
    if bytes.len() > 256 * 1024 {
        return Err(Wasm5Trap::Malformed("module oversize".into()));
    }
    if bytes[4..8] != [1, 0, 0, 0] {
        return Err(Wasm5Trap::Malformed("unsupported core version".into()));
    }
    let mut module = Wasm5Module::default();
    let mut at = 8usize;
    let mut last_section = 0u8;
    while at < bytes.len() {
        let section = bytes[at];
        at += 1;
        let size = wasm5_leb_u32(bytes, &mut at)? as usize;
        let end = at
            .checked_add(size)
            .filter(|e| *e <= bytes.len())
            .ok_or_else(|| Wasm5Trap::Malformed("section oversize".into()))?;
        // Strict section order, subset only: duplicate or
        // out-of-order sections and non-subset sections
        // (import/memory/global/start/...) refuse instead of
        // being skipped by size into a false-ready module.
        if section != 0 {
            if section <= last_section || !matches!(section, 1 | 3 | 7 | 10) {
                return Err(Wasm5Trap::Malformed(
                    "duplicate/out-of-order/non-subset section".into(),
                ));
            }
            last_section = section;
        }
        match section {
            1 => {
                let count = wasm5_leb_u32(bytes, &mut at)?;
                if count > 64 {
                    return Err(Wasm5Trap::Malformed("type count over cap".into()));
                }
                for _ in 0..count {
                    if bytes.get(at) != Some(&0x60) {
                        return Err(Wasm5Trap::Malformed("type form not func".into()));
                    }
                    at += 1;
                    let read_valtypes = |at: &mut usize| -> Result<Vec<u8>, Wasm5Trap> {
                        let n = wasm5_leb_u32(bytes, at)?;
                        if n > 16 {
                            return Err(Wasm5Trap::Malformed("arity over cap".into()));
                        }
                        let mut out = Vec::new();
                        for _ in 0..n {
                            let vt = *bytes
                                .get(*at)
                                .ok_or_else(|| Wasm5Trap::Malformed("valtype truncated".into()))?;
                            *at += 1;
                            if vt != 0x7f && vt != 0x7b {
                                return Err(Wasm5Trap::UnsupportedOpcode(format!(
                                    "valtype {vt:#04x}"
                                )));
                            }
                            out.push(vt);
                        }
                        Ok(out)
                    };
                    let params = read_valtypes(&mut at)?;
                    let results = read_valtypes(&mut at)?;
                    module.types.push((params, results));
                }
            }
            3 => {
                let count = wasm5_leb_u32(bytes, &mut at)?;
                if count > 64 {
                    return Err(Wasm5Trap::Malformed("func count over cap".into()));
                }
                for _ in 0..count {
                    module.func_types.push(wasm5_leb_u32(bytes, &mut at)?);
                }
            }
            7 => {
                let count = wasm5_leb_u32(bytes, &mut at)?;
                if count > 64 {
                    return Err(Wasm5Trap::Malformed("export count over cap".into()));
                }
                for _ in 0..count {
                    let name_len = wasm5_leb_u32(bytes, &mut at)? as usize;
                    if name_len > 128 || at + name_len > end {
                        return Err(Wasm5Trap::Malformed("export name oversize".into()));
                    }
                    let name = std::str::from_utf8(&bytes[at..at + name_len])
                        .map_err(|_| Wasm5Trap::Malformed("export name not utf8".into()))?
                        .to_string();
                    at += name_len;
                    let kind = *bytes
                        .get(at)
                        .ok_or_else(|| Wasm5Trap::Malformed("export kind truncated".into()))?;
                    at += 1;
                    let index = wasm5_leb_u32(bytes, &mut at)?;
                    if kind != 0 {
                        return Err(Wasm5Trap::Malformed("non-function export refused".into()));
                    }
                    if module.exports.iter().any(|(n, _)| *n == name) {
                        return Err(Wasm5Trap::Malformed("duplicate export name".into()));
                    }
                    module.exports.push((name, index));
                }
            }
            10 => {
                let count = wasm5_leb_u32(bytes, &mut at)?;
                if count > 64 {
                    return Err(Wasm5Trap::Malformed("code count over cap".into()));
                }
                for _ in 0..count {
                    let body_size = wasm5_leb_u32(bytes, &mut at)? as usize;
                    let body_end = at
                        .checked_add(body_size)
                        .filter(|e| *e <= end)
                        .ok_or_else(|| Wasm5Trap::Malformed("body oversize".into()))?;
                    // Skip locals declaration.
                    let local_groups = wasm5_leb_u32(bytes, &mut at)?;
                    if local_groups > 16 {
                        return Err(Wasm5Trap::Malformed("locals over cap".into()));
                    }
                    let mut total_locals = 0u32;
                    for _ in 0..local_groups {
                        let n = wasm5_leb_u32(bytes, &mut at)?;
                        total_locals = total_locals
                            .checked_add(n)
                            .ok_or_else(|| Wasm5Trap::Malformed("locals over cap".into()))?;
                        if total_locals > 64 {
                            return Err(Wasm5Trap::Malformed("locals over cap".into()));
                        }
                        let vt = *bytes.get(at).ok_or_else(|| {
                            Wasm5Trap::Malformed("local valtype truncated".into())
                        })?;
                        if vt != 0x7f && vt != 0x7b {
                            return Err(Wasm5Trap::Malformed("bad local valtype".into()));
                        }
                        at += 1;
                    }
                    if at > body_end {
                        return Err(Wasm5Trap::Malformed("locals oversize".into()));
                    }
                    module.bodies.push(bytes[at..body_end].to_vec());
                    at = body_end;
                }
            }
            _ => {
                // Custom section only (order check above
                // refused every other non-subset id).
            }
        }
        if section != 0 && at != end {
            return Err(Wasm5Trap::Malformed("trailing bytes in section".into()));
        }
        at = end;
    }
    if module.types.is_empty()
        || module.func_types.is_empty()
        || module.bodies.len() != module.func_types.len()
        || module
            .func_types
            .iter()
            .any(|t| *t as usize >= module.types.len())
        || module
            .exports
            .iter()
            .any(|(_, f)| *f as usize >= module.func_types.len())
    {
        return Err(Wasm5Trap::Malformed("func/code count mismatch".into()));
    }
    Ok(module)
}

fn lanes(v: [u8; 16]) -> [i32; 4] {
    let mut out = [0i32; 4];
    for (i, lane) in out.iter_mut().enumerate() {
        *lane = i32::from_le_bytes([v[i * 4], v[i * 4 + 1], v[i * 4 + 2], v[i * 4 + 3]]);
    }
    out
}

fn unlanes(l: [i32; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (i, lane) in l.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&lane.to_le_bytes());
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wasm5Run {
    pub results: Vec<Wasm5Val>,
    pub ops_executed: u64,
}

fn wasm5_call(
    module: &Wasm5Module,
    func: u32,
    args: Vec<Wasm5Val>,
    fuel: &mut u64,
    ops: &mut u64,
    depth: usize,
) -> Result<Vec<Wasm5Val>, Wasm5Trap> {
    if depth > 32 {
        return Err(Wasm5Trap::Malformed("call depth over cap".into()));
    }
    let body = module
        .bodies
        .get(func as usize)
        .ok_or_else(|| Wasm5Trap::Malformed("func index out of range".into()))?;
    let mut stack: Vec<Wasm5Val> = Vec::new();
    let mut locals = args;
    let mut at = 0usize;
    let pop_i32 = |stack: &mut Vec<Wasm5Val>| -> Result<i32, Wasm5Trap> {
        match stack.pop() {
            Some(Wasm5Val::I32(v)) => Ok(v),
            Some(_) => Err(Wasm5Trap::TypeMismatch),
            None => Err(Wasm5Trap::StackUnderflow),
        }
    };
    let pop_v128 = |stack: &mut Vec<Wasm5Val>| -> Result<[u8; 16], Wasm5Trap> {
        match stack.pop() {
            Some(Wasm5Val::V128(v)) => Ok(v),
            Some(_) => Err(Wasm5Trap::TypeMismatch),
            None => Err(Wasm5Trap::StackUnderflow),
        }
    };
    while at < body.len() {
        if *fuel == 0 {
            return Err(Wasm5Trap::FuelExhausted);
        }
        *fuel -= 1;
        *ops += 1;
        let op = body[at];
        at += 1;
        match op {
            0x0b => return Ok(stack), // end
            0x0f => return Ok(stack), // return
            0x41 => {
                let v = wasm5_leb_i32(body, &mut at)?;
                stack.push(Wasm5Val::I32(v));
            }
            0x20 => {
                let idx = wasm5_leb_u32(body, &mut at)? as usize;
                let v = *locals
                    .get(idx)
                    .ok_or_else(|| Wasm5Trap::Malformed("local out of range".into()))?;
                stack.push(v);
            }
            0x21 => {
                let idx = wasm5_leb_u32(body, &mut at)? as usize;
                if idx >= 64 {
                    return Err(Wasm5Trap::Malformed("local index over cap".into()));
                }
                let v = stack.pop().ok_or(Wasm5Trap::StackUnderflow)?;
                if idx >= locals.len() {
                    locals.resize(idx + 1, Wasm5Val::I32(0));
                }
                locals[idx] = v;
            }
            0x6a => {
                let b = pop_i32(&mut stack)?;
                let a = pop_i32(&mut stack)?;
                stack.push(Wasm5Val::I32(a.wrapping_add(b)));
            }
            0x6c => {
                let b = pop_i32(&mut stack)?;
                let a = pop_i32(&mut stack)?;
                stack.push(Wasm5Val::I32(a.wrapping_mul(b)));
            }
            0x10 => {
                // call
                let target = wasm5_leb_u32(body, &mut at)?;
                let arity = module
                    .func_types
                    .get(target as usize)
                    .and_then(|t| module.types.get(*t as usize))
                    .map(|(p, _)| p.len())
                    .ok_or_else(|| Wasm5Trap::Malformed("call target unknown".into()))?;
                if stack.len() < arity {
                    return Err(Wasm5Trap::StackUnderflow);
                }
                let call_args = stack.split_off(stack.len() - arity);
                let results = wasm5_call(module, target, call_args, fuel, ops, depth + 1)?;
                stack.extend(results);
            }
            0x12 => {
                // return_call (tail-call subset, executed)
                let target = wasm5_leb_u32(body, &mut at)?;
                let arity = module
                    .func_types
                    .get(target as usize)
                    .and_then(|t| module.types.get(*t as usize))
                    .map(|(p, _)| p.len())
                    .ok_or_else(|| Wasm5Trap::Malformed("return_call target unknown".into()))?;
                if stack.len() < arity {
                    return Err(Wasm5Trap::StackUnderflow);
                }
                let call_args = stack.split_off(stack.len() - arity);
                return wasm5_call(module, target, call_args, fuel, ops, depth + 1);
            }
            0x06 | 0x07 | 0x08 | 0x09 | 0x18 | 0x19 | 0x1f => {
                return Err(Wasm5Trap::ExceptionHandlingRefused);
            }
            0xfb => return Err(Wasm5Trap::GcRefused),
            0xfe => return Err(Wasm5Trap::AtomicsRefused),
            0xfd => {
                let sub = wasm5_leb_u32(body, &mut at)?;
                match sub {
                    12 => {
                        // v128.const
                        let bytes = body
                            .get(at..at + 16)
                            .ok_or_else(|| Wasm5Trap::Malformed("v128.const truncated".into()))?;
                        let mut v = [0u8; 16];
                        v.copy_from_slice(bytes);
                        at += 16;
                        stack.push(Wasm5Val::V128(v));
                    }
                    13 => {
                        // i8x16.shuffle: 16 lane indices
                        let idx = body
                            .get(at..at + 16)
                            .ok_or_else(|| Wasm5Trap::Malformed("shuffle truncated".into()))?
                            .to_vec();
                        at += 16;
                        let b = pop_v128(&mut stack)?;
                        let a = pop_v128(&mut stack)?;
                        let mut out = [0u8; 16];
                        for (i, lane) in idx.iter().enumerate() {
                            if *lane >= 32 {
                                return Err(Wasm5Trap::Malformed(
                                    "shuffle lane out of range".into(),
                                ));
                            }
                            out[i] = if *lane < 16 {
                                a[*lane as usize]
                            } else {
                                b[(*lane - 16) as usize]
                            };
                        }
                        stack.push(Wasm5Val::V128(out));
                    }
                    17 => {
                        // i32x4.splat
                        let v = pop_i32(&mut stack)?;
                        stack.push(Wasm5Val::V128(unlanes([v, v, v, v])));
                    }
                    27 => {
                        // i32x4.extract_lane
                        let lane = *body
                            .get(at)
                            .ok_or_else(|| Wasm5Trap::Malformed("lane truncated".into()))?;
                        at += 1;
                        if lane >= 4 {
                            return Err(Wasm5Trap::Malformed("lane out of range".into()));
                        }
                        let v = pop_v128(&mut stack)?;
                        stack.push(Wasm5Val::I32(lanes(v)[lane as usize]));
                    }
                    28 => {
                        // i32x4.replace_lane
                        let lane = *body
                            .get(at)
                            .ok_or_else(|| Wasm5Trap::Malformed("lane truncated".into()))?;
                        at += 1;
                        if lane >= 4 {
                            return Err(Wasm5Trap::Malformed("lane out of range".into()));
                        }
                        let value = pop_i32(&mut stack)?;
                        let v = pop_v128(&mut stack)?;
                        let mut l = lanes(v);
                        l[lane as usize] = value;
                        stack.push(Wasm5Val::V128(unlanes(l)));
                    }
                    174 | 177 | 181 => {
                        // i32x4.add / sub / mul
                        let b = lanes(pop_v128(&mut stack)?);
                        let a = lanes(pop_v128(&mut stack)?);
                        let mut out = [0i32; 4];
                        for i in 0..4 {
                            out[i] = match sub {
                                174 => a[i].wrapping_add(b[i]),
                                177 => a[i].wrapping_sub(b[i]),
                                _ => a[i].wrapping_mul(b[i]),
                            };
                        }
                        stack.push(Wasm5Val::V128(unlanes(out)));
                    }
                    other => {
                        return Err(Wasm5Trap::UnsupportedOpcode(format!("simd {other}")));
                    }
                }
            }
            other => {
                return Err(Wasm5Trap::UnsupportedOpcode(format!("{other:#04x}")));
            }
        }
        if stack.len() > 1024 {
            return Err(Wasm5Trap::Malformed("stack over cap".into()));
        }
    }
    Ok(stack)
}

fn wasm5_leb_encode(mut value: u32, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn wasm5_section(id: u8, payload: &[u8], out: &mut Vec<u8>) {
    out.push(id);
    wasm5_leb_encode(payload.len() as u32, out);
    out.extend_from_slice(payload);
}

/// First-party fixture modules generated in-tree. Only
/// these exact byte strings (by checksum) may execute.
pub fn wasm5_first_party_module(variant: &str) -> Vec<u8> {
    let v128_const = |l: [i32; 4]| -> Vec<u8> {
        let mut code = vec![0xfd, 0x0c];
        code.extend_from_slice(&unlanes(l));
        code
    };
    // (types, func_type_indices, bodies) per variant.
    let (types, funcs, bodies): (Vec<(Vec<u8>, Vec<u8>)>, Vec<u32>, Vec<Vec<u8>>) = match variant {
        "simd-add" => {
            let mut body = v128_const([1, 2, 3, 4]);
            body.extend(v128_const([10, 20, 30, 40]));
            body.extend([0xfd, 0xae, 0x01]); // i32x4.add
            body.extend([0xfd, 0x1b, 0x02]); // extract_lane 2 -> 33
            body.push(0x0b);
            (vec![(vec![], vec![0x7f])], vec![0], vec![body])
        }
        "simd-splat-replace" => {
            // splat 5, replace lane1 with 7, mul by splat 2,
            // extract lane1 -> 14
            let mut body = vec![0x41, 0x05, 0xfd, 0x11]; // i32.const 5; i32x4.splat
            body.extend([0x41, 0x07, 0xfd, 0x1c, 0x01]); // const 7; replace_lane 1
            body.extend([0x41, 0x02, 0xfd, 0x11]); // splat 2
            body.extend([0xfd, 0xb5, 0x01]); // i32x4.mul
            body.extend([0xfd, 0x1b, 0x01]); // extract_lane 1
            body.push(0x0b);
            (vec![(vec![], vec![0x7f])], vec![0], vec![body])
        }
        "simd-shuffle" => {
            // shuffle bytes: pick lane bytes 0,4,8,12 of a
            // (i32 lanes 0x01010101..) then extract_lane 0.
            let mut body = v128_const([0x0101_0101, 0x0202_0202, 0x0303_0303, 0x0404_0404]);
            body.extend(v128_const([0, 0, 0, 0]));
            body.extend([0xfd, 0x0d]);
            body.extend([0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15]);
            body.extend([0xfd, 0x1b, 0x00]); // extract_lane 0 -> 0x04030201
            body.push(0x0b);
            (vec![(vec![], vec![0x7f])], vec![0], vec![body])
        }
        "tail-call" => {
            // main: i32.const 21; return_call helper (x*2)
            let main = vec![0x41, 0x15, 0x12, 0x01, 0x0b];
            let helper = vec![0x20, 0x00, 0x20, 0x00, 0x6a, 0x0b];
            (
                vec![(vec![], vec![0x7f]), (vec![0x7f], vec![0x7f])],
                vec![0, 1],
                vec![main, helper],
            )
        }
        "exceptions" => {
            // try (0x06) blocktype void ... refused.
            let body = vec![0x06, 0x40, 0x41, 0x01, 0x07, 0x00, 0x41, 0x02, 0x0b, 0x0b];
            (vec![(vec![], vec![0x7f])], vec![0], vec![body])
        }
        "atomics" => {
            // i32.atomic.load prefix 0xfe sub 0x10.
            let body = vec![0x41, 0x00, 0xfe, 0x10, 0x02, 0x00, 0x0b];
            (vec![(vec![], vec![0x7f])], vec![0], vec![body])
        }
        "gc" => {
            // struct.new prefix 0xfb sub 0x00.
            let body = vec![0xfb, 0x00, 0x00, 0x0b];
            (vec![(vec![], vec![0x7f])], vec![0], vec![body])
        }
        _ => (
            vec![(vec![], vec![0x7f])],
            vec![0],
            vec![vec![0x41, 0x00, 0x0b]],
        ),
    };
    let mut out = b"\0asm\x01\0\0\0".to_vec();
    let mut type_payload = Vec::new();
    wasm5_leb_encode(types.len() as u32, &mut type_payload);
    for (params, results) in &types {
        type_payload.push(0x60);
        wasm5_leb_encode(params.len() as u32, &mut type_payload);
        type_payload.extend_from_slice(params);
        wasm5_leb_encode(results.len() as u32, &mut type_payload);
        type_payload.extend_from_slice(results);
    }
    wasm5_section(1, &type_payload, &mut out);
    let mut func_payload = Vec::new();
    wasm5_leb_encode(funcs.len() as u32, &mut func_payload);
    for f in &funcs {
        wasm5_leb_encode(*f, &mut func_payload);
    }
    wasm5_section(3, &func_payload, &mut out);
    let mut export_payload = Vec::new();
    wasm5_leb_encode(1, &mut export_payload);
    wasm5_leb_encode(4, &mut export_payload);
    export_payload.extend_from_slice(b"main");
    export_payload.push(0);
    wasm5_leb_encode(0, &mut export_payload);
    wasm5_section(7, &export_payload, &mut out);
    let mut code_payload = Vec::new();
    wasm5_leb_encode(bodies.len() as u32, &mut code_payload);
    for body in &bodies {
        let mut entry = vec![0x00]; // zero local groups
        entry.extend_from_slice(body);
        wasm5_leb_encode(entry.len() as u32, &mut code_payload);
        code_payload.extend_from_slice(&entry);
    }
    wasm5_section(10, &code_payload, &mut out);
    out
}

pub const WASM5_VARIANTS: &[&str] = &[
    "simd-add",
    "simd-splat-replace",
    "simd-shuffle",
    "tail-call",
    "exceptions",
    "atomics",
    "gc",
];

pub fn wasm5_allowlist() -> Vec<String> {
    WASM5_VARIANTS
        .iter()
        .map(|v| hash_hex(&wasm5_first_party_module(v)))
        .collect()
}

pub fn wasm5_interpret(bytes: &[u8], export: &str, fuel: u64) -> Result<Wasm5Run, Wasm5Trap> {
    if wasm5_is_component(bytes) {
        return Err(Wasm5Trap::ComponentModelRefused);
    }
    if !wasm5_allowlist().contains(&hash_hex(bytes)) {
        return Err(Wasm5Trap::ThirdPartyRefused);
    }
    let module = wasm5_parse(bytes)?;
    let func = module
        .exports
        .iter()
        .find(|(name, _)| name == export)
        .map(|(_, f)| *f)
        .ok_or_else(|| Wasm5Trap::Malformed("export not found".into()))?;
    let mut fuel_left = fuel;
    let mut ops = 0u64;
    let results = wasm5_call(&module, func, Vec::new(), &mut fuel_left, &mut ops, 0)?;
    Ok(Wasm5Run {
        results,
        ops_executed: ops,
    })
}

pub fn wasm_simd_proof(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    ensure_dir(state_dir)?;
    let run = |variant: &str| wasm5_interpret(&wasm5_first_party_module(variant), "main", 100_000);
    let i32_of = |variant: &str| -> Result<i32, String> {
        match run(variant).map_err(|e| e.to_string())?.results.first() {
            Some(Wasm5Val::I32(v)) => Ok(*v),
            other => Err(format!("{variant}: unexpected result {other:?}")),
        }
    };
    let add = i32_of("simd-add")?;
    let splat = i32_of("simd-splat-replace")?;
    let shuffle = i32_of("simd-shuffle")?;
    let tail = i32_of("tail-call")?;
    let exceptions_refused = matches!(run("exceptions"), Err(Wasm5Trap::ExceptionHandlingRefused));
    let atomics_refused = matches!(run("atomics"), Err(Wasm5Trap::AtomicsRefused));
    let gc_refused = matches!(run("gc"), Err(Wasm5Trap::GcRefused));
    let mut third_party = wasm5_first_party_module("simd-add");
    let n = third_party.len();
    third_party[n - 2] ^= 0xff;
    let third_party_refused = matches!(
        wasm5_interpret(&third_party, "main", 1000),
        Err(Wasm5Trap::ThirdPartyRefused)
    );
    // Audit log 0600, counts only.
    let audit_path = state_dir.join("wasm-simd/audit.txt");
    let existing = read_scoped_text(&audit_path, 64 * 1024)?.unwrap_or_default();
    let mut lines: Vec<&str> = existing.lines().collect();
    if lines.len() > 200 {
        lines.drain(..lines.len() - 200);
    }
    let mut text = lines.join("\n");
    if !text.is_empty() {
        text.push('\n');
    }
    text.push_str(&format!("{now}|wasm-simd|variants=7|refusals=4\n"));
    write_scoped(&audit_path, &text)?;
    let rows = vec![
        format!(
            "wasm-simd:SIMD v128 subset executed first-party (i32x4.add lane2={add} splat/replace/mul lane1={splat} i8x16.shuffle lane0={shuffle:#010x})"
        ),
        format!(
            "wasm-simd:tail-call subset executed (return_call helper result={tail}); exception-handling try/catch refused={exceptions_refused}"
        ),
        format!(
            "wasm-simd:threads/atomics prefix refused={atomics_refused} GC prefix refused={gc_refused} third-party refused pre-opcode={third_party_refused} (first-party checksum allowlist only)"
        ),
        "wasm-simd:audit journal written 0600 (counts only; no module bytes or contents retained)"
            .to_string(),
    ];
    journal(
        state_dir,
        "wasm-simd",
        "proof",
        &format!("add={add} splat={splat} tail={tail} refusals=4"),
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ leg 5: IPP template depth

pub const IPP_OP_CREATE_SUBSCRIPTION: u16 = 0x0016;
pub const IPP_OP_RENEW_SUBSCRIPTION: u16 = 0x0017;
pub const IPP_SIDES_ALLOWLIST: &[&str] =
    &["one-sided", "two-sided-long-edge", "two-sided-short-edge"];
pub const IPP_MEDIA_ALLOWLIST: &[&str] =
    &["iso_a4_210x297mm", "na_letter_8.5x11in", "iso_a5_148x210mm"];
pub const IPP_QUALITY_ALLOWLIST: &[i32] = &[3, 4, 5]; // draft/normal/high

/// Printer-supported template sets (fixture-shaped).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrinterSupported {
    pub copies_max: i32,
    pub sides: Vec<&'static str>,
    pub media: Vec<&'static str>,
    pub qualities: Vec<i32>,
    pub color_supported: bool,
}

impl Default for PrinterSupported {
    fn default() -> Self {
        PrinterSupported {
            copies_max: 99,
            sides: vec!["one-sided", "two-sided-long-edge"],
            media: vec!["iso_a4_210x297mm", "na_letter_8.5x11in"],
            qualities: vec![3, 4, 5],
            color_supported: true,
        }
    }
}

/// Job template attributes model. Validation only; a valid
/// template is a plan, never a submitted job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobTemplate {
    pub copies: i32,
    pub sides: String,
    pub media: String,
    pub quality: i32,
    pub color: bool,
}

impl JobTemplate {
    pub fn validate(&self, supported: &PrinterSupported) -> Result<(), String> {
        if self.copies < 1 || self.copies > supported.copies_max {
            return Err(format!(
                "job template refused: copies {} outside 1..={}",
                self.copies, supported.copies_max
            ));
        }
        if !IPP_SIDES_ALLOWLIST.contains(&self.sides.as_str())
            || !supported.sides.contains(&self.sides.as_str())
        {
            return Err(format!(
                "job template refused: sides {:?} not supported",
                self.sides
            ));
        }
        if !IPP_MEDIA_ALLOWLIST.contains(&self.media.as_str())
            || !supported.media.contains(&self.media.as_str())
        {
            return Err(format!(
                "job template refused: media {:?} not supported",
                self.media
            ));
        }
        if !IPP_QUALITY_ALLOWLIST.contains(&self.quality)
            || !supported.qualities.contains(&self.quality)
        {
            return Err(format!(
                "job template refused: quality {} not supported",
                self.quality
            ));
        }
        if self.color && !supported.color_supported {
            return Err("job template refused: color not supported".into());
        }
        Ok(())
    }
    /// Encoded plan length if it were a job-attributes group
    /// (plan only; the encoder for sending does not exist).
    pub fn plan_len(&self) -> usize {
        8 + self.sides.len() + self.media.len() + 24
    }
}

/// Printer defaults negotiation: requested template fields
/// fall back to printer defaults when unsupported, with the
/// substitutions counted and named (attribute names only).
pub fn ipp_negotiate_defaults(
    requested: &JobTemplate,
    supported: &PrinterSupported,
    defaults: &JobTemplate,
) -> (JobTemplate, Vec<&'static str>) {
    let mut out = requested.clone();
    let mut substituted = Vec::new();
    // A supported set that claims copies_max < 1 is itself
    // incoherent: clamp(1, 0) panicked. Fall back to a single
    // copy, and never substitute a default the printer does
    // not support either — take the first supported value.
    let copies_max = supported.copies_max.max(1);
    if out.copies < 1 || out.copies > copies_max {
        out.copies = defaults.copies.clamp(1, copies_max);
        substituted.push("copies");
    }
    if !supported.sides.contains(&out.sides.as_str()) {
        out.sides = if supported.sides.contains(&defaults.sides.as_str()) {
            defaults.sides.clone()
        } else {
            supported
                .sides
                .first()
                .copied()
                .unwrap_or("one-sided")
                .to_string()
        };
        substituted.push("sides");
    }
    if !supported.media.contains(&out.media.as_str()) {
        out.media = if supported.media.contains(&defaults.media.as_str()) {
            defaults.media.clone()
        } else {
            supported
                .media
                .first()
                .copied()
                .unwrap_or("iso_a4_210x297mm")
                .to_string()
        };
        substituted.push("media");
    }
    if !supported.qualities.contains(&out.quality) {
        out.quality = if supported.qualities.contains(&defaults.quality) {
            defaults.quality
        } else {
            supported.qualities.first().copied().unwrap_or(3)
        };
        substituted.push("print-quality");
    }
    if out.color && !supported.color_supported {
        out.color = false;
        substituted.push("print-color-mode");
    }
    (out, substituted)
}

/// Subscription renewal model: lease arithmetic + renewal
/// plan. Creating/renewing a real subscription is a
/// mutating op and is refused by the encoder seam.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubscriptionLease {
    pub granted_secs: i64,
    pub started_at: i64,
}

impl SubscriptionLease {
    pub fn expires_at(&self) -> i64 {
        self.started_at.saturating_add(self.granted_secs)
    }
    pub fn state(&self, now: i64) -> &'static str {
        if now >= self.expires_at() {
            "expired"
        } else if self.expires_at().saturating_sub(now) <= self.granted_secs / 4 {
            "renew-soon"
        } else {
            "active"
        }
    }
    /// Renewal plan rows; assessment only, nothing is sent.
    pub fn renewal_plan(&self, now: i64) -> Vec<String> {
        vec![
            format!(
                "subscription lease state={} expires-in={}s (plan only)",
                self.state(now),
                self.expires_at().saturating_sub(now).max(0)
            ),
            "renewal would re-request the same event set before expiry; no subscription op is encodable here".to_string(),
        ]
    }
}

pub fn ipp_subscription_send(op: u16) -> Result<(), String> {
    Err(format!(
        "ipp subscription op {op:#06x} refused: mutating subscription ops are plan-only in this executor"
    ))
}

fn ipp5_attr(out: &mut Vec<u8>, tag: u8, name: &str, value: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
}

/// Typed-groups fixture: operation group (0x01) + printer
/// group (0x04) with integer/enum/boolean/keyword/text/
/// rangeOfInteger-shaped attributes. Text counted by
/// length on parse, never retained.
fn ipp_fixture_typed_groups(request_id: i32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[1, 1, 0, 0]); // version + successful-ok
    out.extend_from_slice(&request_id.to_be_bytes());
    out.push(0x01); // operation attributes
    ipp5_attr(&mut out, 0x47, "attributes-charset", b"utf-8");
    ipp5_attr(&mut out, 0x48, "attributes-natural-language", b"en");
    out.push(0x04); // printer attributes
    ipp5_attr(&mut out, 0x42, "printer-name", b"FixturePrinter");
    ipp5_attr(&mut out, 0x23, "printer-state", &3i32.to_be_bytes());
    ipp5_attr(&mut out, 0x22, "printer-is-accepting-jobs", &[1]);
    ipp5_attr(&mut out, 0x21, "queued-job-count", &0i32.to_be_bytes());
    ipp5_attr(&mut out, 0x44, "sides-supported", b"one-sided");
    ipp5_attr(&mut out, 0x44, "", b"two-sided-long-edge");
    ipp5_attr(&mut out, 0x44, "media-supported", b"iso_a4_210x297mm");
    ipp5_attr(&mut out, 0x44, "", b"na_letter_8.5x11in");
    // copies-supported rangeOfInteger 1..99 (8 bytes)
    let mut range = Vec::new();
    range.extend_from_slice(&1i32.to_be_bytes());
    range.extend_from_slice(&99i32.to_be_bytes());
    ipp5_attr(&mut out, 0x33, "copies-supported", &range);
    ipp5_attr(&mut out, 0x22, "color-supported", &[1]);
    out.push(0x03);
    out
}

/// Fake-server Get-Printer-Attributes depth roundtrip on
/// 127.0.0.1 ephemeral; server refuses any op that is not
/// Get-Printer-Attributes.
pub fn ipp_fake_typed_groups_roundtrip() -> Result<crate::host_next3::IppParsedAttrs, String> {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("fake IPP server bind failed: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("fake IPP server addr failed: {e}"))?;
    if !addr.ip().is_loopback() {
        return Err("fake IPP server refused: not loopback".into());
    }
    let server = std::thread::spawn(move || -> Result<(), String> {
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("fake IPP nonblocking failed: {e}"))?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut stream = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() > deadline {
                        return Err("fake IPP accept timeout".into());
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => return Err(format!("fake IPP accept failed: {e}")),
            }
        };
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .ok();
        let mut buf = vec![0u8; 8192];
        let n = stream
            .read(&mut buf)
            .map_err(|e| format!("fake IPP read failed: {e}"))?;
        if n < 8 {
            return Err("fake IPP request too short".into());
        }
        let op = u16::from_be_bytes([buf[2], buf[3]]);
        if op != crate::host_next3::IPP_OP_GET_PRINTER_ATTRS {
            return Err(format!(
                "fake IPP server refused mutating/unknown op {op:#06x}"
            ));
        }
        let request_id = i32::from_be_bytes(buf[4..8].try_into().unwrap());
        stream
            .write_all(&ipp_fixture_typed_groups(request_id))
            .map_err(|e| format!("fake IPP write failed: {e}"))?;
        Ok(())
    });
    let request = crate::host_next3::ipp_build_readonly_request(
        crate::host_next3::IPP_OP_GET_PRINTER_ATTRS,
        43,
        "ipp://127.0.0.1/printers/fixture",
    )?;
    let mut client =
        std::net::TcpStream::connect(addr).map_err(|e| format!("fake IPP connect failed: {e}"))?;
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .ok();
    client
        .write_all(&request)
        .map_err(|e| format!("fake IPP request write failed: {e}"))?;
    let mut buf = vec![0u8; 16384];
    let n = client
        .read(&mut buf)
        .map_err(|e| format!("fake IPP reply read failed: {e}"))?;
    buf.truncate(n);
    server
        .join()
        .map_err(|_| "fake IPP server thread panicked")??;
    crate::host_next3::ipp_parse_attrs(&buf)
}

pub fn ipp_template_rows(state_dir: &Path, now: i64) -> Vec<String> {
    let supported = PrinterSupported::default();
    let defaults = JobTemplate {
        copies: 1,
        sides: "one-sided".into(),
        media: "iso_a4_210x297mm".into(),
        quality: 4,
        color: true,
    };
    let good = JobTemplate {
        copies: 2,
        sides: "two-sided-long-edge".into(),
        media: "na_letter_8.5x11in".into(),
        quality: 5,
        color: true,
    };
    let good_ok = good.validate(&supported).is_ok();
    let bad_refused = [
        JobTemplate {
            copies: 0,
            ..good.clone()
        },
        JobTemplate {
            copies: 500,
            ..good.clone()
        },
        JobTemplate {
            sides: "two-sided-short-edge".into(),
            ..good.clone()
        },
        JobTemplate {
            media: "iso_a5_148x210mm".into(),
            ..good.clone()
        },
        JobTemplate {
            quality: 9,
            ..good.clone()
        },
    ]
    .iter()
    .filter(|t| t.validate(&supported).is_err())
    .count();
    let requested = JobTemplate {
        copies: 500,
        sides: "two-sided-short-edge".into(),
        media: "iso_a5_148x210mm".into(),
        quality: 4,
        color: true,
    };
    let (negotiated, substituted) = ipp_negotiate_defaults(&requested, &supported, &defaults);
    let negotiated_ok = negotiated.validate(&supported).is_ok();
    let lease = SubscriptionLease {
        granted_secs: 3600,
        started_at: now - 3000,
    };
    let lease_state = lease.state(now);
    let subscription_refused = ipp_subscription_send(IPP_OP_CREATE_SUBSCRIPTION).is_err()
        && ipp_subscription_send(IPP_OP_RENEW_SUBSCRIPTION).is_err();
    let roundtrip = ipp_fake_typed_groups_roundtrip();
    let roundtrip_row = match &roundtrip {
        Ok(parsed) => {
            let op_group = parsed.attrs.iter().filter(|(g, _, _)| *g == 0x01).count();
            let printer_group = parsed.attrs.iter().filter(|(g, _, _)| *g == 0x04).count();
            let ints = parsed
                .attrs
                .iter()
                .filter(|(_, _, v)| matches!(v, crate::host_next3::IppValue::Int(_)))
                .count();
            let bools = parsed
                .attrs
                .iter()
                .filter(|(_, _, v)| matches!(v, crate::host_next3::IppValue::Bool(_)))
                .count();
            format!(
                "ipp-template:fake-server Get-Printer-Attributes typed-groups roundtrip executed loopback (operation-group={op_group} printer-group={printer_group} ints={ints} bools={bools} printer-state={}; text lengths only)",
                parsed.int_attr("printer-state").unwrap_or(-1)
            )
        }
        Err(e) => format!(
            "ipp-template:fake-server Get-Printer-Attributes unavailable ({e}); template models still executed"
        ),
    };
    let rows = vec![
        format!(
            "ipp-template:job template attributes model executed (valid template ok={good_ok} plan-len={}; unsupported refused={bad_refused}/5; plan only, nothing submitted)",
            good.plan_len()
        ),
        format!(
            "ipp-template:printer defaults negotiation executed (substituted={} fields [{}]; negotiated valid={negotiated_ok})",
            substituted.len(),
            substituted.join(",")
        ),
        format!(
            "ipp-template:subscription renewal model executed (lease state={lease_state} expires-in={}s; create/renew send refused={subscription_refused})",
            (lease.expires_at() - now).max(0)
        ),
        roundtrip_row,
    ];
    journal(
        state_dir,
        "ipp-template",
        "proof",
        &format!(
            "template_ok={good_ok} substituted={} roundtrip={}",
            substituted.len(),
            roundtrip.is_ok()
        ),
        now,
    );
    rows
}

// ------------------------------------------------------------ leg 6: logind session depth

pub const SESSION_CLASSES: &[&str] = &["user", "greeter", "lock-screen", "background"];
pub const SESSION_TYPES: &[&str] = &["tty", "x11", "wayland", "mir", "unspecified"];

/// Session class/type model: valid combinations only
/// (greeter/lock-screen are graphical; background has no
/// seat type beyond unspecified/tty).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionClassType {
    pub class: String,
    pub session_type: String,
    pub seat_present: bool,
}

impl SessionClassType {
    pub fn validate(&self) -> Result<(), String> {
        if !SESSION_CLASSES.contains(&self.class.as_str()) {
            return Err(format!(
                "session refused: class {:?} not allowlisted",
                self.class
            ));
        }
        if !SESSION_TYPES.contains(&self.session_type.as_str()) {
            return Err(format!(
                "session refused: type {:?} not allowlisted",
                self.session_type
            ));
        }
        match self.class.as_str() {
            "greeter" | "lock-screen" => {
                if !matches!(self.session_type.as_str(), "x11" | "wayland" | "tty") {
                    return Err("session refused: greeter/lock-screen need a display type".into());
                }
                if !self.seat_present {
                    return Err("session refused: greeter/lock-screen need a seat".into());
                }
            }
            "background" => {
                if self.seat_present {
                    return Err("session refused: background session has no seat".into());
                }
            }
            _ => {}
        }
        Ok(())
    }
    pub fn graphical(&self) -> bool {
        matches!(self.session_type.as_str(), "x11" | "wayland" | "mir")
    }
}

/// User runtime dir model: /run/user/<uid> shape validated,
/// the path itself is hashed before it crosses any seam.
pub fn runtime_dir_model(uid: u32, path: &str) -> Result<(String, bool), String> {
    let expected = format!("/run/user/{uid}");
    if path != expected {
        return Err("runtime dir refused: not the canonical per-user path".into());
    }
    Ok((hash_hex(path.as_bytes()), true))
}

/// Inhibitor who/why redaction model: free-text who/why are
/// reduced to length + hash; the text never crosses seams.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedactedWhoWhy {
    pub who_len: usize,
    pub who_hash: String,
    pub why_len: usize,
    pub why_hash: String,
}

pub fn redact_who_why(who: &str, why: &str) -> RedactedWhoWhy {
    RedactedWhoWhy {
        who_len: who.chars().count(),
        who_hash: hash_hex(who.as_bytes()),
        why_len: why.chars().count(),
        why_hash: hash_hex(why.as_bytes()),
    }
}

/// Scheduled power plan assessment: parse a fixed calendar
/// subset (`daily HH:MM`, `weekly <dow> HH:MM`) and compute
/// the next elapse from a fixture epoch. Assessment only;
/// no timer is installed and no power action runs.
pub fn scheduled_power_assessment(spec: &str, now: i64) -> Result<Vec<String>, String> {
    let parts: Vec<&str> = spec.split_whitespace().collect();
    let parse_hm = |s: &str| -> Result<(i64, i64), String> {
        let (h, m) = s
            .split_once(':')
            .ok_or_else(|| "schedule refused: HH:MM expected".to_string())?;
        let h: i64 = h.parse().map_err(|_| "schedule refused: hour malformed")?;
        let m: i64 = m
            .parse()
            .map_err(|_| "schedule refused: minute malformed")?;
        if !(0..24).contains(&h) || !(0..60).contains(&m) {
            return Err("schedule refused: time out of range".into());
        }
        Ok((h, m))
    };
    let day_secs = 86_400i64;
    let today_start = now - now.rem_euclid(day_secs);
    let next = match parts.as_slice() {
        ["daily", hm] => {
            let (h, m) = parse_hm(hm)?;
            let candidate = today_start + h * 3600 + m * 60;
            if candidate > now {
                candidate
            } else {
                candidate + day_secs
            }
        }
        ["weekly", dow, hm] => {
            let target = match *dow {
                "mon" => 0,
                "tue" => 1,
                "wed" => 2,
                "thu" => 3,
                "fri" => 4,
                "sat" => 5,
                "sun" => 6,
                _ => return Err("schedule refused: weekday not allowlisted".into()),
            };
            let (h, m) = parse_hm(hm)?;
            // Epoch day 0 (1970-01-01) was a Thursday (index 3
            // with mon=0).
            let today_dow = (now.div_euclid(day_secs) + 3).rem_euclid(7);
            let mut delta_days = (target - today_dow).rem_euclid(7);
            let mut candidate = today_start + delta_days * day_secs + h * 3600 + m * 60;
            if candidate <= now {
                delta_days += 7;
                candidate += 7 * day_secs;
            }
            let _ = delta_days;
            candidate
        }
        _ => {
            return Err(
                "schedule refused: only `daily HH:MM` / `weekly <dow> HH:MM` are modelled".into(),
            )
        }
    };
    Ok(vec![
        format!(
            "scheduled power assessment: spec modelled, next elapse in {}s (assessment only)",
            next - now
        ),
        "no timer installed, no power/lock/switch action executed or encodable".to_string(),
    ])
}

pub fn logind_session_rows(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    ensure_dir(state_dir)?;
    let valid = [
        SessionClassType {
            class: "user".into(),
            session_type: "wayland".into(),
            seat_present: true,
        },
        SessionClassType {
            class: "greeter".into(),
            session_type: "wayland".into(),
            seat_present: true,
        },
        SessionClassType {
            class: "background".into(),
            session_type: "unspecified".into(),
            seat_present: false,
        },
    ]
    .iter()
    .filter(|s| s.validate().is_ok())
    .count();
    let refused = [
        SessionClassType {
            class: "greeter".into(),
            session_type: "unspecified".into(),
            seat_present: true,
        },
        SessionClassType {
            class: "background".into(),
            session_type: "wayland".into(),
            seat_present: true,
        },
        SessionClassType {
            class: "root".into(),
            session_type: "tty".into(),
            seat_present: true,
        },
    ]
    .iter()
    .filter(|s| s.validate().is_err())
    .count();
    let (runtime_hash, runtime_ok) =
        runtime_dir_model(1000, "/run/user/1000").unwrap_or_else(|_| ("none".to_string(), false));
    let runtime_refused = runtime_dir_model(1000, "/tmp/runtime-1000").is_err()
        && runtime_dir_model(1000, "/run/user/0").is_err();
    let redacted = redact_who_why("Fixture Player", "playing fixture media");
    let daily = scheduled_power_assessment("daily 23:30", now)?;
    let weekly = scheduled_power_assessment("weekly sun 03:00", now)?;
    let schedule_refused = scheduled_power_assessment("every minute", now).is_err()
        && scheduled_power_assessment("daily 25:00", now).is_err();
    // Scoped state file 0600: counts/hashes only.
    write_scoped(
        &state_dir.join("logind-session/state.txt"),
        &format!("{now}|valid={valid}|refused={refused}|runtime-hash={runtime_hash}\n"),
    )?;
    let rows = vec![
        format!(
            "logind-session:session class/type model executed (valid combos={valid}/3 refused={refused}/3; graphical types counted, no session created)"
        ),
        format!(
            "logind-session:user runtime dir model executed (canonical ok={runtime_ok} path-hash={runtime_hash}; non-canonical refused={runtime_refused}, raw path never crosses seams)"
        ),
        format!(
            "logind-session:inhibitor who/why redaction executed (who len={} hash={} why len={} hash={}; free text never retained)",
            redacted.who_len, redacted.who_hash, redacted.why_len, redacted.why_hash
        ),
        format!(
            "logind-session:scheduled power assessment only ({}; {}; malformed refused={schedule_refused})",
            daily[0], weekly[0]
        ),
    ];
    journal(
        state_dir,
        "logind-session",
        "proof",
        &format!("valid={valid} refused={refused} runtime_ok={runtime_ok}"),
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ leg 7: AT-SPI hyperlink depth

/// Hyperlink interface model: anchor count + URI scheme
/// allowlist; URI text hashed, never stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HyperlinkModel {
    pub anchors: usize,
    pub scheme: String,
    pub uri_hash: String,
    pub uri_len: usize,
}

pub const HYPERLINK_SCHEMES: &[&str] = &["https", "http", "mailto", "file"];

pub fn hyperlink_model(uri: &str, anchors: usize) -> Result<HyperlinkModel, String> {
    let scheme = uri
        .split_once(':')
        .map(|(s, _)| s.to_lowercase())
        .ok_or("hyperlink refused: no scheme")?;
    if !HYPERLINK_SCHEMES.contains(&scheme.as_str()) {
        return Err(format!(
            "hyperlink refused: scheme {scheme:?} not allowlisted"
        ));
    }
    if anchors == 0 || anchors > 64 || uri.len() > 2048 {
        return Err("hyperlink refused: anchors/uri outside caps".into());
    }
    Ok(HyperlinkModel {
        anchors,
        scheme,
        uri_hash: hash_hex(uri.as_bytes()),
        uri_len: uri.len(),
    })
}

/// Image interface model: dimensions + description length;
/// pixel/description contents never stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageModel {
    pub width: i32,
    pub height: i32,
    pub description_len: usize,
}

impl ImageModel {
    pub fn validate(&self) -> Result<(), String> {
        if self.width <= 0 || self.height <= 0 || self.width > 16384 || self.height > 16384 {
            return Err("image refused: extents outside caps".into());
        }
        Ok(())
    }
    pub fn aspect_x100(&self) -> i32 {
        self.width * 100 / self.height.max(1)
    }
}

/// Value interface model: current/min/max/step with
/// clamping + step snapping (slider semantics).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ValueModel {
    pub current: f64,
    pub minimum: f64,
    pub maximum: f64,
    pub step: f64,
}

impl ValueModel {
    pub fn validate(&self) -> Result<(), String> {
        if !self.current.is_finite()
            || !self.minimum.is_finite()
            || !self.maximum.is_finite()
            || self.maximum <= self.minimum
            || self.step <= 0.0
        {
            return Err("value refused: range/step malformed".into());
        }
        Ok(())
    }
    pub fn set(&mut self, value: f64) -> Result<f64, String> {
        self.validate()?;
        if !value.is_finite() {
            return Err("value refused: non-finite".into());
        }
        let clamped = value.clamp(self.minimum, self.maximum);
        let snapped = self.minimum + ((clamped - self.minimum) / self.step).round() * self.step;
        self.current = snapped.clamp(self.minimum, self.maximum);
        Ok(self.current)
    }
    pub fn percent(&self) -> i32 {
        (((self.current - self.minimum) / (self.maximum - self.minimum)) * 100.0).round() as i32
    }
}

/// Document attributes model: allowlisted attribute names,
/// values counted by length only.
pub const DOCUMENT_ATTR_ALLOWLIST: &[&str] = &["DocType", "MimeType", "URI", "Title", "Locale"];

pub fn document_attrs_model(attrs: &[(&str, &str)]) -> Result<Vec<(&'static str, usize)>, String> {
    let mut out = Vec::new();
    for (name, value) in attrs {
        let canonical = DOCUMENT_ATTR_ALLOWLIST
            .iter()
            .find(|a| *a == name)
            .ok_or_else(|| format!("document attr refused: {name:?} not allowlisted"))?;
        if value.len() > 4096 {
            return Err("document attr refused: value oversize".into());
        }
        out.push((*canonical, value.len()));
    }
    Ok(out)
}

/// Focus tracking execution in a fixture tree: focusable
/// nodes in document order; next/previous wraps, disabled
/// nodes skipped, focus events counted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FocusTracker {
    pub nodes: Vec<(u32, bool)>, // (id, focusable)
    pub focused: Option<u32>,
    pub focus_events: usize,
}

impl FocusTracker {
    pub fn focus_next(&mut self) -> Option<u32> {
        let focusable: Vec<u32> = self
            .nodes
            .iter()
            .filter(|(_, f)| *f)
            .map(|(id, _)| *id)
            .collect();
        if focusable.is_empty() {
            return None;
        }
        let next = match self.focused {
            None => focusable[0],
            Some(cur) => {
                let pos = focusable.iter().position(|id| *id == cur).unwrap_or(0);
                focusable[(pos + 1) % focusable.len()]
            }
        };
        self.focused = Some(next);
        self.focus_events += 1;
        Some(next)
    }
    pub fn focus_previous(&mut self) -> Option<u32> {
        let focusable: Vec<u32> = self
            .nodes
            .iter()
            .filter(|(_, f)| *f)
            .map(|(id, _)| *id)
            .collect();
        if focusable.is_empty() {
            return None;
        }
        let prev = match self.focused {
            None => focusable[focusable.len() - 1],
            Some(cur) => {
                let pos = focusable.iter().position(|id| *id == cur).unwrap_or(0);
                focusable[(pos + focusable.len() - 1) % focusable.len()]
            }
        };
        self.focused = Some(prev);
        self.focus_events += 1;
        Some(prev)
    }
}

/// Announcement dedupe depth: identical announcement hashes
/// inside a time window are suppressed; text hashed only.
#[derive(Clone, Debug, Default)]
pub struct AnnouncementDedupe {
    pub window_secs: i64,
    pub seen: BTreeMap<String, i64>,
    pub delivered: usize,
    pub suppressed: usize,
}

impl AnnouncementDedupe {
    pub fn announce(&mut self, text: &str, now: i64) -> bool {
        let key = hash_hex(text.as_bytes());
        // Prune outside the window.
        let window = self.window_secs;
        self.seen.retain(|_, at| now - *at <= window);
        if self.seen.contains_key(&key) {
            self.suppressed += 1;
            return false;
        }
        self.seen.insert(key, now);
        self.delivered += 1;
        true
    }
}

pub fn a11y_hyperlink_rows(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    ensure_dir(state_dir)?;
    let link = hyperlink_model("https://example.invalid/fixture", 2)?;
    let scheme_refused = hyperlink_model("javascript:fixture", 1).is_err()
        && hyperlink_model("data:text/plain,fixture", 1).is_err();
    let image = ImageModel {
        width: 640,
        height: 480,
        description_len: 24,
    };
    image.validate()?;
    let mut value = ValueModel {
        current: 25.0,
        minimum: 0.0,
        maximum: 100.0,
        step: 5.0,
    };
    let snapped = value.set(37.0)?;
    let clamped = value.set(250.0)?;
    let percent = value.percent();
    let doc_attrs = document_attrs_model(&[
        ("DocType", "fixture-doc"),
        ("MimeType", "text/html"),
        ("Locale", "en"),
    ])?;
    let doc_attr_refused = document_attrs_model(&[("SecretAttr", "x")]).is_err();
    let mut focus = FocusTracker {
        nodes: vec![(1, true), (2, false), (3, true), (4, true)],
        focused: None,
        focus_events: 0,
    };
    let seq: Vec<u32> = (0..4).filter_map(|_| focus.focus_next()).collect();
    let prev = focus.focus_previous();
    let mut dedupe = AnnouncementDedupe {
        window_secs: 30,
        ..Default::default()
    };
    let _ = dedupe.announce("fixture saved", now);
    let _ = dedupe.announce("fixture saved", now + 5);
    let _ = dedupe.announce("fixture saved", now + 40);
    let _ = dedupe.announce("fixture exported", now + 41);
    write_scoped(
        &state_dir.join("a11y-hyperlink/state.txt"),
        &format!(
            "{now}|focus-events={}|delivered={}|suppressed={}\n",
            focus.focus_events, dedupe.delivered, dedupe.suppressed
        ),
    )?;
    let rows = vec![
        format!(
            "a11y-hyperlink:hyperlink/image/value interface models executed (link anchors={} scheme={} uri-len={} uri-hash={}; image {}x{} aspect-x100={}; value snapped={snapped} clamped={clamped} percent={percent}; contents never stored, bad schemes refused={scheme_refused})",
            link.anchors,
            link.scheme,
            link.uri_len,
            link.uri_hash,
            image.width,
            image.height,
            image.aspect_x100()
        ),
        format!(
            "a11y-hyperlink:document attributes model executed (attrs={} lengths-only; non-allowlisted refused={doc_attr_refused})",
            doc_attrs.len()
        ),
        format!(
            "a11y-hyperlink:focus tracking executed in fixture tree (next sequence={seq:?} previous={prev:?} focus-events={}; disabled nodes skipped)",
            focus.focus_events
        ),
        format!(
            "a11y-hyperlink:announcement dedupe executed (delivered={} suppressed={} window=30s; announcement text hashed only)",
            dedupe.delivered, dedupe.suppressed
        ),
    ];
    journal(
        state_dir,
        "a11y-hyperlink",
        "proof",
        &format!(
            "focus_events={} delivered={} suppressed={}",
            focus.focus_events, dedupe.delivered, dedupe.suppressed
        ),
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ leg 8: kiosk multi-app depth

pub const KIOSK_MULTI_CONFIRM: &str = "kiosk-multi-confirm";
pub const KIOSK_APP_ALLOWLIST: &[&str] = &[
    "crabby-browser",
    "crabby-notes",
    "crabby-calendar",
    "crabby-clock",
    "crabby-calculator",
];

/// Multi-app session policy execution in a scoped registry:
/// several allowlisted apps may run; per-app launch counts,
/// a concurrency cap, and denied launches counted. No app
/// is actually launched by this executor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MultiAppPolicy {
    pub allowed: Vec<String>,
    pub running: Vec<String>,
    pub max_concurrent: usize,
    pub launches: BTreeMap<String, usize>,
    pub denied: usize,
}

impl MultiAppPolicy {
    pub fn configure(
        &mut self,
        apps: &[&str],
        max_concurrent: usize,
        token: &str,
    ) -> Result<(), String> {
        if token != KIOSK_MULTI_CONFIRM {
            return Err("kiosk multi-app refused: confirm token mismatch".into());
        }
        if apps.is_empty() || apps.len() > KIOSK_APP_ALLOWLIST.len() {
            return Err("kiosk multi-app refused: app set outside caps".into());
        }
        for app in apps {
            if !KIOSK_APP_ALLOWLIST.contains(app) {
                return Err(format!(
                    "kiosk multi-app refused: app {app:?} not allowlisted"
                ));
            }
        }
        if max_concurrent == 0 || max_concurrent > apps.len() {
            return Err("kiosk multi-app refused: concurrency cap malformed".into());
        }
        self.allowed = apps.iter().map(|a| a.to_string()).collect();
        self.max_concurrent = max_concurrent;
        Ok(())
    }
    pub fn launch(&mut self, app: &str) -> Result<(), String> {
        if !self.allowed.iter().any(|a| a == app) {
            self.denied += 1;
            return Err(format!(
                "kiosk launch denied: {app:?} not in session policy"
            ));
        }
        if self.running.iter().any(|a| a == app) {
            return Ok(()); // already running: focus, not a new launch
        }
        if self.running.len() >= self.max_concurrent {
            self.denied += 1;
            return Err("kiosk launch denied: concurrency cap reached".into());
        }
        self.running.push(app.to_string());
        *self.launches.entry(app.to_string()).or_insert(0) += 1;
        Ok(())
    }
    pub fn close(&mut self, app: &str) -> Result<(), String> {
        let pos = self
            .running
            .iter()
            .position(|a| a == app)
            .ok_or("kiosk close refused: app not running")?;
        self.running.remove(pos);
        Ok(())
    }
}

/// IME language switching model: ordered language list,
/// cycle/switch with per-language candidate counts only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImeLanguages {
    pub languages: Vec<&'static str>,
    pub active: usize,
    pub switches: usize,
}

pub const IME_LANGUAGE_ALLOWLIST: &[&str] = &["en", "es", "fr", "de", "ar", "hi", "ja"];

impl ImeLanguages {
    pub fn new(languages: &[&'static str]) -> Result<Self, String> {
        if languages.is_empty() || languages.len() > IME_LANGUAGE_ALLOWLIST.len() {
            return Err("ime languages refused: set outside caps".into());
        }
        for lang in languages {
            if !IME_LANGUAGE_ALLOWLIST.contains(lang) {
                return Err(format!("ime languages refused: {lang:?} not allowlisted"));
            }
        }
        Ok(ImeLanguages {
            languages: languages.to_vec(),
            active: 0,
            switches: 0,
        })
    }
    pub fn cycle(&mut self) -> &'static str {
        self.active = (self.active + 1) % self.languages.len();
        self.switches += 1;
        self.languages[self.active]
    }
    pub fn switch_to(&mut self, lang: &str) -> Result<&'static str, String> {
        let pos = self
            .languages
            .iter()
            .position(|l| *l == lang)
            .ok_or("ime switch refused: language not in session set")?;
        self.active = pos;
        self.switches += 1;
        Ok(self.languages[self.active])
    }
    pub fn active(&self) -> &'static str {
        self.languages[self.active]
    }
    pub fn rtl_active(&self) -> bool {
        self.active() == "ar"
    }
}

/// OSK prediction model: prefix length in, candidate
/// lengths out. Typed text is never retained; the model
/// works from a fixture frequency table of lengths.
pub fn osk_predict_lengths(prefix_len: usize, cap: usize) -> Vec<usize> {
    if prefix_len == 0 || prefix_len > 32 {
        return Vec::new();
    }
    // Deterministic fixture table: candidate lengths shrink
    // as the prefix grows.
    let base = [3usize, 4, 5, 6, 7, 8];
    base.iter()
        .map(|len| len + prefix_len)
        .filter(|len| *len > prefix_len)
        .take(cap.min(6))
        .collect()
}

/// Lockdown audit export plan: hash-chained export of
/// counts-only audit lines to a scoped 0600 file. The chain
/// makes tampering detectable; contents are counts only.
pub fn lockdown_audit_export(
    state_dir: &Path,
    lines: &[String],
    now: i64,
) -> Result<(usize, String), String> {
    ensure_dir(state_dir)?;
    let mut chain = hash_hex(b"crabby-lockdown-audit-genesis");
    let mut out = String::new();
    for line in lines.iter().take(256) {
        chain = hash_hex(format!("{chain}|{line}").as_bytes());
        out.push_str(&format!("{now}|{chain}|{line}\n"));
    }
    write_scoped(&state_dir.join("kiosk-multi/audit-export.txt"), &out)?;
    Ok((lines.len().min(256), chain))
}

pub fn kiosk_multi_proof(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    ensure_dir(state_dir)?;
    let mut policy = MultiAppPolicy::default();
    let token_refused = policy.configure(&["crabby-browser"], 1, "").is_err();
    policy.configure(
        &["crabby-browser", "crabby-notes", "crabby-calendar"],
        2,
        KIOSK_MULTI_CONFIRM,
    )?;
    policy.launch("crabby-browser")?;
    policy.launch("crabby-notes")?;
    let cap_denied = policy.launch("crabby-calendar").is_err();
    let not_allowed_denied = policy.launch("crabby-terminal").is_err();
    policy.close("crabby-notes")?;
    policy.launch("crabby-calendar")?;
    // Persist scoped registry 0600 (app names + counts only).
    write_scoped(
        &state_dir.join("kiosk-multi/registry.txt"),
        &format!(
            "allowed={} running={} denied={}\n",
            policy.allowed.join(","),
            policy.running.join(","),
            policy.denied
        ),
    )?;
    let mut ime = ImeLanguages::new(&["en", "es", "ar"])?;
    let cycled = ime.cycle();
    let switched = ime.switch_to("ar")?;
    let rtl = ime.rtl_active();
    let ime_refused = ime.switch_to("ja").is_err();
    let predictions = osk_predict_lengths(3, 4);
    let audit_lines = vec![
        format!("launches={}", policy.launches.values().sum::<usize>()),
        format!("denied={}", policy.denied),
        format!("ime-switches={}", ime.switches),
    ];
    let (exported, chain) = lockdown_audit_export(state_dir, &audit_lines, now)?;
    let rows = vec![
        format!(
            "kiosk-multi:multi-app session policy executed scoped (allowed={} running={:?} max-concurrent={} denied={}; cap-denied={cap_denied} not-allowed-denied={not_allowed_denied} token-refused={token_refused}; no app launched)",
            policy.allowed.len(),
            policy.running,
            policy.max_concurrent,
            policy.denied
        ),
        format!(
            "kiosk-multi:IME language switching model executed (cycled-to={cycled} switched-to={switched} rtl={rtl} switches={}; outside-set refused={ime_refused})",
            ime.switches
        ),
        format!(
            "kiosk-multi:OSK prediction model executed (prefix-len=3 candidate-lengths={predictions:?}; lengths only, typed text never retained)"
        ),
        format!(
            "kiosk-multi:lockdown audit export executed (lines={exported} chain-head={chain} file 0600 counts-only; export is a plan artifact, lockdown unchanged)"
        ),
    ];
    journal(
        state_dir,
        "kiosk-multi",
        "proof",
        &format!(
            "running={} denied={} exported={exported}",
            policy.running.len(),
            policy.denied
        ),
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ agent assess seam

pub fn agent_assess8(op: &str) -> Option<Result<Vec<String>, String>> {
    let row = match op {
        "indexer-query-plan" => "assess:phrase/prefix/field query execution, snippet offsets model, index stats, segment merge and watch-diff incremental update execute host-side in scoped dirs; agents see counts only and cannot query, build or delete the index",
        "dbus-signal-plan" => "assess:D-Bus signal emission encoder model, Properties.Set refusal encoder, peer-to-peer fake-socket roundtrip, nested variant parsing and error mapping execute host-side; agents cannot connect to the bus, emit signals or call methods",
        "wayland-dnd-plan" => "assess:wl_data_device drag model, wl_subsurface stacking, xdg_popup positioning, keyboard repeat/pointer axis models and fake-compositor roundtrip execute host-side; agents cannot bind globals, start drags or inject input",
        "wasm-simd-plan" => "assess:SIMD v128/tail-call WASM interpreter subset for first-party generated modules with exception/atomics/GC refusal depth executes host-side; agents cannot execute extension or third-party code",
        "ipp-template-plan" => "assess:IPP job template validation, printer defaults negotiation, subscription renewal model and loopback fake-server Get-Printer-Attributes typed groups execute host-side; agents cannot print, create jobs/subscriptions or contact printers",
        "logind-session-plan" => "assess:logind session class/type model, runtime dir model, inhibitor who/why redaction and scheduled power assessment execute host-side in scoped state; agents cannot create sessions, take locks, lock/unlock or change power state",
        "a11y-hyperlink-plan" => "assess:AT-SPI hyperlink/image/value/document interface models, fixture focus tracking and announcement dedupe execute host-side from fixtures; agents cannot read the accessibility tree, follow links, perform actions or inject input",
        "kiosk-multi-plan" => "assess:kiosk multi-app session policy in a scoped registry, IME language switching, OSK prediction lengths model and lockdown audit export execute host-side; agents cannot launch apps, compose text or exit lockdown",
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
            "cb-hn5-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn shell_next35_indexer_query_phrase_prefix_field_merge_watch() {
        let dir = temp_dir("query");
        let rows = indexer_query_proof(&dir, 6000).unwrap();
        assert!(rows[0].starts_with("indexer-query:"), "{rows:?}");
        assert!(rows[0].contains("phrase hits=1"), "{rows:?}");
        assert!(rows[0].contains("reversed-phrase hits=0"), "{rows:?}");
        assert!(rows[0].contains("prefix hits=2"), "{rows:?}");
        assert!(rows[0].contains("ext-field hits=2"), "{rows:?}");
        assert!(rows[2].contains("merged docs=4"), "{rows:?}");
        assert!(rows[2].contains("collisions-resolved=1"), "{rows:?}");
        assert!(rows[3].contains("added=1 changed=1 removed=1"), "{rows:?}");
        let counts = indexer_query_counts(&dir);
        assert!(counts[0].contains("docs=4"), "{counts:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("indexer-query/merged.txt"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Grammar refusals are total.
        for bad in ["", "a b", "owner:x", "\"one\"", "c*", "title:"] {
            assert!(query_parse(bad).is_err(), "{bad}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next35_dbus_signal_set_refusal_nested_errors() {
        let signal = dbus_encode_signal(
            11,
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
            "sa{sv}as",
            &[],
        )
        .unwrap();
        let parsed = crate::host_next4::dbus_parse_header_fields(&signal).unwrap();
        assert_eq!(parsed.msg_type, 4);
        assert_eq!(parsed.member.as_deref(), Some("PropertiesChanged"));
        assert!(dbus_encode_signal(
            1,
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus.Properties",
            "Set",
            "",
            &[]
        )
        .is_err());
        assert!(dbus_encode_properties_set(
            1,
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus.Properties",
            "Fixture"
        )
        .is_err());
        assert_eq!(
            dbus_parse_nested_variant_body(&dbus_fixture_nested_body()),
            Some((3, 2, 1, 1))
        );
        assert_eq!(
            dbus_error_category("org.freedesktop.DBus.Error.AccessDenied"),
            "denied"
        );
        assert_eq!(dbus_error_category("com.example.Private"), "unknown");
        let dir = temp_dir("dbus");
        let rows = dbus_signal_rows(&dir, 6000);
        assert!(rows[0].starts_with("dbus-signal:"), "{rows:?}");
        #[cfg(unix)]
        assert!(rows[3].contains("roundtrip executed scoped"), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next35_wayland_dnd_stacking_popup_input() {
        let mut drag = DragModel::default();
        drag.offer("text/uri-list").unwrap();
        assert!(drag.offer("application/x-msdownload").is_err());
        assert!(drag.accept(Some("text/uri-list")).is_err()); // no enter yet
        drag.enter();
        drag.accept(Some("text/uri-list")).unwrap();
        drag.drop_payload(b"file:///fixture").unwrap();
        assert_eq!(drag.dropped_bytes, 15);
        drag.finish().unwrap();
        let mut stack = SubsurfaceStack::default();
        stack.add(2, 1).unwrap();
        stack.add(3, 1).unwrap();
        stack.add(4, 1).unwrap();
        stack.place(4, 2, false).unwrap();
        assert_eq!(stack.stacking(1), vec![4, 2, 3]);
        assert!(stack.add(1, 2).is_err());
        let popup = PopupPositioner {
            anchor: (700, 500, 80, 24),
            size: (200, 120),
            gravity: (1, 1),
            flip_x: true,
            flip_y: true,
            slide_x: true,
            slide_y: true,
        };
        let (x, y, fx, fy) = popup.place((800, 600));
        assert!(fx && fy, "expected flips, got ({x},{y},{fx},{fy})");
        assert!(x >= 0 && x + 200 <= 800 && y >= 0 && y + 120 <= 600);
        let repeat = KeyRepeat {
            rate_per_sec: 25,
            delay_ms: 400,
        };
        assert_eq!(repeat.repeats(400), 0);
        assert_eq!(repeat.repeats(1400), 25);
        let mut axis = PointerAxis::default();
        assert_eq!(axis.accumulate(40_000, 15_000).unwrap(), 2);
        assert_eq!(axis.accumulate(40_000, 15_000).unwrap(), 3);
        assert_eq!(axis.steps, 5);
        let dir = temp_dir("wayland");
        let rows = wayland_dnd_rows(&dir, 6000);
        assert!(rows[0].starts_with("wayland-dnd:"), "{rows:?}");
        #[cfg(unix)]
        assert!(rows[3].contains("roundtrip executed scoped"), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next35_wasm_simd_tailcall_refusals() {
        let run =
            |variant: &str| wasm5_interpret(&wasm5_first_party_module(variant), "main", 100_000);
        let i32_of = |variant: &str| match run(variant).unwrap().results.first() {
            Some(Wasm5Val::I32(v)) => *v,
            other => panic!("{variant}: {other:?}"),
        };
        assert_eq!(i32_of("simd-add"), 33);
        assert_eq!(i32_of("simd-splat-replace"), 14);
        assert_eq!(i32_of("simd-shuffle"), 0x0403_0201);
        assert_eq!(i32_of("tail-call"), 42);
        assert!(matches!(
            run("exceptions"),
            Err(Wasm5Trap::ExceptionHandlingRefused)
        ));
        assert!(matches!(run("atomics"), Err(Wasm5Trap::AtomicsRefused)));
        assert!(matches!(run("gc"), Err(Wasm5Trap::GcRefused)));
        let mut third_party = wasm5_first_party_module("simd-add");
        let n = third_party.len();
        third_party[n - 2] ^= 0xff;
        assert!(matches!(
            wasm5_interpret(&third_party, "main", 1000),
            Err(Wasm5Trap::ThirdPartyRefused)
        ));
        let dir = temp_dir("wasm");
        let rows = wasm_simd_proof(&dir, 6000).unwrap();
        assert!(rows[0].starts_with("wasm-simd:"), "{rows:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("wasm-simd/audit.txt"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next35_ipp_template_negotiation_lease_roundtrip() {
        let supported = PrinterSupported::default();
        let defaults = JobTemplate {
            copies: 1,
            sides: "one-sided".into(),
            media: "iso_a4_210x297mm".into(),
            quality: 4,
            color: true,
        };
        let requested = JobTemplate {
            copies: 500,
            sides: "two-sided-short-edge".into(),
            media: "iso_a5_148x210mm".into(),
            quality: 4,
            color: true,
        };
        assert!(requested.validate(&supported).is_err());
        let (negotiated, substituted) = ipp_negotiate_defaults(&requested, &supported, &defaults);
        assert_eq!(substituted.len(), 3);
        assert!(negotiated.validate(&supported).is_ok());
        let lease = SubscriptionLease {
            granted_secs: 3600,
            started_at: 0,
        };
        assert_eq!(lease.state(100), "active");
        assert_eq!(lease.state(3000), "renew-soon");
        assert_eq!(lease.state(3600), "expired");
        assert!(ipp_subscription_send(IPP_OP_RENEW_SUBSCRIPTION).is_err());
        let dir = temp_dir("ipp");
        let rows = ipp_template_rows(&dir, 6000);
        assert!(rows[0].starts_with("ipp-template:"), "{rows:?}");
        assert!(rows[3].contains("roundtrip executed loopback"), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next35_logind_session_runtime_redaction_schedule() {
        assert!(SessionClassType {
            class: "user".into(),
            session_type: "wayland".into(),
            seat_present: true,
        }
        .validate()
        .is_ok());
        assert!(SessionClassType {
            class: "background".into(),
            session_type: "wayland".into(),
            seat_present: true,
        }
        .validate()
        .is_err());
        assert!(runtime_dir_model(1000, "/run/user/1000").is_ok());
        assert!(runtime_dir_model(1000, "/run/user/0").is_err());
        let redacted = redact_who_why("Fixture Player", "playing");
        assert_eq!(redacted.who_len, 14);
        assert_eq!(redacted.why_len, 7);
        // 1970-01-01 00:00 UTC fixture epoch.
        let daily = scheduled_power_assessment("daily 01:00", 0).unwrap();
        assert!(daily[0].contains("next elapse in 3600s"), "{daily:?}");
        let weekly = scheduled_power_assessment("weekly thu 01:00", 0).unwrap();
        assert!(weekly[0].contains("next elapse in 3600s"), "{weekly:?}");
        assert!(scheduled_power_assessment("daily 25:00", 0).is_err());
        assert!(scheduled_power_assessment("hourly", 0).is_err());
        let dir = temp_dir("logind");
        let rows = logind_session_rows(&dir, 6000).unwrap();
        assert!(rows[0].starts_with("logind-session:"), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next35_a11y_hyperlink_value_focus_dedupe() {
        let link = hyperlink_model("https://example.invalid/x", 1).unwrap();
        assert_eq!(link.scheme, "https");
        assert!(hyperlink_model("javascript:fixture", 1).is_err());
        let mut value = ValueModel {
            current: 0.0,
            minimum: 0.0,
            maximum: 100.0,
            step: 5.0,
        };
        assert_eq!(value.set(37.0).unwrap(), 35.0);
        assert_eq!(value.set(250.0).unwrap(), 100.0);
        assert_eq!(value.percent(), 100);
        let mut focus = FocusTracker {
            nodes: vec![(1, true), (2, false), (3, true)],
            focused: None,
            focus_events: 0,
        };
        assert_eq!(focus.focus_next(), Some(1));
        assert_eq!(focus.focus_next(), Some(3));
        assert_eq!(focus.focus_next(), Some(1));
        assert_eq!(focus.focus_previous(), Some(3));
        let mut dedupe = AnnouncementDedupe {
            window_secs: 30,
            ..Default::default()
        };
        assert!(dedupe.announce("saved", 100));
        assert!(!dedupe.announce("saved", 110));
        assert!(dedupe.announce("saved", 200));
        let dir = temp_dir("a11y");
        let rows = a11y_hyperlink_rows(&dir, 6000).unwrap();
        assert!(rows[0].starts_with("a11y-hyperlink:"), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next35_kiosk_multi_ime_prediction_audit() {
        let mut policy = MultiAppPolicy::default();
        assert!(policy.configure(&["crabby-browser"], 1, "").is_err());
        assert!(policy
            .configure(&["crabby-terminal"], 1, KIOSK_MULTI_CONFIRM)
            .is_err());
        policy
            .configure(&["crabby-browser", "crabby-notes"], 1, KIOSK_MULTI_CONFIRM)
            .unwrap();
        policy.launch("crabby-browser").unwrap();
        assert!(policy.launch("crabby-notes").is_err()); // cap
        assert_eq!(policy.denied, 1);
        policy.close("crabby-browser").unwrap();
        policy.launch("crabby-notes").unwrap();
        let mut ime = ImeLanguages::new(&["en", "ar"]).unwrap();
        assert_eq!(ime.cycle(), "ar");
        assert!(ime.rtl_active());
        assert!(ime.switch_to("ja").is_err());
        assert_eq!(osk_predict_lengths(0, 4), Vec::<usize>::new());
        assert_eq!(osk_predict_lengths(3, 4), vec![6, 7, 8, 9]);
        let dir = temp_dir("kiosk");
        let rows = kiosk_multi_proof(&dir, 6000).unwrap();
        assert!(rows[0].starts_with("kiosk-multi:"), "{rows:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for file in ["kiosk-multi/registry.txt", "kiosk-multi/audit-export.txt"] {
                let mode = std::fs::metadata(dir.join(file))
                    .unwrap()
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o777, 0o600, "{file}");
            }
        }
        // Agent seam: assess plans only, execution ops absent.
        for op in [
            "indexer-query-plan",
            "dbus-signal-plan",
            "wayland-dnd-plan",
            "wasm-simd-plan",
            "ipp-template-plan",
            "logind-session-plan",
            "a11y-hyperlink-plan",
            "kiosk-multi-plan",
        ] {
            assert!(agent_assess8(op).is_some(), "{op}");
        }
        for op in ["indexer-query-run", "ipp-print", "kiosk-exit", "poweroff"] {
            assert!(agent_assess8(op).is_none(), "{op}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_wasm5_parse_version_dup_start_locals_refused() {
        // Header-only module: no type/func/code is not a module.
        assert!(
            wasm5_parse(b"\0asm\x01\0\0\0").is_err(),
            "empty module accepted"
        );
        // Unsupported version.
        let mut m = wasm5_first_party_module("simd-add");
        m[4] = 2;
        assert!(wasm5_parse(&m).is_err(), "version 2 accepted");
        // Start section (8) appended: a start function must not parse Ok.
        let mut m = wasm5_first_party_module("simd-add");
        m.extend([8, 1, 0]);
        assert!(wasm5_parse(&m).is_err(), "start section accepted");
        // Duplicate type section appended after code.
        let mut m = wasm5_first_party_module("simd-add");
        m.extend([1, 4, 1, 0x60, 0, 0]);
        assert!(
            wasm5_parse(&m).is_err(),
            "duplicate/out-of-order section accepted"
        );
    }
    #[test]
    fn proof12_pointer_axis_extreme_delta_refused() {
        let mut axis = PointerAxis::default();
        assert!(axis.accumulate(i64::MIN, 1000).is_err());
        assert!(axis.accumulate(1000, i64::MIN).is_err());
        axis.remainder_milli = i64::MAX;
        assert!(axis.accumulate(1000, 1000).is_err(), "remainder overflow");
    }
    #[test]
    fn proof12_ipp_negotiate_invalid_supported_and_lease_overflow() {
        let requested = JobTemplate {
            copies: 500,
            sides: "bogus".into(),
            media: "bogus".into(),
            quality: 9,
            color: true,
        };
        let supported = PrinterSupported {
            copies_max: 0,
            sides: vec!["one-sided"],
            media: vec!["iso_a4_210x297mm"],
            qualities: vec![3],
            color_supported: false,
        };
        let defaults = JobTemplate {
            copies: 500,
            sides: "also-bogus".into(),
            media: "also-bogus".into(),
            quality: 9,
            color: true,
        };
        let (out, _) = ipp_negotiate_defaults(&requested, &supported, &defaults);
        assert_eq!(out.copies, 1, "copies_max=0 must not panic/clamp-forge");
        assert_eq!(out.sides, "one-sided", "unsupported default substituted");
        assert_eq!(out.media, "iso_a4_210x297mm");
        assert_eq!(out.quality, 3);
        let lease = SubscriptionLease {
            granted_secs: i64::MAX,
            started_at: i64::MAX,
        };
        assert_eq!(lease.expires_at(), i64::MAX, "lease expiry overflowed");
        assert_eq!(lease.state(0), "active");
    }
}
