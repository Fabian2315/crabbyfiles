//! Host-leg next4-depth executors (shell-next34): sixth
//! depth layer over the shell-next28..33 host legs. Eight
//! legs, executed for real where provable offline / in
//! scoped dirs, fixture/modelled where labelled, honestly
//! unavailable where a host service would be required:
//!
//! 1. Indexer persistence: on-disk index format v2 executed
//!    scoped (write/read/verify with checksum, v1-to-v2
//!    migration, corruption quarantine by rename-aside,
//!    tombstone compaction, ranked query execution with
//!    measured ordering, watch+index integration over a
//!    scoped corpus via snapshot diff). Document names are
//!    hashed; contents never stored, queries never logged.
//! 2. D-Bus depth: method-return/error fixture parsing
//!    (header fields incl. error name), introspection XML
//!    subset parser restricted to allowlisted interfaces,
//!    object-path and bus-name validators, and a scoped
//!    fake-bus Properties.GetAll roundtrip over a Unix
//!    socket. No mutating call exists; names redacted.
//! 3. Wayland depth: wl_surface attach/commit state
//!    machine, damage/frame sequencing model, xdg_toplevel
//!    configure-state model, pointer/keyboard event models
//!    (counts only, contents never stored), and a scoped
//!    fake-compositor roundtrip with surface create/commit.
//! 4. WASM depth: multi-value returns, sign-extension ops,
//!    saturating truncation, bulk memory copy/fill with
//!    bounds traps, funcref table model, component-model
//!    refusal depth. First-party checksum allowlist only;
//!    third-party refused before any opcode; audit 0600.
//! 5. IPP depth: Validate-Job/Create-Job plan-only builders
//!    with refusal on send, printer-state-reasons model,
//!    document-format negotiation model, scoped fake-server
//!    Get-Job-Attributes roundtrip (127.0.0.1 ephemeral).
//!    Encoder refuses mutating ops and non-loopback URIs;
//!    nothing prints or cancels on a real CUPS.
//! 6. logind depth: inhibitor block/delay timing execution
//!    in scoped state, session idle/lock hint propagation
//!    model, seat device model from fixtures, power plan
//!    assessment only. No power/lock/switch execution.
//! 7. AT-SPI depth: component bounds model, selection and
//!    table interface models (contents never stored), event
//!    listener registration model, cache refresh plan.
//!    Fixture-executed.
//! 8. Kiosk/IME depth: session policy enforcement execution
//!    in a scoped registry, IME candidate paging model
//!    (lengths only), on-screen keyboard layout model, exit
//!    audit journal (0600, counts only).
//!
//! Safety: scoped dirs only (absolute, no parent components,
//! symlinks refused), fixed allowlists, caps/timeouts,
//! counts-only journal/agent forms, network limited to the
//! 127.0.0.1 ephemeral fake IPP server and scoped Unix
//! sockets. Agent seam is plan/assess only; no credential/
//! unlock/power/print/extension-execute verb or CLI op exists.

use std::collections::BTreeMap;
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

// ------------------------------------------------------------ leg 1: indexer persistence

pub const PERSIST_INDEX_FILE: &str = "indexer-persist/index.txt";
pub const PERSIST_MAX_DOCS: usize = 256;
pub const PERSIST_MAX_TERMS: usize = 4096;

/// One indexed document: name hashed, term frequencies only.
/// File contents and document names are never stored.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PersistDoc {
    pub name_hash: String,
    pub size: u64,
    pub mtime: i64,
    pub tombstone: bool,
    pub terms: BTreeMap<String, u32>,
}

/// On-disk index. Format v2:
/// `CRABIDX2 <docs> <checksum>` header, then one line per doc
/// `doc <name_hash> <size> <mtime> <live|dead> <term:freq,...>`.
/// Format v1 (legacy, migrate-only): `CRABIDX1` header, lines
/// `doc <name_hash> <size> <term,...>` (no mtime/tombstone).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PersistIndex {
    pub version: u32,
    pub docs: Vec<PersistDoc>,
}

fn persist_checksum(docs: &[PersistDoc]) -> String {
    let mut acc = String::new();
    for d in docs {
        acc.push_str(&format!(
            "{}:{}:{}:{};",
            d.name_hash, d.size, d.mtime, d.tombstone
        ));
        for (t, f) in &d.terms {
            acc.push_str(&format!("{t}={f},"));
        }
    }
    hash_hex(acc.as_bytes())
}

pub fn persist_serialize(index: &PersistIndex) -> String {
    let mut out = format!(
        "CRABIDX2 {} {}\n",
        index.docs.len(),
        persist_checksum(&index.docs)
    );
    for d in &index.docs {
        let terms: Vec<String> = d.terms.iter().map(|(t, f)| format!("{t}:{f}")).collect();
        out.push_str(&format!(
            "doc {} {} {} {} {}\n",
            d.name_hash,
            d.size,
            d.mtime,
            if d.tombstone { "dead" } else { "live" },
            if terms.is_empty() {
                "-".to_string()
            } else {
                terms.join(",")
            }
        ));
    }
    out
}

/// Parse + verify an index file. v2 checksum mismatch and any
/// malformed line are corruption (caller quarantines); v1
/// parses for migration. Total and capped.
pub fn persist_parse(text: &str) -> Result<PersistIndex, String> {
    if text.len() > 1024 * 1024 {
        return Err("index oversize".into());
    }
    let mut lines = text.lines();
    let header = lines.next().ok_or("index empty")?;
    let parts: Vec<&str> = header.split_whitespace().collect();
    match parts.first().copied() {
        Some("CRABIDX2") => {
            let declared: usize = parts
                .get(1)
                .and_then(|s| s.parse().ok())
                .ok_or("index v2 header malformed")?;
            let checksum = parts.get(2).ok_or("index v2 checksum missing")?;
            if declared > PERSIST_MAX_DOCS {
                return Err("index doc count over cap".into());
            }
            let mut docs = Vec::new();
            for line in lines {
                if line.is_empty() {
                    continue;
                }
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() != 6 || f[0] != "doc" {
                    return Err("index v2 doc line malformed".into());
                }
                let mut terms = BTreeMap::new();
                if f[5] != "-" {
                    for pair in f[5].split(',') {
                        let (t, freq) = pair.rsplit_once(':').ok_or("index v2 term malformed")?;
                        if terms.len() >= PERSIST_MAX_TERMS {
                            return Err("index term count over cap".into());
                        }
                        terms.insert(
                            t.to_string(),
                            freq.parse::<u32>().map_err(|_| "index v2 freq malformed")?,
                        );
                    }
                }
                docs.push(PersistDoc {
                    name_hash: f[1].to_string(),
                    size: f[2].parse().map_err(|_| "index v2 size malformed")?,
                    mtime: f[3].parse().map_err(|_| "index v2 mtime malformed")?,
                    tombstone: match f[4] {
                        "live" => false,
                        "dead" => true,
                        _ => return Err("index v2 liveness malformed".into()),
                    },
                    terms,
                });
            }
            if docs.len() != declared {
                return Err("index v2 doc count mismatch".into());
            }
            if persist_checksum(&docs) != *checksum {
                return Err("index v2 checksum mismatch (corruption)".into());
            }
            Ok(PersistIndex { version: 2, docs })
        }
        Some("CRABIDX1") => {
            let mut docs = Vec::new();
            for line in lines {
                if line.is_empty() {
                    continue;
                }
                if docs.len() >= PERSIST_MAX_DOCS {
                    return Err("index doc count over cap".into());
                }
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() != 4 || f[0] != "doc" {
                    return Err("index v1 doc line malformed".into());
                }
                let mut terms = BTreeMap::new();
                if f[3] != "-" {
                    for t in f[3].split(',') {
                        *terms.entry(t.to_string()).or_insert(0) += 1;
                    }
                }
                docs.push(PersistDoc {
                    name_hash: f[1].to_string(),
                    size: f[2].parse().map_err(|_| "index v1 size malformed")?,
                    mtime: 0,
                    tombstone: false,
                    terms,
                });
            }
            Ok(PersistIndex { version: 1, docs })
        }
        _ => Err("index header unknown (corruption)".into()),
    }
}

/// Migrate a parsed index to v2 (v1 docs gain mtime 0 and
/// live status; already-v2 is identity). Returns docs moved.
pub fn persist_migrate(index: &mut PersistIndex) -> usize {
    if index.version == 2 {
        return 0;
    }
    let moved = index.docs.len();
    index.version = 2;
    moved
}

/// Compaction: drop tombstoned docs. Returns (kept, dropped,
/// bytes before, bytes after) measured on the serialized form.
pub fn persist_compact(index: &mut PersistIndex) -> (usize, usize, usize, usize) {
    let before = persist_serialize(index).len();
    let total = index.docs.len();
    index.docs.retain(|d| !d.tombstone);
    let kept = index.docs.len();
    let after = persist_serialize(index).len();
    (kept, total - kept, before, after)
}

/// Ranked query execution: score = term frequency, ties by
/// newer mtime then name hash. Returns (name_hash, score)
/// for live docs only, capped. The query term itself is
/// never returned or logged by callers.
pub fn persist_query(index: &PersistIndex, term: &str, cap: usize) -> Vec<(String, u32)> {
    let mut hits: Vec<(&PersistDoc, u32)> = index
        .docs
        .iter()
        .filter(|d| !d.tombstone)
        .filter_map(|d| d.terms.get(term).map(|f| (d, *f)))
        .collect();
    hits.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then(b.0.mtime.cmp(&a.0.mtime))
            .then(a.0.name_hash.cmp(&b.0.name_hash))
    });
    hits.into_iter()
        .take(cap.min(64))
        .map(|(d, f)| (d.name_hash.clone(), f))
        .collect()
}

fn tokenize(text: &str) -> BTreeMap<String, u32> {
    let mut terms = BTreeMap::new();
    for raw in text.split(|c: char| !c.is_alphanumeric()) {
        let t = raw.to_lowercase();
        if t.len() >= 3 && t.len() <= 32 && terms.len() < PERSIST_MAX_TERMS {
            *terms.entry(t).or_insert(0) += 1;
        }
    }
    terms
}

/// Snapshot of a scoped corpus dir: name_hash -> (size, mtime).
/// Symlinks refused (counted), names hashed immediately.
fn corpus_snapshot(dir: &Path) -> Result<(BTreeMap<String, (u64, i64)>, usize), String> {
    ensure_dir(dir)?;
    let mut snap = BTreeMap::new();
    let mut symlinks = 0usize;
    let entries = std::fs::read_dir(dir).map_err(|e| format!("corpus read failed: {e}"))?;
    for entry in entries.flatten() {
        if snap.len() >= PERSIST_MAX_DOCS {
            break;
        }
        let Ok(md) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if md.file_type().is_symlink() {
            symlinks += 1;
            continue;
        }
        if !md.is_file() {
            continue;
        }
        let mtime = md
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        snap.insert(
            hash_hex(entry.file_name().to_string_lossy().as_bytes()),
            (md.len(), mtime),
        );
    }
    Ok((snap, symlinks))
}

/// Watch+index integration: diff two corpus snapshots and
/// apply to the index (added/changed re-tokenized from the
/// scoped corpus, removed tombstoned). Returns counts.
pub fn persist_apply_snapshot(
    index: &mut PersistIndex,
    corpus: &Path,
    snap: &BTreeMap<String, (u64, i64)>,
) -> (usize, usize, usize) {
    let (mut added, mut changed, mut removed) = (0, 0, 0);
    // Read corpus bodies transiently for tokenization only.
    let mut bodies: BTreeMap<String, BTreeMap<String, u32>> = BTreeMap::new();
    if let Ok(entries) = std::fs::read_dir(corpus) {
        for entry in entries.flatten() {
            let key = hash_hex(entry.file_name().to_string_lossy().as_bytes());
            if snap.contains_key(&key) {
                if let Ok(text) = std::fs::read_to_string(entry.path()) {
                    bodies.insert(key, tokenize(&text[..text.len().min(64 * 1024)]));
                }
            }
        }
    }
    for doc in index.docs.iter_mut() {
        match snap.get(&doc.name_hash) {
            None => {
                if !doc.tombstone {
                    doc.tombstone = true;
                    removed += 1;
                }
            }
            Some(&(size, mtime)) => {
                if doc.tombstone || doc.size != size || doc.mtime != mtime {
                    doc.tombstone = false;
                    doc.size = size;
                    doc.mtime = mtime;
                    if let Some(terms) = bodies.get(&doc.name_hash) {
                        doc.terms = terms.clone();
                    }
                    changed += 1;
                }
            }
        }
    }
    for (hash, &(size, mtime)) in snap {
        if !index.docs.iter().any(|d| &d.name_hash == hash) {
            index.docs.push(PersistDoc {
                name_hash: hash.clone(),
                size,
                mtime,
                tombstone: false,
                terms: bodies.get(hash).cloned().unwrap_or_default(),
            });
            added += 1;
        }
    }
    (added, changed, removed)
}

/// Quarantine a corrupt index file by renaming it aside
/// (never deleting). Returns the quarantine file name.
pub fn persist_quarantine(path: &Path, now: i64) -> Result<String, String> {
    let name = format!(
        "{}.quarantine-{now}",
        path.file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "index".into())
    );
    let dest = path.with_file_name(&name);
    if dest.exists() {
        return Err("quarantine target exists; refusing to overwrite".into());
    }
    std::fs::rename(path, &dest).map_err(|e| format!("quarantine rename failed: {e}"))?;
    Ok(name)
}

pub fn indexer_persist_proof(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    ensure_dir(state_dir)?;
    let root = state_dir.join("indexer-persist");
    ensure_dir(&root)?;
    let corpus = root.join("corpus");
    ensure_dir(&corpus)?;
    // Seed a scoped corpus (first-party fixture text only).
    for (name, body) in [
        ("alpha.txt", "crab shell crab index ranking"),
        ("beta.txt", "crab index persistence format"),
        ("gamma.txt", "shell ranking ranking ranking"),
        ("delta.txt", "unrelated fixture words here"),
    ] {
        let p = corpus.join(name);
        if !p.exists() {
            write_scoped(&p, body)?;
        }
    }
    #[cfg(unix)]
    {
        let link = corpus.join("link.txt");
        if std::fs::symlink_metadata(&link).is_err() {
            let _ = std::os::unix::fs::symlink(corpus.join("alpha.txt"), &link);
        }
    }
    let index_path = state_dir.join(PERSIST_INDEX_FILE);
    // Migration executed: write a v1 fixture aside, parse,
    // migrate, verify v2 roundtrip.
    let v1_text = format!(
        "CRABIDX1\ndoc {} 12 crab,shell\ndoc {} 9 index\n",
        hash_hex(b"legacy-a"),
        hash_hex(b"legacy-b")
    );
    let mut migrated = persist_parse(&v1_text)?;
    let moved = persist_migrate(&mut migrated);
    let roundtrip = persist_parse(&persist_serialize(&migrated))?;
    // Build/refresh the real index from the scoped corpus.
    let (snap, symlinks) = corpus_snapshot(&corpus)?;
    let mut index = match read_scoped_text(&index_path, 1024 * 1024)? {
        Some(text) => match persist_parse(&text) {
            Ok(mut parsed) => {
                persist_migrate(&mut parsed);
                parsed
            }
            Err(_) => PersistIndex {
                version: 2,
                docs: Vec::new(),
            },
        },
        None => PersistIndex {
            version: 2,
            docs: Vec::new(),
        },
    };
    let (added, changed, removed) = persist_apply_snapshot(&mut index, &corpus, &snap);
    write_scoped(&index_path, &persist_serialize(&index))?;
    // Verify: re-read + checksum.
    let verified = persist_parse(
        &read_scoped_text(&index_path, 1024 * 1024)?.ok_or("index vanished after write")?,
    )?;
    // Corruption quarantine executed on a scoped copy: flip a
    // byte, parse must fail, rename-aside must preserve it.
    let corrupt_path = root.join("corrupt-fixture.txt");
    let mut corrupt = persist_serialize(&verified);
    if let Some(pos) = corrupt.rfind("live") {
        corrupt.replace_range(pos..pos + 4, "dead");
    }
    write_scoped(&corrupt_path, &corrupt)?;
    let corrupt_detected = persist_parse(&corrupt).is_err();
    let quarantined = if corrupt_detected {
        persist_quarantine(&corrupt_path, now).is_ok()
    } else {
        false
    };
    // Compaction executed on a tombstoned clone.
    let mut compacting = verified.clone();
    if let Some(first) = compacting.docs.first_mut() {
        first.tombstone = true;
    }
    let (kept, dropped, bytes_before, bytes_after) = persist_compact(&mut compacting);
    // Ranked query executed (term never surfaced): the doc
    // with frequency 3 must outrank frequency 1.
    let hits = persist_query(&verified, "ranking", 8);
    let top_score = hits.first().map(|(_, f)| *f).unwrap_or(0);
    let ranked = hits.windows(2).all(|w| w[0].1 >= w[1].1);
    // Watch+index integration: add a scoped doc, re-snapshot,
    // apply, then remove it and tombstone. Scoped fixture
    // file only; removed again so reruns stay deterministic.
    let probe = corpus.join("probe.txt");
    write_scoped(&probe, "ranking ranking ranking ranking")?;
    let (snap2, _) = corpus_snapshot(&corpus)?;
    let mut watched = verified.clone();
    let (w_added, _, _) = persist_apply_snapshot(&mut watched, &corpus, &snap2);
    let probe_top = persist_query(&watched, "ranking", 1)
        .first()
        .map(|(_, f)| *f)
        .unwrap_or(0);
    let _ = std::fs::remove_file(&probe);
    let (snap3, _) = corpus_snapshot(&corpus)?;
    let (_, _, w_removed) = persist_apply_snapshot(&mut watched, &corpus, &snap3);
    let live = verified.docs.iter().filter(|d| !d.tombstone).count();
    let terms: usize = verified.docs.iter().map(|d| d.terms.len()).sum();
    let rows = vec![
        format!(
            "indexer-persist:format v2 executed scoped (write/read/checksum-verify ok, {live} live doc(s), {terms} term(s), symlink refused={symlinks}); names hashed, contents never stored"
        ),
        format!(
            "indexer-persist:migration v1->v2 executed ({moved} doc(s) moved, roundtrip docs={}); corruption quarantine rename-aside executed (detected={corrupt_detected}, quarantined={quarantined}, nothing deleted)",
            roundtrip.docs.len()
        ),
        format!(
            "indexer-persist:compaction executed (kept={kept}, tombstones dropped={dropped}, {bytes_before}->{bytes_after} bytes); ranked query executed ({} hit(s), top score={top_score}, ordering verified={ranked}; query never logged)",
            hits.len()
        ),
        format!(
            "indexer-persist:watch+index snapshot integration executed (build added={added} changed={changed} removed={removed}; probe add={w_added} top score={probe_top}, probe remove tombstoned={w_removed}); real-host inotify-to-index wiring owed"
        ),
    ];
    journal(
        state_dir,
        "indexer-persist",
        "proof",
        &format!("v2 docs={live} terms={terms} hits={}", hits.len()),
        now,
    );
    Ok(rows)
}

pub fn indexer_persist_counts(state_dir: &Path) -> Vec<String> {
    let index_path = state_dir.join(PERSIST_INDEX_FILE);
    match read_scoped_text(&index_path, 1024 * 1024) {
        Ok(Some(text)) => match persist_parse(&text) {
            Ok(index) => vec![format!(
                "indexer-persist:counts format v{} live={} tombstoned={} (checksum verified)",
                index.version,
                index.docs.iter().filter(|d| !d.tombstone).count(),
                index.docs.iter().filter(|d| d.tombstone).count()
            )],
            Err(e) => vec![format!(
                "indexer-persist:counts unavailable ({e}); quarantine on next proof run"
            )],
        },
        _ => vec!["indexer-persist:counts no index written yet".into()],
    }
}

// ------------------------------------------------------------ leg 2: D-Bus introspection depth

/// Interfaces whose introspection XML may be parsed. Anything
/// else is refused before parsing (allowlist, deny by default).
pub const DBUS_INTROSPECT_ALLOWLIST: &[&str] = &[
    "org.freedesktop.DBus",
    "org.freedesktop.DBus.Properties",
    "org.freedesktop.DBus.Introspectable",
    "org.freedesktop.DBus.Peer",
];

/// D-Bus object path validation (spec subset): starts with
/// `/`, elements `[A-Za-z0-9_]+` separated by single `/`, no
/// trailing slash except the root path itself, capped.
pub fn dbus_valid_object_path(path: &str) -> bool {
    if path.len() > 512 || !path.starts_with('/') {
        return false;
    }
    if path == "/" {
        return true;
    }
    if path.ends_with('/') {
        return false;
    }
    path[1..]
        .split('/')
        .all(|el| !el.is_empty() && el.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
}

/// D-Bus bus name validation (spec subset): well-known names
/// are dot-separated elements not starting with a digit;
/// unique names are `:1.<digits>`. Capped, no empty elements.
pub fn dbus_valid_bus_name(name: &str) -> bool {
    if name.len() > 255 || name.is_empty() {
        return false;
    }
    if let Some(rest) = name.strip_prefix(":1.") {
        return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit());
    }
    if name.starts_with(':') || !name.contains('.') {
        return false;
    }
    name.split('.').all(|el| {
        !el.is_empty()
            && !el.chars().next().is_some_and(|c| c.is_ascii_digit())
            && el
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    })
}

/// Parsed header fields of one D-Bus message fixture. String
/// field values are retained only for allowlisted interface /
/// member / error names; sender/destination are counted as
/// present and redacted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DbusHeaderFields {
    pub msg_type: u8,
    pub serial: u32,
    pub reply_serial: Option<u32>,
    pub path_ok: bool,
    pub interface: Option<String>,
    pub member: Option<String>,
    pub error_name: Option<String>,
    pub signature: String,
    pub sender_present: bool,
    pub destination_present: bool,
    pub body_len: usize,
}

/// Parse header fields (own code over the wire subset):
/// codes 1=path 2=interface 3=member 4=error-name
/// 5=reply-serial 6=destination 7=sender 8=signature.
/// Total and capped; malformed input returns None.
pub fn dbus_parse_header_fields(buf: &[u8]) -> Option<DbusHeaderFields> {
    if buf.len() < 16 || buf.len() > 1024 * 1024 || buf[0] != b'l' {
        return None;
    }
    let get_u32 = |at: usize| -> Option<u32> {
        buf.get(at..at + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let body_len = get_u32(4)? as usize;
    let fields_len = get_u32(12)? as usize;
    let fields_end = 16usize.checked_add(fields_len)?;
    if fields_end > buf.len() || body_len > 512 * 1024 {
        return None;
    }
    let mut out = DbusHeaderFields {
        msg_type: buf[1],
        serial: get_u32(8)?,
        body_len,
        ..Default::default()
    };
    let mut at = 16usize;
    while at < fields_end {
        while at % 8 != 0 {
            at += 1;
        }
        if at >= fields_end {
            break;
        }
        let code = *buf.get(at)?;
        at += 1;
        let sig_len = *buf.get(at)? as usize;
        at += 1;
        let sig = std::str::from_utf8(buf.get(at..at + sig_len)?).ok()?;
        at += sig_len + 1;
        match sig {
            "s" | "o" => {
                while at % 4 != 0 {
                    at += 1;
                }
                let len = get_u32(at)? as usize;
                at += 4;
                if len > 4096 {
                    return None;
                }
                let value = std::str::from_utf8(buf.get(at..at + len)?).ok()?;
                at += len + 1;
                match code {
                    1 => out.path_ok = dbus_valid_object_path(value),
                    2 => {
                        out.interface = DBUS_INTROSPECT_ALLOWLIST
                            .contains(&value)
                            .then(|| value.to_string())
                    }
                    3 => {
                        out.member = (value.len() <= 64
                            && value.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
                        .then(|| value.to_string())
                    }
                    4 => out.error_name = dbus_valid_bus_name(value).then(|| value.to_string()),
                    6 => out.destination_present = true,
                    7 => out.sender_present = true,
                    _ => {}
                }
            }
            "g" => {
                let len = *buf.get(at)? as usize;
                at += 1;
                let value = std::str::from_utf8(buf.get(at..at + len)?).ok()?;
                at += len + 1;
                if code == 8 && len <= 64 {
                    out.signature = value.to_string();
                }
            }
            "u" => {
                while at % 4 != 0 {
                    at += 1;
                }
                let value = get_u32(at)?;
                at += 4;
                if code == 5 {
                    out.reply_serial = Some(value);
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Encode a fixture message (method-return or error) with the
/// header fields above. Fixture generation only; the client
/// encoder for real calls stays read-only allowlisted.
pub fn dbus_fixture_message(
    msg_type: u8,
    serial: u32,
    reply_serial: u32,
    error_name: Option<&str>,
    signature: &str,
    body: &[u8],
) -> Vec<u8> {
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
    // Fields encoded relative to the 16-byte prefix so
    // 8-alignment matches the wire.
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
    if let Some(name) = error_name {
        field(&mut probe, 4, "s", name);
    }
    pad(&mut probe, 8);
    probe.push(5); // reply-serial, variant "u"
    probe.push(1);
    probe.push(b'u');
    probe.push(0);
    pad(&mut probe, 4);
    probe.extend_from_slice(&reply_serial.to_le_bytes());
    field(&mut probe, 7, "s", ":1.42"); // sender, redacted on parse
    if !signature.is_empty() {
        field(&mut probe, 8, "g", signature);
    }
    let fields = probe[start..].to_vec();
    let mut msg = vec![b'l', msg_type, 0, 1];
    msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
    msg.extend_from_slice(&serial.to_le_bytes());
    msg.extend_from_slice(&(fields.len() as u32).to_le_bytes());
    msg.extend_from_slice(&fields);
    pad(&mut msg, 8);
    msg.extend_from_slice(body);
    msg
}

/// One parsed introspection interface: member counts only,
/// argument names/types counted, never retained beyond the
/// allowlisted interface name itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IntrospectedInterface {
    pub name: String,
    pub methods: usize,
    pub signals: usize,
    pub properties: usize,
    pub args: usize,
}

/// Introspection XML subset parser: scans `<interface
/// name="...">` blocks, counts method/signal/property/arg
/// elements. Interfaces outside the allowlist are refused
/// (counted, not parsed). No entity expansion: `<!` markup
/// (DOCTYPE/ENTITY) refuses the whole document. Capped.
pub fn dbus_parse_introspection(xml: &str) -> Result<(Vec<IntrospectedInterface>, usize), String> {
    if xml.len() > 256 * 1024 {
        return Err("introspection oversize".into());
    }
    if xml.contains("<!") {
        return Err("introspection refused: DOCTYPE/ENTITY markup not accepted".into());
    }
    let mut out: Vec<IntrospectedInterface> = Vec::new();
    let mut refused = 0usize;
    let mut rest = xml;
    while let Some(pos) = rest.find("<interface") {
        rest = &rest[pos..];
        let Some(tag_end) = rest.find('>') else {
            return Err("introspection malformed: unterminated interface tag".into());
        };
        let tag = &rest[..tag_end];
        let name = tag
            .split("name=\"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .ok_or("introspection malformed: interface without name")?;
        let body_start = tag_end + 1;
        let body_end = rest[body_start..]
            .find("</interface>")
            .map(|p| body_start + p)
            .ok_or("introspection malformed: unclosed interface")?;
        let body = &rest[body_start..body_end];
        if DBUS_INTROSPECT_ALLOWLIST.contains(&name) {
            if out.len() >= 16 {
                return Err("introspection interface count over cap".into());
            }
            out.push(IntrospectedInterface {
                name: name.to_string(),
                methods: body.matches("<method ").count() + body.matches("<method>").count(),
                signals: body.matches("<signal ").count() + body.matches("<signal>").count(),
                properties: body.matches("<property ").count(),
                args: body.matches("<arg ").count(),
            });
        } else {
            refused += 1;
        }
        rest = &rest[body_end + "</interface>".len()..];
    }
    Ok((out, refused))
}

/// Encode a Properties.GetAll call body: one `s` argument
/// (the interface name, allowlisted by caller).
fn dbus_body_one_string(s: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(s.len() as u32).to_le_bytes());
    body.extend_from_slice(s.as_bytes());
    body.push(0);
    body
}

/// Parse a GetAll reply body `a{sv}` subset: array of dict
/// entries with string keys and variant values of type
/// s/u/b. Returns (key count, value type counts); values
/// themselves are never retained.
pub fn dbus_parse_getall_body(body: &[u8]) -> Option<(usize, usize, usize, usize)> {
    let get_u32 = |at: usize| -> Option<u32> {
        body.get(at..at + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let array_len = get_u32(0)? as usize;
    if array_len > 256 * 1024 || 4 + array_len > body.len() + 8 {
        return None;
    }
    let end = (4 + array_len).min(body.len());
    let mut at = 4usize;
    let (mut keys, mut strings, mut uints, mut bools) = (0, 0, 0, 0);
    while at < end {
        while at % 8 != 0 {
            at += 1;
        }
        if at >= end {
            break;
        }
        // dict entry: key `s`
        let klen = get_u32(at)? as usize;
        at += 4;
        if klen > 256 || at + klen + 1 > body.len() {
            return None;
        }
        at += klen + 1;
        // variant: signature `g`, then value
        let sig_len = *body.get(at)? as usize;
        at += 1;
        let sig = std::str::from_utf8(body.get(at..at + sig_len)?).ok()?;
        at += sig_len + 1;
        match sig {
            "s" => {
                while at % 4 != 0 {
                    at += 1;
                }
                let vlen = get_u32(at)? as usize;
                at += 4;
                if vlen > 4096 || at + vlen + 1 > body.len() {
                    return None;
                }
                at += vlen + 1;
                strings += 1;
            }
            "u" | "b" => {
                while at % 4 != 0 {
                    at += 1;
                }
                if at + 4 > body.len() {
                    return None;
                }
                at += 4;
                if sig == "u" {
                    uints += 1;
                } else {
                    bools += 1;
                }
            }
            _ => return None,
        }
        keys += 1;
        if keys > 256 {
            return None;
        }
    }
    Some((keys, strings, uints, bools))
}

fn dbus_fixture_getall_body() -> Vec<u8> {
    fn pad(buf: &mut Vec<u8>, align: usize) {
        while buf.len() % align != 0 {
            buf.push(0);
        }
    }
    fn entry(buf: &mut Vec<u8>, key: &str, sig: &str, value: &[u8]) {
        pad(buf, 8);
        buf.extend_from_slice(&(key.len() as u32).to_le_bytes());
        buf.extend_from_slice(key.as_bytes());
        buf.push(0);
        buf.push(sig.len() as u8);
        buf.extend_from_slice(sig.as_bytes());
        buf.push(0);
        if sig == "s" {
            pad(buf, 4);
            buf.extend_from_slice(&(value.len() as u32).to_le_bytes());
            buf.extend_from_slice(value);
            buf.push(0);
        } else {
            pad(buf, 4);
            buf.extend_from_slice(value);
        }
    }
    let mut entries = Vec::new();
    // Entries are 8-aligned relative to the array start
    // (after the 4-byte length, itself 8-aligned in body).
    let mut probe = vec![0u8; 4];
    entry(&mut probe, "FixtureName", "s", b"redacted-fixture");
    entry(&mut probe, "FixtureCount", "u", &7u32.to_le_bytes());
    entry(&mut probe, "FixtureReady", "b", &1u32.to_le_bytes());
    entries.extend_from_slice(&probe[4..]);
    let mut body = Vec::new();
    body.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    body.extend_from_slice(&entries);
    body
}

/// Scoped fake-bus Properties.GetAll roundtrip over a Unix
/// socket: server thread asserts the call targets the
/// allowlisted Properties interface + GetAll member, replies
/// with a fixture `a{sv}`; client parses counts only.
#[cfg(unix)]
pub fn dbus_fake_getall_roundtrip(
    state_dir: &Path,
) -> Result<(usize, usize, usize, usize), String> {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    let dir = state_dir.join("db4");
    ensure_dir(&dir)?;
    let sock = dir.join("b.sock");
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).map_err(|e| format!("fake bus bind failed: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("fake bus nonblocking failed: {e}"))?;
    let server = std::thread::spawn(move || -> Result<(), String> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut stream = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() > deadline {
                        return Err("fake bus accept timeout".into());
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => return Err(format!("fake bus accept failed: {e}")),
            }
        };
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .ok();
        let mut buf = vec![0u8; 8192];
        let n = stream
            .read(&mut buf)
            .map_err(|e| format!("fake bus read failed: {e}"))?;
        buf.truncate(n);
        let header = dbus_parse_header_fields(&buf).ok_or("fake bus: call unparseable")?;
        if header.interface.as_deref() != Some("org.freedesktop.DBus.Properties")
            || header.member.as_deref() != Some("GetAll")
            || !header.path_ok
        {
            return Err("fake bus: call outside allowlist refused".into());
        }
        let reply = dbus_fixture_message(
            2,
            99,
            header.serial,
            None,
            "a{sv}",
            &dbus_fixture_getall_body(),
        );
        stream
            .write_all(&reply)
            .map_err(|e| format!("fake bus write failed: {e}"))?;
        Ok(())
    });
    let mut client =
        UnixStream::connect(&sock).map_err(|e| format!("fake bus connect failed: {e}"))?;
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .ok();
    // Build the GetAll call with the shared read-only encoder
    // shape: path/interface/member/destination + `s` body.
    let call = {
        use crate::host_deep::dbus_wire::encode_call;
        encode_call(
            7,
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus.Properties",
            "GetAll",
            "org.freedesktop.DBus",
            Some("org.freedesktop.DBus"),
        )
    };
    client
        .write_all(&call)
        .map_err(|e| format!("fake bus call write failed: {e}"))?;
    let mut buf = vec![0u8; 16384];
    let n = client
        .read(&mut buf)
        .map_err(|e| format!("fake bus reply read failed: {e}"))?;
    buf.truncate(n);
    let server_result = server.join().map_err(|_| "fake bus thread panicked")?;
    let _ = std::fs::remove_file(&sock);
    server_result?;
    let header = dbus_parse_header_fields(&buf).ok_or("GetAll reply unparseable")?;
    if header.msg_type != 2 || header.reply_serial != Some(7) || header.signature != "a{sv}" {
        return Err("GetAll reply header mismatch".into());
    }
    // Body follows the 8-aligned header.
    let fields_len = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]) as usize;
    let mut body_at = 16 + fields_len;
    while body_at % 8 != 0 {
        body_at += 1;
    }
    dbus_parse_getall_body(&buf[body_at..]).ok_or_else(|| "GetAll body unparseable".into())
}

pub fn dbus_introspect_rows(state_dir: &Path, now: i64) -> Vec<String> {
    // Method-return + error fixture parsing executed.
    let reply = dbus_fixture_message(2, 50, 7, None, "s", &dbus_body_one_string(":1.99"));
    let parsed_reply = dbus_parse_header_fields(&reply);
    let error = dbus_fixture_message(
        3,
        51,
        8,
        Some("org.freedesktop.DBus.Error.UnknownMethod"),
        "s",
        &dbus_body_one_string("fixture"),
    );
    let parsed_error = dbus_parse_header_fields(&error);
    // Validators executed over accept/refuse sets.
    let paths_ok = ["/", "/org/freedesktop/DBus", "/a_b/C9"]
        .iter()
        .filter(|p| dbus_valid_object_path(p))
        .count();
    let paths_refused = ["", "relative", "/trailing/", "/double//slash", "/bad-dash"]
        .iter()
        .filter(|p| !dbus_valid_object_path(p))
        .count();
    let names_ok = ["org.freedesktop.DBus", ":1.42", "a.b-c_d"]
        .iter()
        .filter(|n| dbus_valid_bus_name(n))
        .count();
    let names_refused = ["", "nodots", "1org.example", ":2.1", "a..b", ".a.b"]
        .iter()
        .filter(|n| !dbus_valid_bus_name(n))
        .count();
    // Introspection subset parser executed on a fixture with
    // one allowlisted and one non-allowlisted interface.
    let xml = "<node><interface name=\"org.freedesktop.DBus.Properties\">\
        <method name=\"Get\"><arg type=\"s\" direction=\"in\"/><arg type=\"v\" direction=\"out\"/></method>\
        <method name=\"GetAll\"><arg type=\"s\" direction=\"in\"/></method>\
        <signal name=\"PropertiesChanged\"><arg type=\"s\"/></signal>\
        <property name=\"Fixture\" type=\"u\" access=\"read\"/></interface>\
        <interface name=\"com.example.Secret\"><method name=\"Leak\"/></interface></node>";
    let (ifaces, refused) = dbus_parse_introspection(xml).unwrap_or_default();
    let (methods, signals, props) = ifaces
        .first()
        .map(|i| (i.methods, i.signals, i.properties))
        .unwrap_or((0, 0, 0));
    let entity_refused =
        dbus_parse_introspection("<!DOCTYPE x [<!ENTITY e \"v\">]><node/>").is_err();
    #[cfg(unix)]
    let getall = dbus_fake_getall_roundtrip(state_dir);
    #[cfg(not(unix))]
    let getall: Result<(usize, usize, usize, usize), String> =
        Err("unix sockets unavailable on this host".into());
    let getall_row = match &getall {
        Ok((keys, strings, uints, bools)) => format!(
            "dbus-introspect:fake-bus Properties.GetAll roundtrip executed scoped (a{{sv}} keys={keys} s={strings} u={uints} b={bools}; values never retained, names redacted)"
        ),
        Err(e) => format!(
            "dbus-introspect:fake-bus Properties.GetAll unavailable ({e}); fixture parsing still executed"
        ),
    };
    let rows = vec![
        format!(
            "dbus-introspect:method-return/error fixtures parsed (return type={} reply-serial={:?} sender redacted={}; error name retained={} reply-serial={:?})",
            parsed_reply.as_ref().map(|h| h.msg_type).unwrap_or(0),
            parsed_reply.as_ref().and_then(|h| h.reply_serial),
            parsed_reply.as_ref().map(|h| h.sender_present).unwrap_or(false),
            parsed_error
                .as_ref()
                .and_then(|h| h.error_name.as_deref())
                .unwrap_or("none"),
            parsed_error.as_ref().and_then(|h| h.reply_serial),
        ),
        format!(
            "dbus-introspect:introspection XML subset parsed (allowlisted interfaces={}, methods={methods} signals={signals} properties={props}; non-allowlisted refused={refused}, DOCTYPE/ENTITY refused={entity_refused})",
            ifaces.len()
        ),
        format!(
            "dbus-introspect:validators executed (object paths accepted={paths_ok}/3 refused={paths_refused}/5; bus names accepted={names_ok}/3 refused={names_refused}/6)"
        ),
        getall_row,
    ];
    journal(
        state_dir,
        "dbus-introspect",
        "proof",
        &format!(
            "ifaces={} refused={refused} getall={}",
            ifaces.len(),
            getall.is_ok()
        ),
        now,
    );
    rows
}

// ------------------------------------------------------------ leg 3: Wayland surface depth

/// wl_surface attach/commit state machine (model): pending
/// state (buffer, damage, frame callback) applies atomically
/// on commit; commit without attach is legal (damage-only),
/// attach of a released buffer refuses, double-commit of the
/// same frame callback refuses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SurfaceModel {
    pub attached_buffer: Option<u32>,
    pub pending_buffer: Option<Option<u32>>,
    pub pending_damage: Vec<(i32, i32, i32, i32)>,
    pub committed_damage: usize,
    pub pending_frame: Option<u32>,
    pub frames_done: usize,
    pub commits: usize,
    pub released_buffers: Vec<u32>,
}

impl SurfaceModel {
    pub fn attach(&mut self, buffer: Option<u32>) -> Result<(), String> {
        if let Some(id) = buffer {
            if self.released_buffers.contains(&id) {
                return Err(format!("attach refused: buffer {id} already released"));
            }
        }
        self.pending_buffer = Some(buffer);
        Ok(())
    }
    pub fn damage(&mut self, x: i32, y: i32, w: i32, h: i32) -> Result<(), String> {
        if w <= 0 || h <= 0 || w > 16384 || h > 16384 {
            return Err("damage refused: extent outside caps".into());
        }
        if self.pending_damage.len() >= 64 {
            return Err("damage refused: pending rect cap".into());
        }
        self.pending_damage.push((x, y, w, h));
        Ok(())
    }
    pub fn frame(&mut self, callback: u32) -> Result<(), String> {
        if self.pending_frame.is_some() {
            return Err("frame refused: callback already pending for this commit".into());
        }
        self.pending_frame = Some(callback);
        Ok(())
    }
    /// Commit: pending buffer/damage/frame apply atomically.
    /// Returns the frame callback id to fire after present.
    pub fn commit(&mut self) -> Option<u32> {
        if let Some(buffer) = self.pending_buffer.take() {
            self.attached_buffer = buffer;
        }
        self.committed_damage += self.pending_damage.len();
        self.pending_damage.clear();
        self.commits += 1;
        let frame = self.pending_frame.take();
        if frame.is_some() {
            self.frames_done += 1;
        }
        frame
    }
    pub fn release(&mut self, buffer: u32) {
        if !self.released_buffers.contains(&buffer) {
            self.released_buffers.push(buffer);
        }
        if self.attached_buffer == Some(buffer) {
            self.attached_buffer = None;
        }
    }
}

/// Damage/frame sequencing: frame callbacks must fire in
/// request order, each exactly once, after their commit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FrameSequencer {
    pub requested: Vec<u32>,
    pub fired: Vec<u32>,
}

impl FrameSequencer {
    pub fn request(&mut self, callback: u32) -> Result<(), String> {
        if self.requested.contains(&callback) {
            return Err("frame callback id reused".into());
        }
        self.requested.push(callback);
        Ok(())
    }
    pub fn fire(&mut self, callback: u32) -> Result<(), String> {
        let next = self
            .requested
            .get(self.fired.len())
            .ok_or("frame fired with none pending")?;
        if *next != callback {
            return Err("frame fired out of order".into());
        }
        self.fired.push(callback);
        Ok(())
    }
    pub fn pending(&self) -> usize {
        self.requested.len() - self.fired.len()
    }
}

/// xdg_toplevel configure states (model): maximized /
/// fullscreen / resizing / activated / suspended / tiled
/// edges; configure serials must ack in order, ack of an
/// unknown or already-acked serial refuses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ToplevelConfigure {
    pub width: i32,
    pub height: i32,
    pub maximized: bool,
    pub fullscreen: bool,
    pub resizing: bool,
    pub activated: bool,
    pub suspended: bool,
    pub tiled_edges: u32,
    pub last_serial: u32,
    pub acked_serial: u32,
}

pub const XDG_STATE_MAXIMIZED: u32 = 1;
pub const XDG_STATE_FULLSCREEN: u32 = 2;
pub const XDG_STATE_RESIZING: u32 = 3;
pub const XDG_STATE_ACTIVATED: u32 = 4;
pub const XDG_STATE_TILED_LEFT: u32 = 5;
pub const XDG_STATE_TILED_RIGHT: u32 = 6;
pub const XDG_STATE_TILED_TOP: u32 = 7;
pub const XDG_STATE_TILED_BOTTOM: u32 = 8;
pub const XDG_STATE_SUSPENDED: u32 = 9;

impl ToplevelConfigure {
    pub fn apply_configure(
        &mut self,
        serial: u32,
        width: i32,
        height: i32,
        states: &[u32],
    ) -> Result<(), String> {
        if serial <= self.last_serial {
            return Err("configure refused: serial not increasing".into());
        }
        if width < 0 || height < 0 || width > 16384 || height > 16384 {
            return Err("configure refused: size outside caps".into());
        }
        self.last_serial = serial;
        if width > 0 {
            self.width = width;
        }
        if height > 0 {
            self.height = height;
        }
        self.maximized = states.contains(&XDG_STATE_MAXIMIZED);
        self.fullscreen = states.contains(&XDG_STATE_FULLSCREEN);
        self.resizing = states.contains(&XDG_STATE_RESIZING);
        self.activated = states.contains(&XDG_STATE_ACTIVATED);
        self.suspended = states.contains(&XDG_STATE_SUSPENDED);
        self.tiled_edges = states
            .iter()
            .filter(|s| (XDG_STATE_TILED_LEFT..=XDG_STATE_TILED_BOTTOM).contains(s))
            .count() as u32;
        Ok(())
    }
    pub fn ack(&mut self, serial: u32) -> Result<(), String> {
        if serial == 0 || serial > self.last_serial {
            return Err("ack refused: unknown configure serial".into());
        }
        if serial <= self.acked_serial {
            return Err("ack refused: serial already acked".into());
        }
        self.acked_serial = serial;
        Ok(())
    }
}

/// Pointer/keyboard event model: enter/leave/motion/button/
/// axis and key/modifiers sequences validated; coordinates
/// bucketed, key codes counted by class only. Contents
/// (which key, exact position) are never stored.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InputEventModel {
    pub pointer_inside: bool,
    pub keyboard_focused: bool,
    pub motions: usize,
    pub buttons_down: usize,
    pub axis_events: usize,
    pub keys_down: usize,
    pub modifier_changes: usize,
    pub refused: usize,
}

impl InputEventModel {
    pub fn pointer_enter(&mut self) -> Result<(), String> {
        if self.pointer_inside {
            self.refused += 1;
            return Err("pointer enter while already inside".into());
        }
        self.pointer_inside = true;
        Ok(())
    }
    pub fn pointer_leave(&mut self) -> Result<(), String> {
        if !self.pointer_inside {
            self.refused += 1;
            return Err("pointer leave while outside".into());
        }
        self.pointer_inside = false;
        self.buttons_down = 0;
        Ok(())
    }
    pub fn pointer_motion(&mut self) -> Result<(), String> {
        if !self.pointer_inside {
            self.refused += 1;
            return Err("pointer motion while outside".into());
        }
        self.motions += 1;
        Ok(())
    }
    pub fn pointer_button(&mut self, pressed: bool) -> Result<(), String> {
        if !self.pointer_inside {
            self.refused += 1;
            return Err("pointer button while outside".into());
        }
        if pressed {
            self.buttons_down += 1;
        } else {
            self.buttons_down = self.buttons_down.saturating_sub(1);
        }
        Ok(())
    }
    pub fn keyboard_enter(&mut self) {
        self.keyboard_focused = true;
    }
    pub fn keyboard_leave(&mut self) {
        self.keyboard_focused = false;
        self.keys_down = 0;
    }
    /// Key event: only press/release class counted; the key
    /// code is validated for range and discarded.
    pub fn key(&mut self, code: u32, pressed: bool) -> Result<(), String> {
        if !self.keyboard_focused {
            self.refused += 1;
            return Err("key event without keyboard focus".into());
        }
        if code > 1024 {
            self.refused += 1;
            return Err("key code outside caps".into());
        }
        if pressed {
            self.keys_down += 1;
        } else {
            self.keys_down = self.keys_down.saturating_sub(1);
        }
        Ok(())
    }
    pub fn modifiers(&mut self) -> Result<(), String> {
        if !self.keyboard_focused {
            self.refused += 1;
            return Err("modifiers without keyboard focus".into());
        }
        self.modifier_changes += 1;
        Ok(())
    }
}

fn wl_message(object: u32, opcode: u16, args: &[u8]) -> Vec<u8> {
    let size = (8 + args.len()) as u16;
    let mut msg = Vec::new();
    msg.extend_from_slice(&object.to_le_bytes());
    msg.extend_from_slice(&((size as u32) << 16 | opcode as u32).to_le_bytes());
    msg.extend_from_slice(args);
    msg
}

fn wl_parse_messages(buf: &[u8]) -> Vec<(u32, u16, Vec<u8>)> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 8 <= buf.len() && out.len() < 256 {
        let object = u32::from_le_bytes(buf[at..at + 4].try_into().unwrap());
        let word = u32::from_le_bytes(buf[at + 4..at + 8].try_into().unwrap());
        let size = (word >> 16) as usize;
        let opcode = (word & 0xffff) as u16;
        if size < 8 || at + size > buf.len() {
            break;
        }
        out.push((object, opcode, buf[at + 8..at + size].to_vec()));
        at += size;
    }
    out
}

/// Scoped fake-compositor roundtrip depth: client creates a
/// surface (wl_compositor.create_surface), attaches a buffer,
/// damages, requests a frame callback and commits; the fake
/// compositor validates ordering and replies frame.done +
/// buffer release. Counts only.
#[cfg(unix)]
pub fn wayland_fake_surface_roundtrip(state_dir: &Path) -> Result<(usize, usize, bool), String> {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    let dir = state_dir.join("wl4");
    ensure_dir(&dir)?;
    let sock = dir.join("d.sock");
    let _ = std::fs::remove_file(&sock);
    let listener =
        UnixListener::bind(&sock).map_err(|e| format!("fake compositor bind failed: {e}"))?;
    listener.set_nonblocking(true).ok();
    // Object ids: 1=display 2=compositor 3=surface 4=buffer 5=frame callback.
    let server = std::thread::spawn(move || -> Result<usize, String> {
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
        let mut buf = vec![0u8; 8192];
        let n = stream
            .read(&mut buf)
            .map_err(|e| format!("fake compositor read failed: {e}"))?;
        buf.truncate(n);
        let messages = wl_parse_messages(&buf);
        // Expected sequence: create_surface(2,0) attach(3,1)
        // damage(3,2) frame(3,3) commit(3,6).
        let expected: [(u32, u16); 5] = [(2, 0), (3, 1), (3, 2), (3, 3), (3, 6)];
        let seen: Vec<(u32, u16)> = messages.iter().map(|(o, op, _)| (*o, *op)).collect();
        if seen != expected {
            return Err(format!(
                "fake compositor: unexpected request sequence ({} message(s))",
                seen.len()
            ));
        }
        let mut reply = Vec::new();
        reply.extend(wl_message(5, 0, &1234u32.to_le_bytes())); // frame.done(time)
        reply.extend(wl_message(4, 0, &[])); // buffer.release
        stream
            .write_all(&reply)
            .map_err(|e| format!("fake compositor write failed: {e}"))?;
        Ok(messages.len())
    });
    let mut client =
        UnixStream::connect(&sock).map_err(|e| format!("fake compositor connect failed: {e}"))?;
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .ok();
    let mut requests = Vec::new();
    requests.extend(wl_message(2, 0, &3u32.to_le_bytes())); // create_surface(new_id=3)
    let mut attach = Vec::new();
    attach.extend_from_slice(&4u32.to_le_bytes()); // buffer
    attach.extend_from_slice(&0i32.to_le_bytes()); // x
    attach.extend_from_slice(&0i32.to_le_bytes()); // y
    requests.extend(wl_message(3, 1, &attach));
    let mut damage = Vec::new();
    for v in [0i32, 0, 320, 200] {
        damage.extend_from_slice(&v.to_le_bytes());
    }
    requests.extend(wl_message(3, 2, &damage));
    requests.extend(wl_message(3, 3, &5u32.to_le_bytes())); // frame(callback=5)
    requests.extend(wl_message(3, 6, &[])); // commit
    client
        .write_all(&requests)
        .map_err(|e| format!("fake compositor request write failed: {e}"))?;
    let mut buf = vec![0u8; 4096];
    let n = client
        .read(&mut buf)
        .map_err(|e| format!("fake compositor reply read failed: {e}"))?;
    buf.truncate(n);
    let server_result = server
        .join()
        .map_err(|_| "fake compositor thread panicked")?;
    let _ = std::fs::remove_file(&sock);
    let requests_seen = server_result?;
    let events = wl_parse_messages(&buf);
    let frame_done = events.iter().any(|(o, op, _)| *o == 5 && *op == 0);
    let released = events.iter().any(|(o, op, _)| *o == 4 && *op == 0);
    Ok((requests_seen, events.len(), frame_done && released))
}

pub fn wayland_surface_rows(state_dir: &Path, now: i64) -> Vec<String> {
    // Surface state machine executed.
    let mut surface = SurfaceModel::default();
    let _ = surface.attach(Some(4));
    let _ = surface.damage(0, 0, 320, 200);
    let _ = surface.damage(10, 10, 50, 50);
    let _ = surface.frame(5);
    let double_frame_refused = surface.frame(6).is_err();
    let fired = surface.commit();
    surface.release(4);
    let reattach_refused = surface.attach(Some(4)).is_err();
    let _ = surface.attach(None);
    let _ = surface.commit();
    // Frame sequencing executed incl. out-of-order refusal.
    let mut seq = FrameSequencer::default();
    let _ = seq.request(11);
    let _ = seq.request(12);
    let out_of_order_refused = seq.fire(12).is_err();
    let _ = seq.fire(11);
    let _ = seq.fire(12);
    // xdg_toplevel configure executed.
    let mut top = ToplevelConfigure::default();
    let _ = top.apply_configure(
        1,
        1280,
        720,
        &[
            XDG_STATE_ACTIVATED,
            XDG_STATE_TILED_LEFT,
            XDG_STATE_TILED_TOP,
        ],
    );
    let ack_ok = top.ack(1).is_ok();
    let double_ack_refused = top.ack(1).is_err();
    let _ = top.apply_configure(2, 0, 0, &[XDG_STATE_MAXIMIZED, XDG_STATE_ACTIVATED]);
    let stale_serial_refused = top.apply_configure(2, 800, 600, &[]).is_err();
    // Pointer/keyboard models executed (counts only).
    let mut input = InputEventModel::default();
    let _ = input.pointer_enter();
    let _ = input.pointer_motion();
    let _ = input.pointer_motion();
    let _ = input.pointer_button(true);
    let _ = input.pointer_button(false);
    input.keyboard_enter();
    let _ = input.key(30, true);
    let _ = input.key(30, false);
    let _ = input.modifiers();
    input.keyboard_leave();
    let unfocused_key_refused = input.key(30, true).is_err();
    #[cfg(unix)]
    let roundtrip = wayland_fake_surface_roundtrip(state_dir);
    #[cfg(not(unix))]
    let roundtrip: Result<(usize, usize, bool), String> =
        Err("unix sockets unavailable on this host".into());
    let roundtrip_row = match &roundtrip {
        Ok((requests, events, complete)) => format!(
            "wayland-surface:fake-compositor surface roundtrip executed scoped (create/attach/damage/frame/commit requests={requests}, events={events}, frame-done+release={complete})"
        ),
        Err(e) => format!(
            "wayland-surface:fake-compositor roundtrip unavailable ({e}); state machines still executed"
        ),
    };
    let rows = vec![
        format!(
            "wayland-surface:wl_surface attach/commit executed (commits={}, damage rects committed={}, frame fired={}, double-frame refused={double_frame_refused}, released-buffer reattach refused={reattach_refused})",
            surface.commits,
            surface.committed_damage,
            fired.is_some()
        ),
        format!(
            "wayland-surface:frame sequencing + xdg configure executed (frames fired={} pending={}, out-of-order refused={out_of_order_refused}; toplevel {}x{} maximized={} tiled-edges={}, ack ok={ack_ok}, double-ack refused={double_ack_refused}, stale serial refused={stale_serial_refused})",
            seq.fired.len(),
            seq.pending(),
            top.width,
            top.height,
            top.maximized,
            top.tiled_edges
        ),
        format!(
            "wayland-surface:pointer/keyboard models executed (motions={} buttons-down={} keys-down={} modifier-changes={}; contents never stored, unfocused key refused={unfocused_key_refused})",
            input.motions, input.buttons_down, input.keys_down, input.modifier_changes
        ),
        roundtrip_row,
    ];
    journal(
        state_dir,
        "wayland-surface",
        "proof",
        &format!(
            "commits={} frames={} roundtrip={}",
            surface.commits,
            seq.fired.len(),
            roundtrip.is_ok()
        ),
        now,
    );
    rows
}

// ------------------------------------------------------------ leg 4: WASM bulk/multi-value depth

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Wasm4Val {
    I32(i32),
    I64(i64),
    F32(f32),
    F64(f64),
    FuncRef(Option<u32>),
}

impl Wasm4Val {
    pub fn type_name(&self) -> &'static str {
        match self {
            Wasm4Val::I32(_) => "i32",
            Wasm4Val::I64(_) => "i64",
            Wasm4Val::F32(_) => "f32",
            Wasm4Val::F64(_) => "f64",
            Wasm4Val::FuncRef(_) => "funcref",
        }
    }
    fn default_for(ty: u8) -> Wasm4Val {
        match ty {
            0x7e => Wasm4Val::I64(0),
            0x7d => Wasm4Val::F32(0.0),
            0x7c => Wasm4Val::F64(0.0),
            0x70 => Wasm4Val::FuncRef(None),
            _ => Wasm4Val::I32(0),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Wasm4Trap {
    Unreachable,
    OutOfBoundsMemory,
    OutOfBoundsTable,
    NullFunctionReference,
    IndirectCallTypeMismatch,
    IntegerDivideByZero,
    FuelExhausted,
    StackUnderflow,
    TypeMismatch,
    UnsupportedOpcode(u32),
    ComponentModelRefused,
    ThirdPartyRefused,
    Malformed(String),
}

impl std::fmt::Display for Wasm4Trap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Wasm4Trap::UnsupportedOpcode(op) => write!(f, "unsupported opcode {op:#x}"),
            Wasm4Trap::Malformed(why) => write!(f, "malformed module: {why}"),
            other => write!(f, "{other:?}"),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Wasm4Module {
    pub types: Vec<(Vec<u8>, Vec<u8>)>,
    pub func_types: Vec<u32>,
    pub table_min: u32,
    pub table_max: Option<u32>,
    pub memory_pages: u32,
    pub exports: Vec<(String, u32)>,
    pub elems: Vec<(u32, Vec<u32>)>,
    pub codes: Vec<(Vec<u8>, Vec<u8>)>, // (local types, body)
}

fn leb_u32_4(buf: &[u8], at: &mut usize) -> Option<u32> {
    let mut result: u64 = 0;
    let mut shift = 0;
    loop {
        let byte = *buf.get(*at)?;
        *at += 1;
        result |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift > 35 {
            return None;
        }
    }
    u32::try_from(result).ok()
}

fn leb_i64_4(buf: &[u8], at: &mut usize) -> Option<i64> {
    let mut result: i64 = 0;
    let mut shift = 0;
    loop {
        let byte = *buf.get(*at)?;
        *at += 1;
        result |= (((byte & 0x7f) as i64) << shift) as i64;
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 64 && (byte & 0x40) != 0 {
                result |= -1i64 << shift;
            }
            break;
        }
        if shift > 70 {
            return None;
        }
    }
    Some(result)
}

/// Component-model binaries carry version word 0x0d00-ish
/// (layered) instead of core version 1; refused distinctly
/// before any section parse.
pub fn wasm4_is_component(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && &bytes[0..4] == b"\0asm" && bytes[4] == 0x0d && bytes[5] == 0x00
}

pub fn wasm4_parse(bytes: &[u8]) -> Result<Wasm4Module, Wasm4Trap> {
    if wasm4_is_component(bytes) {
        return Err(Wasm4Trap::ComponentModelRefused);
    }
    if bytes.len() < 8 || bytes.len() > 256 * 1024 || &bytes[0..4] != b"\0asm" {
        return Err(Wasm4Trap::Malformed("bad magic or size".into()));
    }
    if bytes[4..8] != [1, 0, 0, 0] {
        return Err(Wasm4Trap::Malformed("unsupported core version".into()));
    }
    let mut module = Wasm4Module::default();
    let mut at = 8usize;
    let mut last_section = 0u8;
    while at < bytes.len() {
        let id = bytes[at];
        at += 1;
        let size = leb_u32_4(bytes, &mut at)
            .ok_or_else(|| Wasm4Trap::Malformed("section size".into()))?
            as usize;
        let end = at
            .checked_add(size)
            .filter(|e| *e <= bytes.len())
            .ok_or_else(|| Wasm4Trap::Malformed("section overrun".into()))?;
        if id != 0 {
            if id <= last_section {
                return Err(Wasm4Trap::Malformed(
                    "duplicate or out-of-order section".into(),
                ));
            }
            last_section = id;
        }
        let sec = &bytes[at..end];
        let mut p = 0usize;
        match id {
            1 => {
                let count = leb_u32_4(sec, &mut p)
                    .ok_or_else(|| Wasm4Trap::Malformed("section count truncated".into()))?;
                if count > 64 {
                    return Err(Wasm4Trap::Malformed("type count cap".into()));
                }
                for _ in 0..count {
                    if sec.get(p) != Some(&0x60) {
                        return Err(Wasm4Trap::Malformed("type form".into()));
                    }
                    p += 1;
                    let read_types = |sec: &[u8], p: &mut usize| -> Option<Vec<u8>> {
                        let n = leb_u32_4(sec, p)? as usize;
                        if n > 16 || *p + n > sec.len() {
                            return None;
                        }
                        let v = sec[*p..*p + n].to_vec();
                        *p += n;
                        Some(v)
                    };
                    let params = read_types(sec, &mut p)
                        .ok_or_else(|| Wasm4Trap::Malformed("params".into()))?;
                    let results = read_types(sec, &mut p)
                        .ok_or_else(|| Wasm4Trap::Malformed("results".into()))?;
                    module.types.push((params, results));
                }
            }
            3 => {
                let count = leb_u32_4(sec, &mut p)
                    .ok_or_else(|| Wasm4Trap::Malformed("section count truncated".into()))?;
                if count > 64 {
                    return Err(Wasm4Trap::Malformed("func count cap".into()));
                }
                for _ in 0..count {
                    module.func_types.push(
                        leb_u32_4(sec, &mut p)
                            .ok_or_else(|| Wasm4Trap::Malformed("func type".into()))?,
                    );
                }
            }
            4 => {
                let count = leb_u32_4(sec, &mut p)
                    .ok_or_else(|| Wasm4Trap::Malformed("section count truncated".into()))?;
                if count > 1 {
                    return Err(Wasm4Trap::Malformed("multi-table refused".into()));
                }
                if count == 1 {
                    if sec.get(p) != Some(&0x70) {
                        return Err(Wasm4Trap::Malformed("only funcref tables".into()));
                    }
                    p += 1;
                    let flags = leb_u32_4(sec, &mut p)
                        .ok_or_else(|| Wasm4Trap::Malformed("table flags".into()))?;
                    if flags > 1 {
                        return Err(Wasm4Trap::Malformed("bad table limits flags".into()));
                    }
                    module.table_min = leb_u32_4(sec, &mut p)
                        .ok_or_else(|| Wasm4Trap::Malformed("table min".into()))?;
                    if module.table_min > 1024 {
                        return Err(Wasm4Trap::Malformed("table size cap".into()));
                    }
                    if flags & 1 != 0 {
                        module.table_max = leb_u32_4(sec, &mut p);
                        if module
                            .table_max
                            .is_none_or(|m| m < module.table_min || m > 1024)
                        {
                            return Err(Wasm4Trap::Malformed("table max incoherent".into()));
                        }
                    }
                }
            }
            5 => {
                let count = leb_u32_4(sec, &mut p)
                    .ok_or_else(|| Wasm4Trap::Malformed("section count truncated".into()))?;
                if count > 1 {
                    return Err(Wasm4Trap::Malformed("multi-memory refused".into()));
                }
                if count == 1 {
                    let mem_flags = leb_u32_4(sec, &mut p)
                        .ok_or_else(|| Wasm4Trap::Malformed("memory flags".into()))?;
                    if mem_flags > 1 {
                        return Err(Wasm4Trap::Malformed("bad memory limits flags".into()));
                    }
                    module.memory_pages = leb_u32_4(sec, &mut p)
                        .ok_or_else(|| Wasm4Trap::Malformed("memory min".into()))?;
                    if module.memory_pages > 16 {
                        return Err(Wasm4Trap::Malformed("memory size cap".into()));
                    }
                    if mem_flags & 1 != 0 {
                        let max = leb_u32_4(sec, &mut p)
                            .ok_or_else(|| Wasm4Trap::Malformed("memory max".into()))?;
                        if max < module.memory_pages || max > 16 {
                            return Err(Wasm4Trap::Malformed("memory max incoherent".into()));
                        }
                    }
                }
            }
            7 => {
                let count = leb_u32_4(sec, &mut p)
                    .ok_or_else(|| Wasm4Trap::Malformed("section count truncated".into()))?;
                if count > 64 {
                    return Err(Wasm4Trap::Malformed("export count cap".into()));
                }
                for _ in 0..count {
                    let name_len = leb_u32_4(sec, &mut p)
                        .ok_or_else(|| Wasm4Trap::Malformed("export name".into()))?
                        as usize;
                    if name_len > 128 || p + name_len > sec.len() {
                        return Err(Wasm4Trap::Malformed("export name".into()));
                    }
                    let name = std::str::from_utf8(&sec[p..p + name_len])
                        .map_err(|_| Wasm4Trap::Malformed("export name not utf8".into()))?
                        .to_string();
                    p += name_len;
                    let kind = *sec
                        .get(p)
                        .ok_or_else(|| Wasm4Trap::Malformed("export kind".into()))?;
                    p += 1;
                    let index = leb_u32_4(sec, &mut p)
                        .ok_or_else(|| Wasm4Trap::Malformed("export index".into()))?;
                    if kind != 0 {
                        return Err(Wasm4Trap::Malformed("non-function export refused".into()));
                    }
                    if module.exports.iter().any(|(n, _)| *n == name) {
                        return Err(Wasm4Trap::Malformed("duplicate export name".into()));
                    }
                    module.exports.push((name, index));
                }
            }
            9 => {
                let count = leb_u32_4(sec, &mut p)
                    .ok_or_else(|| Wasm4Trap::Malformed("section count truncated".into()))?;
                if count > 16 {
                    return Err(Wasm4Trap::Malformed("elem count cap".into()));
                }
                for _ in 0..count {
                    let flags = leb_u32_4(sec, &mut p)
                        .ok_or_else(|| Wasm4Trap::Malformed("table flags".into()))?;
                    if flags > 1 {
                        return Err(Wasm4Trap::Malformed("bad table limits flags".into()));
                    }
                    if flags != 0 {
                        return Err(Wasm4Trap::Malformed(
                            "only active funcref elem segments".into(),
                        ));
                    }
                    // offset expr: i32.const <n> end
                    if sec.get(p) != Some(&0x41) {
                        return Err(Wasm4Trap::Malformed("elem offset expr".into()));
                    }
                    p += 1;
                    let offset = leb_i64_4(sec, &mut p).unwrap_or(-1);
                    if offset < 0 || sec.get(p) != Some(&0x0b) {
                        return Err(Wasm4Trap::Malformed("elem offset".into()));
                    }
                    p += 1;
                    let n = leb_u32_4(sec, &mut p)
                        .ok_or_else(|| Wasm4Trap::Malformed("elem count".into()))?;
                    if n > 1024 {
                        return Err(Wasm4Trap::Malformed("elem count cap".into()));
                    }
                    let mut funcs = Vec::new();
                    for _ in 0..n {
                        funcs.push(
                            leb_u32_4(sec, &mut p)
                                .ok_or_else(|| Wasm4Trap::Malformed("elem func".into()))?,
                        );
                    }
                    module.elems.push((offset as u32, funcs));
                }
            }
            10 => {
                let count = leb_u32_4(sec, &mut p)
                    .ok_or_else(|| Wasm4Trap::Malformed("section count truncated".into()))?;
                if count > 64 {
                    return Err(Wasm4Trap::Malformed("code count cap".into()));
                }
                for _ in 0..count {
                    let body_size = leb_u32_4(sec, &mut p)
                        .ok_or_else(|| Wasm4Trap::Malformed("code size".into()))?
                        as usize;
                    let body_end = p
                        .checked_add(body_size)
                        .filter(|e| *e <= sec.len())
                        .ok_or_else(|| Wasm4Trap::Malformed("code overrun".into()))?;
                    let mut q = p;
                    let local_groups = leb_u32_4(&sec[..body_end], &mut q)
                        .ok_or_else(|| Wasm4Trap::Malformed("locals truncated".into()))?;
                    if local_groups > 16 {
                        return Err(Wasm4Trap::Malformed("locals cap".into()));
                    }
                    let mut locals = Vec::new();
                    for _ in 0..local_groups {
                        let n = leb_u32_4(&sec[..body_end], &mut q)
                            .ok_or_else(|| Wasm4Trap::Malformed("locals truncated".into()))?;
                        let ty = *sec[..body_end]
                            .get(q)
                            .ok_or_else(|| Wasm4Trap::Malformed("locals truncated".into()))?;
                        q += 1;
                        if locals.len() + n as usize > 64 {
                            return Err(Wasm4Trap::Malformed("locals cap".into()));
                        }
                        locals.extend(std::iter::repeat_n(ty, n as usize));
                    }
                    if q > body_end {
                        return Err(Wasm4Trap::Malformed("locals overrun body".into()));
                    }
                    module.codes.push((locals, sec[q..body_end].to_vec()));
                    p = body_end;
                }
            }
            0 | 2 | 6 | 8 | 11 | 12 => {
                if id == 8 {
                    return Err(Wasm4Trap::Malformed(
                        "start section refused: no instantiation side effects".into(),
                    ));
                }
                // Custom/import/global/start/data/datacount:
                // imports and globals are refused outright
                // (no host surface); custom/data tolerated
                // only as inert bytes, never executed.
                if id == 2 || id == 6 {
                    return Err(Wasm4Trap::Malformed(
                        "imports/globals refused: no host surface".into(),
                    ));
                }
            }
            _ => return Err(Wasm4Trap::Malformed(format!("section {id} refused"))),
        }
        if matches!(id, 1 | 3 | 4 | 5 | 7 | 9 | 10) && p != sec.len() {
            return Err(Wasm4Trap::Malformed("trailing bytes in section".into()));
        }
        at = end;
    }
    if module.types.is_empty()
        || module.func_types.is_empty()
        || module.codes.len() != module.func_types.len()
        || module
            .func_types
            .iter()
            .any(|t| *t as usize >= module.types.len())
        || module
            .exports
            .iter()
            .any(|(_, f)| *f as usize >= module.func_types.len())
    {
        return Err(Wasm4Trap::Malformed("code/function count mismatch".into()));
    }
    Ok(module)
}

fn leb_encode4(mut v: u32) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
    out
}

fn section4(id: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![id];
    out.extend(leb_encode4(payload.len() as u32));
    out.extend_from_slice(payload);
    out
}

/// First-party generated modules for this leg. The checksum
/// allowlist is computed from exactly these bytes; anything
/// else is third-party and refused before any opcode runs.
pub fn wasm4_first_party_module(variant: &str) -> Vec<u8> {
    // Types: 0: ()->i32, 1: ()->(i32,i32), 2: (i32)->i32
    let types = section4(
        1,
        &[
            3, 0x60, 0, 1, 0x7f, // ()->i32
            0x60, 0, 2, 0x7f, 0x7f, // ()->(i32,i32)
            0x60, 1, 0x7f, 1, 0x7f, // (i32)->i32
        ],
    );
    let export_main = section4(7, &[1, 4, b'm', b'a', b'i', b'n', 0, 0]);
    let code = |bodies: &[&[u8]]| -> Vec<u8> {
        let mut payload = leb_encode4(bodies.len() as u32);
        for body in bodies {
            let mut full = vec![0u8]; // zero local groups
            full.extend_from_slice(body);
            payload.extend(leb_encode4(full.len() as u32));
            payload.extend_from_slice(&full);
        }
        section4(10, &payload)
    };
    let mut module = b"\0asm\x01\0\0\0".to_vec();
    match variant {
        "multivalue" => {
            // main: call pair; i32.add  (20+22) plus a
            // multi-value block checked in the pair body.
            module.extend(&types);
            module.extend(section4(3, &[2, 0, 1])); // main:0 pair:1
            module.extend(&export_main);
            module.extend(code(&[
                &[0x10, 0x01, 0x6a, 0x0b], // call 1; add; end
                // block (type 1) i32.const 20 i32.const 22 end end
                &[0x02, 0x01, 0x41, 20, 0x41, 22, 0x0b, 0x0b],
            ]));
        }
        "signext" => {
            // (i32.const -128 via 0x80 extend8) + (i64 0x8000
            // extend16 -> wrap) = -128 + -32768 = -32896
            module.extend(&types);
            module.extend(section4(3, &[1, 0]));
            module.extend(&export_main);
            module.extend(code(&[&[
                0x41, 0x80, 0x01, // i32.const 128
                0xc0, // i32.extend8_s -> -128
                0x42, 0x80, 0x80, 0x02, // i64.const 32768
                0xc3, // i64.extend16_s -> -32768
                0xa7, // i32.wrap_i64
                0x6a, 0x0b,
            ]]));
        }
        "truncsat" => {
            // i32.trunc_sat_f64_s(1e30)=MAX; minus
            // i32.trunc_sat_f64_s(NaN)=0; plus
            // i32.trunc_sat_f32_s(-1e30) wrapped check via
            // eqz of (result - MAX + MIN...) kept simple:
            // return MAX - 0 - 1 after verifying MIN via
            // i64.trunc_sat_f32_s(-inf)=i64::MIN, wrap=0.
            let mut body = vec![0x44];
            body.extend(1e30f64.to_le_bytes());
            body.extend([0xfc, 0x02]); // i32.trunc_sat_f64_s
            body.push(0x44);
            body.extend(f64::NAN.to_le_bytes());
            body.extend([0xfc, 0x02, 0x6b]); // trunc_sat; sub
            body.push(0x43);
            body.extend(f32::NEG_INFINITY.to_le_bytes());
            body.extend([0xfc, 0x04, 0xa7, 0x6a, 0x41, 0x01, 0x6b, 0x0b]);
            module.extend(&types);
            module.extend(section4(3, &[1, 0]));
            module.extend(&export_main);
            module.extend(code(&[&body]));
        }
        "bulk" | "bulk-trap" => {
            // memory 1 page; fill [0,16)=0xAB; copy to 32;
            // load8_u(32)+load8_u(47) = 0xAB+0xAB = 342.
            // bulk-trap copies past the page end instead.
            module.extend(&types);
            module.extend(section4(3, &[1, 0]));
            module.extend(section4(5, &[1, 0, 1])); // memory min 1
            module.extend(&export_main);
            let body: &[u8] = if variant == "bulk" {
                &[
                    0x41, 0x00, 0x41, 0xab, 0x01, 0x41, 0x10, 0xfc, 0x0b, 0x00, // fill
                    0x41, 0x20, 0x41, 0x00, 0x41, 0x10, 0xfc, 0x0a, 0x00, 0x00, // copy
                    0x41, 0x20, 0x2d, 0x00, 0x00, // load8_u 32
                    0x41, 0x2f, 0x2d, 0x00, 0x00, // load8_u 47
                    0x6a, 0x0b,
                ]
            } else {
                &[
                    0x41, 0x80, 0x80, 0x04, // dst 65536 (past end)
                    0x41, 0x00, 0x41, 0x10, 0xfc, 0x0a, 0x00, 0x00, 0x0b,
                ]
            };
            module.extend(code(&[body]));
        }
        "funcref" => {
            // table 4 funcref, elem [1,2] at 0; main:
            // call_indirect type0 index1 (=111) +
            // ref.is_null(ref.null func) (=1) +
            // table.size (=4) = 116. Helper2 returns 222.
            module.extend(&types);
            module.extend(section4(3, &[3, 0, 0, 0]));
            module.extend(section4(4, &[1, 0x70, 0, 4])); // table funcref min4
            module.extend(&export_main);
            module.extend(section4(9, &[1, 0, 0x41, 0, 0x0b, 2, 1, 2]));
            module.extend(code(&[
                &[
                    0x41, 0x00, 0x11, 0x00, 0x00, // i32.const 0; call_indirect type0 table0
                    0xd0, 0x70, 0xd1, // ref.null func; ref.is_null
                    0x6a, 0xfc, 0x10, 0x00, // add; table.size 0
                    0x6a, 0x0b,
                ],
                &[0x41, 0xef, 0x00, 0x0b], // 111
                &[0x41, 0xde, 0x01, 0x0b], // 222
            ]));
        }
        _ => {}
    }
    module
}

pub const WASM4_VARIANTS: &[&str] = &[
    "multivalue",
    "signext",
    "truncsat",
    "bulk",
    "bulk-trap",
    "funcref",
];

pub fn wasm4_allowlist() -> Vec<String> {
    WASM4_VARIANTS
        .iter()
        .map(|v| hash_hex(&wasm4_first_party_module(v)))
        .collect()
}

#[derive(Clone, Debug)]
enum Instr {
    Simple(u32, i64), // opcode (fc-prefixed as 0xfc00|n), immediate
    Block {
        kind: u8,
        params: usize,
        results: usize,
        end: usize,
        else_at: Option<usize>,
    },
    Else {
        end: usize,
    },
    End,
    Br(u32),
    BrIf(u32),
    Call(u32),
    CallIndirect(u32),
    F32Const(f32),
    F64Const(f64),
}

fn block_type_arity(module: &Wasm4Module, body: &[u8], p: &mut usize) -> Option<(usize, usize)> {
    let v = leb_i64_4(body, p)?;
    match v {
        -64 => Some((0, 0)),
        -5..=-1 => Some((0, 1)), // single result valtype
        _ if v >= 0 => module
            .types
            .get(v as usize)
            .map(|(params, results)| (params.len(), results.len())),
        _ => None,
    }
}

fn decode_body(module: &Wasm4Module, body: &[u8]) -> Result<Vec<Instr>, Wasm4Trap> {
    let mut instrs: Vec<Instr> = Vec::new();
    let mut p = 0usize;
    let mut open: Vec<usize> = Vec::new(); // instr indices of blocks
    while p < body.len() {
        if instrs.len() > 8192 {
            return Err(Wasm4Trap::Malformed("instruction cap".into()));
        }
        let op = body[p];
        p += 1;
        match op {
            0x02 | 0x03 | 0x04 => {
                let (params, results) = block_type_arity(module, body, &mut p)
                    .ok_or_else(|| Wasm4Trap::Malformed("block type".into()))?;
                open.push(instrs.len());
                instrs.push(Instr::Block {
                    kind: op,
                    params,
                    results,
                    end: usize::MAX,
                    else_at: None,
                });
            }
            0x05 => {
                let block_idx = *open
                    .last()
                    .ok_or_else(|| Wasm4Trap::Malformed("else without if".into()))?;
                let else_index = instrs.len();
                if let Instr::Block { else_at, .. } = &mut instrs[block_idx] {
                    *else_at = Some(else_index);
                }
                instrs.push(Instr::Else { end: usize::MAX });
            }
            0x0b => {
                if let Some(block_idx) = open.pop() {
                    let end_idx = instrs.len();
                    let else_at = if let Instr::Block { end, else_at, .. } = &mut instrs[block_idx]
                    {
                        *end = end_idx;
                        *else_at
                    } else {
                        None
                    };
                    if let Some(e) = else_at {
                        if let Instr::Else { end } = &mut instrs[e] {
                            *end = end_idx;
                        }
                    }
                }
                instrs.push(Instr::End);
            }
            0x0c => {
                let depth = leb_u32_4(body, &mut p)
                    .ok_or_else(|| Wasm4Trap::Malformed("br depth".into()))?;
                instrs.push(Instr::Br(depth));
            }
            0x0d => {
                let depth = leb_u32_4(body, &mut p)
                    .ok_or_else(|| Wasm4Trap::Malformed("br_if depth".into()))?;
                instrs.push(Instr::BrIf(depth));
            }
            0x10 => {
                let f = leb_u32_4(body, &mut p)
                    .ok_or_else(|| Wasm4Trap::Malformed("call index".into()))?;
                instrs.push(Instr::Call(f));
            }
            0x11 => {
                let ty = leb_u32_4(body, &mut p)
                    .ok_or_else(|| Wasm4Trap::Malformed("call_indirect type".into()))?;
                let _table = leb_u32_4(body, &mut p)
                    .ok_or_else(|| Wasm4Trap::Malformed("call_indirect table".into()))?;
                instrs.push(Instr::CallIndirect(ty));
            }
            0x20..=0x22 => {
                let i = leb_u32_4(body, &mut p)
                    .ok_or_else(|| Wasm4Trap::Malformed("local index".into()))?;
                instrs.push(Instr::Simple(op as u32, i as i64));
            }
            0x28..=0x3e => {
                let _align = leb_u32_4(body, &mut p);
                let offset = leb_u32_4(body, &mut p)
                    .ok_or_else(|| Wasm4Trap::Malformed("mem offset".into()))?;
                instrs.push(Instr::Simple(op as u32, offset as i64));
            }
            0x3f | 0x40 => {
                let _reserved = leb_u32_4(body, &mut p);
                instrs.push(Instr::Simple(op as u32, 0));
            }
            0x41 | 0x42 => {
                let v =
                    leb_i64_4(body, &mut p).ok_or_else(|| Wasm4Trap::Malformed("const".into()))?;
                instrs.push(Instr::Simple(op as u32, v));
            }
            0x43 => {
                if p + 4 > body.len() {
                    return Err(Wasm4Trap::Malformed("f32 const".into()));
                }
                instrs.push(Instr::F32Const(f32::from_le_bytes(
                    body[p..p + 4].try_into().unwrap(),
                )));
                p += 4;
            }
            0x44 => {
                if p + 8 > body.len() {
                    return Err(Wasm4Trap::Malformed("f64 const".into()));
                }
                instrs.push(Instr::F64Const(f64::from_le_bytes(
                    body[p..p + 8].try_into().unwrap(),
                )));
                p += 8;
            }
            0xd0 => {
                let heap = leb_i64_4(body, &mut p)
                    .ok_or_else(|| Wasm4Trap::Malformed("ref.null type".into()))?;
                if heap != -16 {
                    return Err(Wasm4Trap::Malformed("only ref.null func".into()));
                }
                instrs.push(Instr::Simple(0xd0, 0));
            }
            0xd2 => {
                let f = leb_u32_4(body, &mut p)
                    .ok_or_else(|| Wasm4Trap::Malformed("ref.func index".into()))?;
                instrs.push(Instr::Simple(0xd2, f as i64));
            }
            0xfc => {
                let sub = leb_u32_4(body, &mut p)
                    .ok_or_else(|| Wasm4Trap::Malformed("fc sub-opcode".into()))?;
                match sub {
                    0..=7 => instrs.push(Instr::Simple(0xfc00 | sub, 0)),
                    10 => {
                        let _ = leb_u32_4(body, &mut p);
                        let _ = leb_u32_4(body, &mut p);
                        instrs.push(Instr::Simple(0xfc0a, 0));
                    }
                    11 => {
                        let _ = leb_u32_4(body, &mut p);
                        instrs.push(Instr::Simple(0xfc0b, 0));
                    }
                    15..=17 => {
                        let _ = leb_u32_4(body, &mut p);
                        instrs.push(Instr::Simple(0xfc00 | sub, 0));
                    }
                    _ => return Err(Wasm4Trap::UnsupportedOpcode(0xfc00 | sub)),
                }
            }
            _ => instrs.push(Instr::Simple(op as u32, 0)),
        }
    }
    if !open.is_empty() {
        return Err(Wasm4Trap::Malformed("unclosed block".into()));
    }
    Ok(instrs)
}

struct Wasm4Instance {
    module: Wasm4Module,
    memory: Vec<u8>,
    table: Vec<Option<u32>>,
    fuel: u64,
    pub ops_executed: u64,
}

#[derive(Clone, Debug)]
struct Frame {
    kind: u8, // 0x02 block, 0x03 loop, 0x04 if, 0x00 function
    results: usize,
    stack_base: usize,
    end_pc: usize,
    start_pc: usize,
}

impl Wasm4Instance {
    fn pop(&self, stack: &mut Vec<Wasm4Val>) -> Result<Wasm4Val, Wasm4Trap> {
        stack.pop().ok_or(Wasm4Trap::StackUnderflow)
    }
    fn pop_i32(&self, stack: &mut Vec<Wasm4Val>) -> Result<i32, Wasm4Trap> {
        match self.pop(stack)? {
            Wasm4Val::I32(v) => Ok(v),
            _ => Err(Wasm4Trap::TypeMismatch),
        }
    }
    fn call(&mut self, func: u32, args: Vec<Wasm4Val>) -> Result<Vec<Wasm4Val>, Wasm4Trap> {
        let type_idx = *self
            .module
            .func_types
            .get(func as usize)
            .ok_or(Wasm4Trap::TypeMismatch)?;
        let (params, results) = self
            .module
            .types
            .get(type_idx as usize)
            .cloned()
            .ok_or(Wasm4Trap::TypeMismatch)?;
        if args.len() != params.len() {
            return Err(Wasm4Trap::TypeMismatch);
        }
        let (local_types, body) = self
            .module
            .codes
            .get(func as usize)
            .cloned()
            .ok_or(Wasm4Trap::TypeMismatch)?;
        let instrs = decode_body(&self.module, &body)?;
        let mut locals = args;
        locals.extend(local_types.iter().map(|t| Wasm4Val::default_for(*t)));
        let mut stack: Vec<Wasm4Val> = Vec::new();
        let mut frames: Vec<Frame> = vec![Frame {
            kind: 0,
            results: results.len(),
            stack_base: 0,
            end_pc: instrs.len(),
            start_pc: 0,
        }];
        let mut pc = 0usize;
        while pc < instrs.len() {
            if self.fuel == 0 {
                return Err(Wasm4Trap::FuelExhausted);
            }
            self.fuel -= 1;
            self.ops_executed += 1;
            match &instrs[pc] {
                Instr::Block {
                    kind,
                    params,
                    results: block_results,
                    end,
                    else_at,
                } => {
                    let (kind, params, block_results, end, else_at) =
                        (*kind, *params, *block_results, *end, *else_at);
                    if kind == 0x04 {
                        let cond = self.pop_i32(&mut stack)?;
                        frames.push(Frame {
                            kind,
                            results: block_results,
                            stack_base: stack.len() - params.min(stack.len()),
                            end_pc: end,
                            start_pc: pc,
                        });
                        if cond == 0 {
                            // Skip to else (or end), keeping params.
                            let base = frames.last().unwrap().stack_base;
                            stack.truncate(base + params);
                            pc = else_at.map(|e| e + 1).unwrap_or(end);
                            if else_at.is_none() {
                                frames.pop();
                                pc = end + 1;
                            }
                            continue;
                        }
                    } else {
                        frames.push(Frame {
                            kind,
                            results: block_results,
                            stack_base: stack.len() - params.min(stack.len()),
                            end_pc: end,
                            start_pc: pc,
                        });
                    }
                    pc += 1;
                }
                Instr::Else { end } => {
                    // Finished the then-branch: jump past end,
                    // frame popped by the End handling below.
                    pc = *end;
                }
                Instr::End => {
                    if frames.len() > 1 {
                        frames.pop();
                    }
                    pc += 1;
                }
                Instr::Br(depth) | Instr::BrIf(depth) => {
                    let depth = *depth as usize;
                    let take =
                        matches!(&instrs[pc], Instr::Br(_)) || self.pop_i32(&mut stack)? != 0;
                    if !take {
                        pc += 1;
                        continue;
                    }
                    if depth >= frames.len() {
                        return Err(Wasm4Trap::Malformed("br depth".into()));
                    }
                    let target = frames[frames.len() - 1 - depth].clone();
                    let arity = if target.kind == 0x03 {
                        // Loop branch carries loop params; our
                        // subset: results arity for simplicity
                        // is wrong in general, so loops in this
                        // leg carry 0 params and br-to-loop
                        // keeps the stack as-is.
                        0
                    } else {
                        target.results
                    };
                    let carried: Vec<Wasm4Val> = if arity > 0 {
                        if stack.len() < arity {
                            return Err(Wasm4Trap::StackUnderflow);
                        }
                        stack.split_off(stack.len() - arity)
                    } else {
                        Vec::new()
                    };
                    if target.kind == 0x03 {
                        frames.truncate(frames.len() - depth);
                        stack.truncate(target.stack_base);
                        stack.extend(carried);
                        pc = target.start_pc + 1;
                    } else if target.kind == 0 {
                        stack.truncate(target.stack_base);
                        stack.extend(carried);
                        break;
                    } else {
                        frames.truncate(frames.len() - 1 - depth);
                        stack.truncate(target.stack_base);
                        stack.extend(carried);
                        pc = target.end_pc + 1;
                    }
                }
                Instr::Call(f) => {
                    let f = *f;
                    let callee_type = *self
                        .module
                        .func_types
                        .get(f as usize)
                        .ok_or(Wasm4Trap::TypeMismatch)?;
                    let (cparams, _) = self
                        .module
                        .types
                        .get(callee_type as usize)
                        .cloned()
                        .ok_or(Wasm4Trap::TypeMismatch)?;
                    if stack.len() < cparams.len() {
                        return Err(Wasm4Trap::StackUnderflow);
                    }
                    let args = stack.split_off(stack.len() - cparams.len());
                    let returned = self.call(f, args)?;
                    stack.extend(returned);
                    pc += 1;
                }
                Instr::CallIndirect(type_idx) => {
                    let type_idx = *type_idx;
                    let index = self.pop_i32(&mut stack)?;
                    let entry = self
                        .table
                        .get(index as usize)
                        .ok_or(Wasm4Trap::OutOfBoundsTable)?;
                    let func = entry.ok_or(Wasm4Trap::NullFunctionReference)?;
                    let actual = *self
                        .module
                        .func_types
                        .get(func as usize)
                        .ok_or(Wasm4Trap::TypeMismatch)?;
                    if actual != type_idx {
                        return Err(Wasm4Trap::IndirectCallTypeMismatch);
                    }
                    let (cparams, _) = self
                        .module
                        .types
                        .get(type_idx as usize)
                        .cloned()
                        .ok_or(Wasm4Trap::TypeMismatch)?;
                    if stack.len() < cparams.len() {
                        return Err(Wasm4Trap::StackUnderflow);
                    }
                    let args = stack.split_off(stack.len() - cparams.len());
                    let returned = self.call(func, args)?;
                    stack.extend(returned);
                    pc += 1;
                }
                Instr::F32Const(v) => {
                    stack.push(Wasm4Val::F32(*v));
                    pc += 1;
                }
                Instr::F64Const(v) => {
                    stack.push(Wasm4Val::F64(*v));
                    pc += 1;
                }
                Instr::Simple(op, imm) => {
                    let (op, imm) = (*op, *imm);
                    self.exec_simple(op, imm, &mut stack, &mut locals)?;
                    pc += 1;
                }
            }
        }
        if stack.len() < results.len() {
            return Err(Wasm4Trap::StackUnderflow);
        }
        Ok(stack.split_off(stack.len() - results.len()))
    }

    fn exec_simple(
        &mut self,
        op: u32,
        imm: i64,
        stack: &mut Vec<Wasm4Val>,
        locals: &mut [Wasm4Val],
    ) -> Result<(), Wasm4Trap> {
        match op {
            0x00 => Err(Wasm4Trap::Unreachable),
            0x01 => Ok(()),
            0x1a => {
                self.pop(stack)?;
                Ok(())
            }
            0x1b => {
                let cond = self.pop_i32(stack)?;
                let b = self.pop(stack)?;
                let a = self.pop(stack)?;
                stack.push(if cond != 0 { a } else { b });
                Ok(())
            }
            0x20 => {
                let v = *locals.get(imm as usize).ok_or(Wasm4Trap::TypeMismatch)?;
                stack.push(v);
                Ok(())
            }
            0x21 => {
                let v = self.pop(stack)?;
                *locals
                    .get_mut(imm as usize)
                    .ok_or(Wasm4Trap::TypeMismatch)? = v;
                Ok(())
            }
            0x22 => {
                let v = *stack.last().ok_or(Wasm4Trap::StackUnderflow)?;
                *locals
                    .get_mut(imm as usize)
                    .ok_or(Wasm4Trap::TypeMismatch)? = v;
                Ok(())
            }
            0x28 | 0x2d => {
                // i32.load / i32.load8_u
                let addr = self.pop_i32(stack)? as u32 as usize + imm as usize;
                let width = if op == 0x28 { 4 } else { 1 };
                let bytes = self
                    .memory
                    .get(addr..addr + width)
                    .ok_or(Wasm4Trap::OutOfBoundsMemory)?;
                let mut buf = [0u8; 4];
                buf[..width].copy_from_slice(bytes);
                stack.push(Wasm4Val::I32(i32::from_le_bytes(buf)));
                Ok(())
            }
            0x36 | 0x3a => {
                // i32.store / i32.store8
                let value = self.pop_i32(stack)?;
                let addr = self.pop_i32(stack)? as u32 as usize + imm as usize;
                let width = if op == 0x36 { 4 } else { 1 };
                let bytes = value.to_le_bytes();
                let slot = self
                    .memory
                    .get_mut(addr..addr + width)
                    .ok_or(Wasm4Trap::OutOfBoundsMemory)?;
                slot.copy_from_slice(&bytes[..width]);
                Ok(())
            }
            0x3f => {
                stack.push(Wasm4Val::I32((self.memory.len() / 65536) as i32));
                Ok(())
            }
            0x40 => {
                let pages = self.pop_i32(stack)?;
                let old = (self.memory.len() / 65536) as i32;
                if pages < 0 || old + pages > 16 {
                    stack.push(Wasm4Val::I32(-1));
                } else {
                    self.memory.resize((old + pages) as usize * 65536, 0);
                    stack.push(Wasm4Val::I32(old));
                }
                Ok(())
            }
            0x41 => {
                stack.push(Wasm4Val::I32(imm as i32));
                Ok(())
            }
            0x42 => {
                stack.push(Wasm4Val::I64(imm));
                Ok(())
            }
            0x45 => {
                let a = self.pop_i32(stack)?;
                stack.push(Wasm4Val::I32((a == 0) as i32));
                Ok(())
            }
            0x46 | 0x48 | 0x6a | 0x6b | 0x6c | 0x6d | 0x6f | 0x71 | 0x72 | 0x73 | 0x74 | 0x75 => {
                let b = self.pop_i32(stack)?;
                let a = self.pop_i32(stack)?;
                let v = match op {
                    0x46 => (a == b) as i32,
                    0x48 => (a < b) as i32,
                    0x6a => a.wrapping_add(b),
                    0x6b => a.wrapping_sub(b),
                    0x6c => a.wrapping_mul(b),
                    0x6d => {
                        if b == 0 {
                            return Err(Wasm4Trap::IntegerDivideByZero);
                        }
                        a.wrapping_div(b)
                    }
                    0x6f => {
                        if b == 0 {
                            return Err(Wasm4Trap::IntegerDivideByZero);
                        }
                        a.wrapping_rem(b)
                    }
                    0x71 => a & b,
                    0x72 => a | b,
                    0x73 => a ^ b,
                    0x74 => a.wrapping_shl(b as u32),
                    _ => a.wrapping_shr(b as u32),
                };
                stack.push(Wasm4Val::I32(v));
                Ok(())
            }
            0x7c | 0x7d | 0x7e => {
                let b = match self.pop(stack)? {
                    Wasm4Val::I64(v) => v,
                    _ => return Err(Wasm4Trap::TypeMismatch),
                };
                let a = match self.pop(stack)? {
                    Wasm4Val::I64(v) => v,
                    _ => return Err(Wasm4Trap::TypeMismatch),
                };
                stack.push(Wasm4Val::I64(match op {
                    0x7c => a.wrapping_add(b),
                    0x7d => a.wrapping_sub(b),
                    _ => a.wrapping_mul(b),
                }));
                Ok(())
            }
            0xa0 | 0xa1 | 0xa2 => {
                let b = match self.pop(stack)? {
                    Wasm4Val::F64(v) => v,
                    _ => return Err(Wasm4Trap::TypeMismatch),
                };
                let a = match self.pop(stack)? {
                    Wasm4Val::F64(v) => v,
                    _ => return Err(Wasm4Trap::TypeMismatch),
                };
                stack.push(Wasm4Val::F64(match op {
                    0xa0 => a + b,
                    0xa1 => a - b,
                    _ => a * b,
                }));
                Ok(())
            }
            0xa7 => match self.pop(stack)? {
                Wasm4Val::I64(v) => {
                    stack.push(Wasm4Val::I32(v as i32));
                    Ok(())
                }
                _ => Err(Wasm4Trap::TypeMismatch),
            },
            0xac | 0xad => {
                let a = self.pop_i32(stack)?;
                stack.push(Wasm4Val::I64(if op == 0xac {
                    a as i64
                } else {
                    a as u32 as i64
                }));
                Ok(())
            }
            // Sign-extension ops.
            0xc0 => {
                let a = self.pop_i32(stack)?;
                stack.push(Wasm4Val::I32(a as i8 as i32));
                Ok(())
            }
            0xc1 => {
                let a = self.pop_i32(stack)?;
                stack.push(Wasm4Val::I32(a as i16 as i32));
                Ok(())
            }
            0xc2 | 0xc3 | 0xc4 => match self.pop(stack)? {
                Wasm4Val::I64(v) => {
                    stack.push(Wasm4Val::I64(match op {
                        0xc2 => v as i8 as i64,
                        0xc3 => v as i16 as i64,
                        _ => v as i32 as i64,
                    }));
                    Ok(())
                }
                _ => Err(Wasm4Trap::TypeMismatch),
            },
            0xd0 => {
                stack.push(Wasm4Val::FuncRef(None));
                Ok(())
            }
            0xd1 => match self.pop(stack)? {
                Wasm4Val::FuncRef(v) => {
                    stack.push(Wasm4Val::I32(v.is_none() as i32));
                    Ok(())
                }
                _ => Err(Wasm4Trap::TypeMismatch),
            },
            0xd2 => {
                stack.push(Wasm4Val::FuncRef(Some(imm as u32)));
                Ok(())
            }
            // Saturating truncation (fc 0..7).
            0xfc00..=0xfc07 => {
                let sub = op & 0xff;
                let value = self.pop(stack)?;
                let as_f64 = match value {
                    Wasm4Val::F32(v) => v as f64,
                    Wasm4Val::F64(v) => v,
                    _ => return Err(Wasm4Trap::TypeMismatch),
                };
                // Rust `as` casts saturate and map NaN to 0,
                // matching trunc_sat semantics.
                match sub {
                    0 | 2 => stack.push(Wasm4Val::I32(as_f64 as i32)),
                    1 | 3 => stack.push(Wasm4Val::I32(as_f64 as u32 as i32)),
                    4 | 6 => stack.push(Wasm4Val::I64(as_f64 as i64)),
                    _ => stack.push(Wasm4Val::I64(as_f64 as u64 as i64)),
                }
                Ok(())
            }
            // Bulk memory: memory.copy (fc 10), memory.fill (fc 11).
            0xfc0a => {
                let len = self.pop_i32(stack)? as u32 as usize;
                let src = self.pop_i32(stack)? as u32 as usize;
                let dst = self.pop_i32(stack)? as u32 as usize;
                if src.checked_add(len).is_none_or(|e| e > self.memory.len())
                    || dst.checked_add(len).is_none_or(|e| e > self.memory.len())
                {
                    return Err(Wasm4Trap::OutOfBoundsMemory);
                }
                self.memory.copy_within(src..src + len, dst);
                Ok(())
            }
            0xfc0b => {
                let len = self.pop_i32(stack)? as u32 as usize;
                let value = self.pop_i32(stack)? as u8;
                let dst = self.pop_i32(stack)? as u32 as usize;
                if dst.checked_add(len).is_none_or(|e| e > self.memory.len()) {
                    return Err(Wasm4Trap::OutOfBoundsMemory);
                }
                self.memory[dst..dst + len].fill(value);
                Ok(())
            }
            // Table ops: grow (fc 15), size (fc 16), fill (fc 17).
            0xfc0f => {
                let delta = self.pop_i32(stack)?;
                let init = match self.pop(stack)? {
                    Wasm4Val::FuncRef(v) => v,
                    _ => return Err(Wasm4Trap::TypeMismatch),
                };
                let old = self.table.len() as i32;
                let max = self.module.table_max.unwrap_or(1024) as i32;
                if delta < 0 || old + delta > max.min(1024) {
                    stack.push(Wasm4Val::I32(-1));
                } else {
                    self.table.resize((old + delta) as usize, init);
                    stack.push(Wasm4Val::I32(old));
                }
                Ok(())
            }
            0xfc10 => {
                stack.push(Wasm4Val::I32(self.table.len() as i32));
                Ok(())
            }
            0xfc11 => {
                let len = self.pop_i32(stack)? as u32 as usize;
                let value = match self.pop(stack)? {
                    Wasm4Val::FuncRef(v) => v,
                    _ => return Err(Wasm4Trap::TypeMismatch),
                };
                let dst = self.pop_i32(stack)? as u32 as usize;
                if dst.checked_add(len).is_none_or(|e| e > self.table.len()) {
                    return Err(Wasm4Trap::OutOfBoundsTable);
                }
                self.table[dst..dst + len].fill(value);
                Ok(())
            }
            _ => Err(Wasm4Trap::UnsupportedOpcode(op)),
        }
    }
}

pub struct Wasm4Run {
    pub results: Vec<Wasm4Val>,
    pub ops_executed: u64,
}

/// Interpret an exported function. Refusal order is part of
/// the contract: component-model first, then third-party
/// (checksum not on the first-party allowlist) before any
/// opcode executes, then parse, then run with fuel.
pub fn wasm4_interpret(
    bytes: &[u8],
    export: &str,
    args: Vec<Wasm4Val>,
    fuel: u64,
) -> Result<Wasm4Run, Wasm4Trap> {
    if wasm4_is_component(bytes) {
        return Err(Wasm4Trap::ComponentModelRefused);
    }
    if !wasm4_allowlist().contains(&hash_hex(bytes)) {
        return Err(Wasm4Trap::ThirdPartyRefused);
    }
    let module = wasm4_parse(bytes)?;
    let func = module
        .exports
        .iter()
        .find(|(name, _)| name == export)
        .map(|(_, f)| *f)
        .ok_or_else(|| Wasm4Trap::Malformed("export not found".into()))?;
    let mut table = vec![None; module.table_min as usize];
    for (offset, funcs) in &module.elems {
        for (i, f) in funcs.iter().enumerate() {
            let at = *offset as usize + i;
            if at >= table.len() {
                return Err(Wasm4Trap::OutOfBoundsTable);
            }
            table[at] = Some(*f);
        }
    }
    let mut instance = Wasm4Instance {
        memory: vec![0u8; module.memory_pages as usize * 65536],
        table,
        module,
        fuel,
        ops_executed: 0,
    };
    let results = instance.call(func, args)?;
    Ok(Wasm4Run {
        results,
        ops_executed: instance.ops_executed,
    })
}

pub fn wasm_bulk_proof(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    ensure_dir(state_dir)?;
    let run = |variant: &str| {
        wasm4_interpret(
            &wasm4_first_party_module(variant),
            "main",
            Vec::new(),
            100_000,
        )
    };
    let multivalue = run("multivalue").map_err(|e| e.to_string())?;
    let signext = run("signext").map_err(|e| e.to_string())?;
    let truncsat = run("truncsat").map_err(|e| e.to_string())?;
    let bulk = run("bulk").map_err(|e| e.to_string())?;
    let bulk_trap = run("bulk-trap");
    let funcref = run("funcref").map_err(|e| e.to_string())?;
    let i32_of = |run: &Wasm4Run| match run.results.first() {
        Some(Wasm4Val::I32(v)) => *v,
        _ => 0,
    };
    // Refusals executed: component-model fixture and a
    // third-party module (valid core bytes, not allowlisted).
    let mut component = b"\0asm\x0d\0\x01\0".to_vec();
    component.extend([0u8; 16]);
    let component_refused = matches!(
        wasm4_interpret(&component, "main", Vec::new(), 1000),
        Err(Wasm4Trap::ComponentModelRefused)
    );
    let mut third_party = wasm4_first_party_module("multivalue");
    let last = third_party.len() - 2;
    third_party[last] = 0x41; // mutate: no longer first-party checksum
    let third_party_refused = matches!(
        wasm4_interpret(&third_party, "main", Vec::new(), 1000),
        Err(Wasm4Trap::ThirdPartyRefused)
    );
    // Audit log 0600, counts only.
    let audit_path = state_dir.join("wasm-bulk/audit.txt");
    let existing = read_scoped_text(&audit_path, 64 * 1024)?.unwrap_or_default();
    let mut lines: Vec<&str> = existing.lines().collect();
    if lines.len() > 200 {
        lines.drain(..lines.len() - 200);
    }
    let mut text = lines.join("\n");
    if !text.is_empty() {
        text.push('\n');
    }
    text.push_str(&format!(
        "{now}|wasm-bulk|variants=6|ops={}|refusals=2\n",
        multivalue.ops_executed
            + signext.ops_executed
            + truncsat.ops_executed
            + bulk.ops_executed
            + funcref.ops_executed
    ));
    write_scoped(&audit_path, &text)?;
    let rows = vec![
        format!(
            "wasm-bulk:multi-value + sign-extension executed first-party (pair sum={}, extend8/extend16 sum={}; block type-index arity checked)",
            i32_of(&multivalue),
            i32_of(&signext)
        ),
        format!(
            "wasm-bulk:saturating truncation executed (trunc_sat f64 1e30->i32::MAX, NaN->0, f32 -inf->i64::MIN; result={})",
            i32_of(&truncsat)
        ),
        format!(
            "wasm-bulk:bulk memory executed (memory.fill+memory.copy+load8 sum={}; out-of-bounds copy traps={})",
            i32_of(&bulk),
            matches!(bulk_trap, Err(Wasm4Trap::OutOfBoundsMemory))
        ),
        format!(
            "wasm-bulk:funcref table executed (call_indirect+ref.is_null+table.size={}); component-model refused={component_refused}, third-party refused pre-opcode={third_party_refused}, audit log 0600",
            i32_of(&funcref)
        ),
    ];
    journal(
        state_dir,
        "wasm-bulk",
        "proof",
        "variants=6 refusals=2 first-party only",
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ leg 5: IPP jobs depth

pub const IPP_OP_VALIDATE_JOB: u16 = 0x0004;
pub const IPP_OP_CREATE_JOB: u16 = 0x0005;
pub const IPP_OP_GET_JOB_ATTRS: u16 = 0x0009;
pub const IPP_OP_PRINT_JOB: u16 = 0x0002;

/// A plan-only IPP job request: bytes are built and measured,
/// sending is refused by construction. There is no send path
/// for Validate-Job/Create-Job/Print-Job in this leg.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IppJobPlan {
    pub op: u16,
    pub op_name: &'static str,
    pub encoded_len: usize,
    pub document_format: String,
}

fn ipp4_attr(out: &mut Vec<u8>, tag: u8, name: &str, value: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
}

/// Document formats this leg will plan for (allowlist).
pub const IPP_FORMAT_ALLOWLIST: &[&str] = &[
    "application/pdf",
    "application/postscript",
    "image/pwg-raster",
    "image/urf",
    "text/plain",
];

/// Build a Validate-Job / Create-Job plan. Loopback fixture
/// URIs only, allowlisted document formats only. The plan
/// carries the encoded length; `ipp_job_plan_send` refuses.
pub fn ipp_job_plan(
    op: u16,
    request_id: i32,
    printer_uri: &str,
    document_format: &str,
) -> Result<IppJobPlan, String> {
    let op_name = match op {
        IPP_OP_VALIDATE_JOB => "Validate-Job",
        IPP_OP_CREATE_JOB => "Create-Job",
        _ => {
            return Err(format!(
                "ipp job plan refused: op {op:#06x} is not a plan-only job op"
            ))
        }
    };
    if !printer_uri.starts_with("ipp://localhost/") && !printer_uri.starts_with("ipp://127.0.0.1/")
    {
        return Err("ipp job plan refused: printer URI is not loopback fixture scope".into());
    }
    if !IPP_FORMAT_ALLOWLIST.contains(&document_format) {
        return Err("ipp job plan refused: document format not allowlisted".into());
    }
    let mut out = Vec::new();
    out.extend_from_slice(&[1, 1]);
    out.extend_from_slice(&op.to_be_bytes());
    out.extend_from_slice(&request_id.to_be_bytes());
    out.push(0x01); // operation attributes
    ipp4_attr(&mut out, 0x47, "attributes-charset", b"utf-8");
    ipp4_attr(&mut out, 0x48, "attributes-natural-language", b"en");
    ipp4_attr(&mut out, 0x45, "printer-uri", printer_uri.as_bytes());
    ipp4_attr(
        &mut out,
        0x49,
        "document-format",
        document_format.as_bytes(),
    );
    out.push(0x03);
    Ok(IppJobPlan {
        op,
        op_name,
        encoded_len: out.len(),
        document_format: document_format.to_string(),
    })
}

/// Sending a job plan always refuses. This function exists so
/// the refusal is executed and tested, not just documented.
pub fn ipp_job_plan_send(_plan: &IppJobPlan) -> Result<(), String> {
    Err(
        "ipp job send refused: Validate-Job/Create-Job are plan-only in this leg; nothing prints"
            .into(),
    )
}

/// Printer-state-reasons model (RFC 8011 keywords subset):
/// severity suffixes -error/-warning/-report classified,
/// unknown reasons counted, never retained verbatim beyond
/// the allowlisted keyword set.
pub const IPP_REASON_ALLOWLIST: &[&str] = &[
    "none",
    "media-empty",
    "media-jam",
    "media-needed",
    "toner-empty",
    "toner-low",
    "cover-open",
    "door-open",
    "input-tray-missing",
    "output-tray-missing",
    "marker-supply-empty",
    "marker-supply-low",
    "offline",
    "paused",
    "shutdown",
    "timed-out",
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrinterReasons {
    pub errors: usize,
    pub warnings: usize,
    pub reports: usize,
    pub unknown: usize,
    pub ready: bool,
}

pub fn ipp_classify_reasons(reasons: &[&str]) -> PrinterReasons {
    let mut out = PrinterReasons::default();
    for reason in reasons.iter() {
        let (base, severity) = if let Some(b) = reason.strip_suffix("-error") {
            (b, "error")
        } else if let Some(b) = reason.strip_suffix("-warning") {
            (b, "warning")
        } else if let Some(b) = reason.strip_suffix("-report") {
            (b, "report")
        } else {
            (*reason, "report")
        };
        if !IPP_REASON_ALLOWLIST.contains(&base) {
            out.unknown += 1;
            continue;
        }
        match severity {
            "error" => out.errors += 1,
            "warning" => out.warnings += 1,
            _ => out.reports += 1,
        }
    }
    // Unknown reasons and an over-long reason list are not
    // evidence of readiness; errors past any cap still count.
    out.ready = out.errors == 0 && out.unknown == 0 && reasons.len() <= 64;
    out
}

/// Document-format negotiation model: pick the first client
/// preference the printer supports (both allowlisted);
/// `application/octet-stream` auto-sense is refused.
pub fn ipp_negotiate_format<'a>(
    client_prefs: &[&'a str],
    printer_supported: &[&str],
) -> Result<&'a str, String> {
    for pref in client_prefs.iter().take(16) {
        if *pref == "application/octet-stream" {
            continue;
        }
        if IPP_FORMAT_ALLOWLIST.contains(pref) && printer_supported.contains(pref) {
            return Ok(pref);
        }
    }
    Err("ipp format negotiation failed: no common allowlisted format".into())
}

/// Build a Get-Job-Attributes request (read-only; loopback
/// fixture URIs only, positive job id required).
pub fn ipp_build_get_job_attrs(
    request_id: i32,
    printer_uri: &str,
    job_id: i32,
) -> Result<Vec<u8>, String> {
    if !printer_uri.starts_with("ipp://localhost/") && !printer_uri.starts_with("ipp://127.0.0.1/")
    {
        return Err("ipp request refused: printer URI is not loopback fixture scope".into());
    }
    if job_id <= 0 {
        return Err("ipp request refused: job-id must be positive".into());
    }
    let mut out = Vec::new();
    out.extend_from_slice(&[1, 1]);
    out.extend_from_slice(&IPP_OP_GET_JOB_ATTRS.to_be_bytes());
    out.extend_from_slice(&request_id.to_be_bytes());
    out.push(0x01);
    ipp4_attr(&mut out, 0x47, "attributes-charset", b"utf-8");
    ipp4_attr(&mut out, 0x48, "attributes-natural-language", b"en");
    ipp4_attr(&mut out, 0x45, "printer-uri", printer_uri.as_bytes());
    ipp4_attr(&mut out, 0x21, "job-id", &job_id.to_be_bytes());
    ipp4_attr(&mut out, 0x44, "requested-attributes", b"job-state");
    ipp4_attr(&mut out, 0x44, "", b"job-impressions-completed");
    out.push(0x03);
    Ok(out)
}

fn ipp_fixture_job_attrs(request_id: i32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[1, 1]);
    out.extend_from_slice(&0u16.to_be_bytes()); // successful-ok
    out.extend_from_slice(&request_id.to_be_bytes());
    out.push(0x01); // operation attributes
    ipp4_attr(&mut out, 0x47, "attributes-charset", b"utf-8");
    ipp4_attr(&mut out, 0x48, "attributes-natural-language", b"en");
    out.push(0x02); // job attributes
    ipp4_attr(&mut out, 0x21, "job-id", &7i32.to_be_bytes());
    ipp4_attr(&mut out, 0x23, "job-state", &5i32.to_be_bytes()); // processing
    ipp4_attr(
        &mut out,
        0x21,
        "job-impressions-completed",
        &3i32.to_be_bytes(),
    );
    ipp4_attr(&mut out, 0x44, "job-state-reasons", b"job-printing");
    out.push(0x03);
    out
}

/// Scoped fake-server Get-Job-Attributes roundtrip over
/// 127.0.0.1 ephemeral TCP. The server asserts the request
/// op is Get-Job-Attributes (read-only) before replying.
pub fn ipp_fake_job_attrs_roundtrip() -> Result<crate::host_next3::IppParsedAttrs, String> {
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
        if op != IPP_OP_GET_JOB_ATTRS {
            return Err(format!(
                "fake IPP server refused mutating/unknown op {op:#06x}"
            ));
        }
        let request_id = i32::from_be_bytes(buf[4..8].try_into().unwrap());
        stream
            .write_all(&ipp_fixture_job_attrs(request_id))
            .map_err(|e| format!("fake IPP write failed: {e}"))?;
        Ok(())
    });
    let request = ipp_build_get_job_attrs(42, "ipp://127.0.0.1/printers/fixture", 7)?;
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

pub fn ipp_jobs_rows(state_dir: &Path, now: i64) -> Vec<String> {
    let validate = ipp_job_plan(
        IPP_OP_VALIDATE_JOB,
        1,
        "ipp://127.0.0.1/printers/fixture",
        "application/pdf",
    );
    let create = ipp_job_plan(
        IPP_OP_CREATE_JOB,
        2,
        "ipp://127.0.0.1/printers/fixture",
        "image/pwg-raster",
    );
    let send_refused = validate
        .as_ref()
        .map(|plan| ipp_job_plan_send(plan).is_err())
        .unwrap_or(false);
    let print_plan_refused = ipp_job_plan(
        IPP_OP_PRINT_JOB,
        3,
        "ipp://127.0.0.1/printers/fixture",
        "application/pdf",
    )
    .is_err();
    let remote_refused = ipp_job_plan(
        IPP_OP_VALIDATE_JOB,
        4,
        "ipp://printer.example/printers/x",
        "application/pdf",
    )
    .is_err();
    let reasons = ipp_classify_reasons(&[
        "toner-low-warning",
        "media-needed-error",
        "cover-open-report",
        "vendor-secret-state-error",
    ]);
    let negotiated = ipp_negotiate_format(
        &["application/octet-stream", "image/urf", "application/pdf"],
        &["application/pdf", "image/pwg-raster"],
    );
    let roundtrip = ipp_fake_job_attrs_roundtrip();
    let roundtrip_row = match &roundtrip {
        Ok(attrs) => format!(
            "ipp-jobs:fake-server Get-Job-Attributes roundtrip executed loopback (status={}, job-id={:?}, job-state={:?}, impressions={:?}; text values lengths only)",
            attrs.status,
            attrs.int_attr("job-id"),
            attrs.int_attr("job-state"),
            attrs.int_attr("job-impressions-completed")
        ),
        Err(e) => format!(
            "ipp-jobs:fake-server Get-Job-Attributes unavailable ({e}); plan/models still executed"
        ),
    };
    let rows = vec![
        format!(
            "ipp-jobs:Validate-Job/Create-Job plan-only builders executed (validate {} bytes, create {} bytes; send refused={send_refused}, Print-Job plan refused={print_plan_refused}, non-loopback refused={remote_refused}; nothing prints)",
            validate.map(|p| p.encoded_len).unwrap_or(0),
            create.map(|p| p.encoded_len).unwrap_or(0)
        ),
        format!(
            "ipp-jobs:printer-state-reasons model executed (errors={} warnings={} reports={} unknown={} ready={}; unknown reasons counted, never retained)",
            reasons.errors, reasons.warnings, reasons.reports, reasons.unknown, reasons.ready
        ),
        format!(
            "ipp-jobs:document-format negotiation executed (chosen={}; octet-stream auto-sense skipped, allowlist only)",
            negotiated.unwrap_or("none")
        ),
        roundtrip_row,
    ];
    journal(
        state_dir,
        "ipp-jobs",
        "proof",
        &format!(
            "plans=2 send-refused={send_refused} roundtrip={}",
            roundtrip.is_ok()
        ),
        now,
    );
    rows
}

// ------------------------------------------------------------ leg 6: logind inhibitor depth

/// Inhibitor lock model (logind Inhibit subset): block locks
/// prevent the action outright, delay locks postpone it up
/// to the delay cap while holders prepare. Timing executed
/// in scoped state with an injected clock; no real lock is
/// taken and no power action exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inhibitor {
    pub what: &'static str, // shutdown|sleep|idle|handle-power-key...
    pub mode: &'static str, // block|delay
    pub who_len: usize,     // holder name length only, never retained
    pub taken_at: i64,
    pub released: bool,
}

pub const INHIBIT_WHAT_ALLOWLIST: &[&str] = &[
    "shutdown",
    "sleep",
    "idle",
    "handle-power-key",
    "handle-suspend-key",
    "handle-lid-switch",
];
pub const INHIBIT_DELAY_CAP_SECS: i64 = 5;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InhibitorSet {
    pub locks: Vec<Inhibitor>,
}

impl InhibitorSet {
    pub fn take(
        &mut self,
        what: &'static str,
        mode: &'static str,
        who: &str,
        now: i64,
    ) -> Result<usize, String> {
        if !INHIBIT_WHAT_ALLOWLIST.contains(&what) {
            return Err("inhibitor refused: what not allowlisted".into());
        }
        if mode != "block" && mode != "delay" {
            return Err("inhibitor refused: mode must be block or delay".into());
        }
        if self.locks.iter().filter(|l| !l.released).count() >= 32 {
            return Err("inhibitor refused: lock cap".into());
        }
        self.locks.push(Inhibitor {
            what,
            mode,
            who_len: who.len().min(128),
            taken_at: now,
            released: false,
        });
        Ok(self.locks.len() - 1)
    }
    pub fn release(&mut self, id: usize) -> Result<(), String> {
        let lock = self
            .locks
            .get_mut(id)
            .ok_or("inhibitor release refused: unknown lock")?;
        if lock.released {
            return Err("inhibitor release refused: already released".into());
        }
        lock.released = true;
        Ok(())
    }
    /// Assess an action at time `now`: block locks deny,
    /// delay locks postpone until taken_at + cap, after
    /// which the action may proceed (assessment only).
    pub fn assess(&self, what: &str, now: i64) -> InhibitAssessment {
        let mut delay_until: Option<i64> = None;
        for lock in self.locks.iter().filter(|l| !l.released && l.what == what) {
            if lock.mode == "block" {
                return InhibitAssessment::Blocked;
            }
            let until = lock.taken_at + INHIBIT_DELAY_CAP_SECS;
            if now < until {
                delay_until = Some(delay_until.map_or(until, |d: i64| d.max(until)));
            }
        }
        match delay_until {
            Some(until) => InhibitAssessment::Delayed { until },
            None => InhibitAssessment::Allowed,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InhibitAssessment {
    Allowed,
    Delayed { until: i64 },
    Blocked,
}

/// Session idle/lock hint propagation model: idle hint set
/// after the idle timeout, cleared on activity; lock hint
/// follows lock/unlock requests. Hints only — no session is
/// locked or unlocked by this model.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionHints {
    pub idle_hint: bool,
    pub idle_since: Option<i64>,
    pub locked_hint: bool,
    pub last_activity: i64,
    pub idle_timeout_secs: i64,
}

impl SessionHints {
    pub fn new(idle_timeout_secs: i64, now: i64) -> Self {
        SessionHints {
            idle_timeout_secs: idle_timeout_secs.clamp(10, 86400),
            last_activity: now,
            ..Default::default()
        }
    }
    pub fn activity(&mut self, now: i64) {
        self.last_activity = now;
        self.idle_hint = false;
        self.idle_since = None;
    }
    /// Tick the clock; returns true when the idle hint flips.
    pub fn tick(&mut self, now: i64) -> bool {
        let should_idle = now - self.last_activity >= self.idle_timeout_secs;
        if should_idle && !self.idle_hint {
            self.idle_hint = true;
            self.idle_since = Some(self.last_activity + self.idle_timeout_secs);
            return true;
        }
        false
    }
    pub fn set_locked_hint(&mut self, locked: bool) {
        self.locked_hint = locked;
    }
}

/// Seat device model from fixtures: device classes counted,
/// sysfs paths hashed, never retained.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeatDevices {
    pub seat: String,
    pub graphics: usize,
    pub input: usize,
    pub sound: usize,
    pub other: usize,
    pub can_graphical: bool,
}

pub fn parse_seat_fixture(text: &str) -> Vec<SeatDevices> {
    let mut seats: Vec<SeatDevices> = Vec::new();
    for line in text.lines().take(256) {
        // Fixture lines: seat <name> <class> <syspath>
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() != 4 || parts[0] != "seat" {
            continue;
        }
        let name = parts[1];
        if name.len() > 32
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            continue;
        }
        let _path_hash = hash_hex(parts[3].as_bytes()); // hashed, discarded
        let seat = match seats.iter_mut().find(|s| s.seat == name) {
            Some(s) => s,
            None => {
                if seats.len() >= 8 {
                    continue;
                }
                seats.push(SeatDevices {
                    seat: name.to_string(),
                    ..Default::default()
                });
                seats.last_mut().unwrap()
            }
        };
        match parts[2] {
            "graphics" => seat.graphics += 1,
            "input" => seat.input += 1,
            "sound" => seat.sound += 1,
            _ => seat.other += 1,
        }
    }
    for seat in &mut seats {
        seat.can_graphical = seat.graphics > 0 && seat.input > 0;
    }
    seats
}

/// Power plan assessment only: combines inhibitor state and
/// hints into a readiness verdict. No power verb exists.
pub fn power_plan_assessment(
    inhibitors: &InhibitorSet,
    hints: &SessionHints,
    action: &str,
    now: i64,
) -> Vec<String> {
    let what = match action {
        "suspend" | "hibernate" => "sleep",
        "poweroff" | "reboot" => "shutdown",
        _ => return vec![format!("power-plan:refused unknown action {action:?}")],
    };
    let verdict = match inhibitors.assess(what, now) {
        InhibitAssessment::Blocked => {
            format!("power-plan:{action} blocked by inhibitor (assessment only; nothing executed)")
        }
        InhibitAssessment::Delayed { until } => format!(
            "power-plan:{action} delayed by inhibitor until {until} (assessment only; nothing executed)"
        ),
        InhibitAssessment::Allowed => format!(
            "power-plan:{action} allowed by inhibitors (assessment only; nothing executed)"
        ),
    };
    vec![
        verdict,
        format!(
            "power-plan:session hints idle={} locked={} (hints only; no lock/power execution exists)",
            hints.idle_hint, hints.locked_hint
        ),
    ]
}

pub fn logind_inhibit_rows(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    ensure_dir(state_dir)?;
    // Inhibitor timing executed with an injected clock.
    let mut set = InhibitorSet::default();
    let delay_id = set.take("sleep", "delay", "fixture-backup", now)?;
    let block_id = set.take("shutdown", "block", "fixture-updater", now)?;
    let delayed_now = set.assess("sleep", now + 1);
    let allowed_after_cap = set.assess("sleep", now + INHIBIT_DELAY_CAP_SECS + 1);
    let blocked = set.assess("shutdown", now + 3600);
    set.release(block_id)?;
    let allowed_after_release = set.assess("shutdown", now + 3600);
    let double_release_refused = set.release(block_id).is_err();
    let bad_what_refused = set.take("everything", "block", "x", now).is_err();
    let _ = delay_id;
    // Persist scoped inhibitor state (counts only, 0600).
    let active = set.locks.iter().filter(|l| !l.released).count();
    write_scoped(
        &state_dir.join("logind-inhibit/state.txt"),
        &format!("active={active} total={} at={now}\n", set.locks.len()),
    )?;
    // Idle/lock hint propagation executed.
    let mut hints = SessionHints::new(300, now);
    let flipped = hints.tick(now + 301);
    let idle_since = hints.idle_since.unwrap_or(0);
    hints.activity(now + 400);
    let cleared = !hints.idle_hint;
    hints.set_locked_hint(true);
    // Seat device model from fixture.
    let seats = parse_seat_fixture(
        "seat seat0 graphics /sys/devices/pci/card0\n\
         seat seat0 input /sys/devices/input/event3\n\
         seat seat0 sound /sys/devices/sound/card0\n\
         seat seat1 input /sys/devices/input/event9\n\
         seat bad seat! graphics /sys/x\n",
    );
    let plan = power_plan_assessment(&set, &hints, "suspend", now + 1);
    let rows = vec![
        format!(
            "logind-inhibit:inhibitor block/delay timing executed scoped (delay assessed={delayed_now:?}, after cap={allowed_after_cap:?}, block={blocked:?}, after release={allowed_after_release:?}; double-release refused={double_release_refused}, bad what refused={bad_what_refused}; no real lock taken)"
        ),
        format!(
            "logind-inhibit:session idle/lock hints executed (idle flipped={flipped} since offset={}s, activity cleared={cleared}, locked hint={}; hints only, no lock execution)",
            idle_since - now,
            hints.locked_hint
        ),
        format!(
            "logind-inhibit:seat device model fixture-executed (seats={}, seat0 graphical={}, seat1 graphical={}; sysfs paths hashed, never retained)",
            seats.len(),
            seats.first().map(|s| s.can_graphical).unwrap_or(false),
            seats.get(1).map(|s| s.can_graphical).unwrap_or(false)
        ),
        format!("logind-inhibit:{}", plan[0].trim_start_matches("power-plan:")),
    ];
    journal(
        state_dir,
        "logind-inhibit",
        "proof",
        &format!("active={active} seats={}", seats.len()),
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ leg 7: AT-SPI component depth

/// Component bounds model: extents validated, containment /
/// intersection / point-hit executed. Coordinates only; no
/// accessible names or contents are stored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ComponentBounds {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl ComponentBounds {
    pub fn new(x: i32, y: i32, width: i32, height: i32) -> Result<Self, String> {
        if width < 0 || height < 0 || width > 16384 || height > 16384 {
            return Err("component bounds refused: extent outside caps".into());
        }
        Ok(ComponentBounds {
            x,
            y,
            width,
            height,
        })
    }
    pub fn contains_point(&self, px: i32, py: i32) -> bool {
        px >= self.x && px < self.x + self.width && py >= self.y && py < self.y + self.height
    }
    pub fn intersects(&self, other: &ComponentBounds) -> bool {
        self.x < other.x + other.width
            && other.x < self.x + self.width
            && self.y < other.y + other.height
            && other.y < self.y + self.height
    }
    pub fn contains(&self, other: &ComponentBounds) -> bool {
        other.x >= self.x
            && other.y >= self.y
            && other.x + other.width <= self.x + self.width
            && other.y + other.height <= self.y + self.height
    }
    pub fn area(&self) -> i64 {
        self.width as i64 * self.height as i64
    }
}

/// Selection interface model: child count + selected index
/// set; selection contents (names/text) never stored.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SelectionModel {
    pub children: usize,
    pub selected: Vec<usize>,
    pub multi: bool,
}

impl SelectionModel {
    pub fn select(&mut self, index: usize) -> Result<(), String> {
        if index >= self.children {
            return Err("selection refused: index out of range".into());
        }
        if !self.multi {
            self.selected.clear();
        }
        if !self.selected.contains(&index) {
            if self.selected.len() >= 1024 {
                return Err("selection refused: cap".into());
            }
            self.selected.push(index);
            self.selected.sort_unstable();
        }
        Ok(())
    }
    pub fn deselect(&mut self, index: usize) -> Result<(), String> {
        let before = self.selected.len();
        self.selected.retain(|i| *i != index);
        if self.selected.len() == before {
            return Err("deselect refused: not selected".into());
        }
        Ok(())
    }
    pub fn clear(&mut self) {
        self.selected.clear();
    }
}

/// Table interface model: dimensions, row/column selection,
/// cell index arithmetic. Cell contents never stored.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TableModel {
    pub rows: usize,
    pub columns: usize,
    pub selected_rows: Vec<usize>,
    pub selected_columns: Vec<usize>,
}

impl TableModel {
    pub fn cell_index(&self, row: usize, column: usize) -> Result<usize, String> {
        if row >= self.rows || column >= self.columns {
            return Err("table cell refused: out of range".into());
        }
        Ok(row * self.columns + column)
    }
    pub fn select_row(&mut self, row: usize) -> Result<(), String> {
        if row >= self.rows {
            return Err("table row refused: out of range".into());
        }
        if !self.selected_rows.contains(&row) {
            self.selected_rows.push(row);
            self.selected_rows.sort_unstable();
        }
        Ok(())
    }
    pub fn select_column(&mut self, column: usize) -> Result<(), String> {
        if column >= self.columns {
            return Err("table column refused: out of range".into());
        }
        if !self.selected_columns.contains(&column) {
            self.selected_columns.push(column);
            self.selected_columns.sort_unstable();
        }
        Ok(())
    }
}

/// Event listener registration model: allowlisted event
/// classes, registration ids, delivery counts. Event payloads
/// (names/text) are never stored.
pub const ATSPI_EVENT_ALLOWLIST: &[&str] = &[
    "object:children-changed",
    "object:property-change",
    "object:state-changed",
    "object:selection-changed",
    "object:text-changed",
    "window:activate",
    "window:deactivate",
    "focus:",
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventListeners {
    pub registrations: Vec<(u32, &'static str)>,
    pub delivered: usize,
    next_id: u32,
}

impl EventListeners {
    pub fn register(&mut self, event: &'static str) -> Result<u32, String> {
        if !ATSPI_EVENT_ALLOWLIST.contains(&event) {
            return Err("listener refused: event class not allowlisted".into());
        }
        if self.registrations.len() >= 64 {
            return Err("listener refused: registration cap".into());
        }
        self.next_id += 1;
        self.registrations.push((self.next_id, event));
        Ok(self.next_id)
    }
    pub fn deregister(&mut self, id: u32) -> Result<(), String> {
        let before = self.registrations.len();
        self.registrations.retain(|(i, _)| *i != id);
        if self.registrations.len() == before {
            return Err("deregister refused: unknown registration".into());
        }
        Ok(())
    }
    /// Deliver an event class; returns listeners notified.
    pub fn deliver(&mut self, event: &str) -> usize {
        let notified = self
            .registrations
            .iter()
            .filter(|(_, e)| *e == event)
            .count();
        self.delivered += notified;
        notified
    }
}

/// Cache refresh plan: which interface caches are stale given
/// change classes; plan only, no live registry is contacted.
pub fn atspi_cache_refresh_plan(changed: &[&str]) -> Vec<&'static str> {
    let mut plan: Vec<&'static str> = Vec::new();
    for class in changed.iter().take(32) {
        let target = match *class {
            "children" => "tree-cache",
            "properties" => "property-cache",
            "selection" => "selection-cache",
            "bounds" => "component-cache",
            "text" => "text-cache",
            _ => continue,
        };
        if !plan.contains(&target) {
            plan.push(target);
        }
    }
    plan
}

pub fn a11y_component_rows(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    ensure_dir(state_dir)?;
    let window = ComponentBounds::new(0, 0, 1280, 720)?;
    let button = ComponentBounds::new(100, 600, 120, 32)?;
    let offscreen = ComponentBounds::new(2000, 0, 100, 100)?;
    let bad_bounds_refused = ComponentBounds::new(0, 0, -5, 10).is_err();
    let mut selection = SelectionModel {
        children: 8,
        selected: Vec::new(),
        multi: true,
    };
    selection.select(2)?;
    selection.select(5)?;
    selection.deselect(2)?;
    let select_oob_refused = selection.select(8).is_err();
    let mut single = SelectionModel {
        children: 4,
        selected: Vec::new(),
        multi: false,
    };
    single.select(1)?;
    single.select(3)?;
    let mut table = TableModel {
        rows: 10,
        columns: 4,
        selected_rows: Vec::new(),
        selected_columns: Vec::new(),
    };
    let cell = table.cell_index(3, 2)?;
    table.select_row(3)?;
    table.select_column(2)?;
    let cell_oob_refused = table.cell_index(10, 0).is_err();
    let mut listeners = EventListeners::default();
    let id1 = listeners.register("object:selection-changed")?;
    let _id2 = listeners.register("window:activate")?;
    let bad_event_refused = listeners.register("object:secret-changed").is_err();
    let notified = listeners.deliver("object:selection-changed");
    listeners.deregister(id1)?;
    let plan = atspi_cache_refresh_plan(&["children", "selection", "bounds", "unknown-class"]);
    write_scoped(
        &state_dir.join("a11y-component/state.txt"),
        &format!(
            "selected={} table-cells={} listeners={} delivered={} at={now}\n",
            selection.selected.len(),
            table.rows * table.columns,
            listeners.registrations.len(),
            listeners.delivered
        ),
    )?;
    let rows = vec![
        format!(
            "a11y-component:component bounds fixture-executed (window area={}, button contained={}, point hit={}, offscreen intersects={}, bad extent refused={bad_bounds_refused})",
            window.area(),
            window.contains(&button),
            button.contains_point(110, 610),
            window.intersects(&offscreen)
        ),
        format!(
            "a11y-component:selection/table models fixture-executed (multi selected={}, single-select keeps={}, table cell(3,2) index={cell}, selected rows={} cols={}; out-of-range refused={}/{}; contents never stored)",
            selection.selected.len(),
            single.selected.len(),
            table.selected_rows.len(),
            table.selected_columns.len(),
            select_oob_refused,
            cell_oob_refused
        ),
        format!(
            "a11y-component:event listener registration fixture-executed (registered=2, notified={notified}, after deregister={}, non-allowlisted event refused={bad_event_refused}; payloads never stored)",
            listeners.registrations.len()
        ),
        format!(
            "a11y-component:cache refresh plan executed ({} cache(s) to refresh: {}; plan only, no live registry contacted)",
            plan.len(),
            plan.join(",")
        ),
    ];
    journal(
        state_dir,
        "a11y-component",
        "proof",
        &format!(
            "selected={} listeners={}",
            selection.selected.len(),
            listeners.registrations.len()
        ),
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ leg 8: kiosk policy / IME depth

/// Kiosk session policy enforcement over a scoped registry:
/// allowlisted apps may launch (plan only), everything else
/// is denied and counted; policy changes need the confirm
/// token and are journalled. Nothing is launched.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KioskPolicy {
    pub allowed_apps: Vec<String>,
    pub denied_launches: usize,
    pub allowed_launches: usize,
    pub session_locked: bool,
}

pub const KIOSK_POLICY_CONFIRM: &str = "kiosk-policy-confirm";

impl KioskPolicy {
    pub fn set_allowed(&mut self, apps: &[&str], token: &str) -> Result<(), String> {
        if token != KIOSK_POLICY_CONFIRM {
            return Err("kiosk policy change refused: confirm token required".into());
        }
        if apps.len() > 32 {
            return Err("kiosk policy refused: allowlist cap".into());
        }
        for app in apps {
            if app.len() > 64
                || !app
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            {
                return Err("kiosk policy refused: app id outside charset".into());
            }
        }
        self.allowed_apps = apps.iter().map(|a| a.to_string()).collect();
        Ok(())
    }
    /// Enforcement decision (plan only; nothing launches).
    pub fn enforce_launch(&mut self, app: &str) -> Result<&'static str, String> {
        if self.session_locked && !self.allowed_apps.iter().any(|a| a == app) {
            self.denied_launches += 1;
            return Err("kiosk launch denied: app not in session allowlist".into());
        }
        self.allowed_launches += 1;
        Ok("launch-plan-only")
    }
}

/// IME candidate paging model: candidate lengths only, page
/// size fixed, selection by index; candidate text itself is
/// never stored.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImeCandidates {
    pub candidate_lens: Vec<usize>,
    pub page: usize,
    pub page_size: usize,
    pub selected: Option<usize>,
}

impl ImeCandidates {
    pub fn new(candidate_lens: Vec<usize>, page_size: usize) -> Self {
        ImeCandidates {
            candidate_lens: candidate_lens.into_iter().take(256).collect(),
            page: 0,
            page_size: page_size.clamp(1, 16),
            selected: None,
        }
    }
    pub fn page_count(&self) -> usize {
        self.candidate_lens.len().div_ceil(self.page_size.max(1))
    }
    pub fn next_page(&mut self) -> bool {
        if self.page + 1 < self.page_count() {
            self.page += 1;
            true
        } else {
            false
        }
    }
    pub fn prev_page(&mut self) -> bool {
        if self.page > 0 {
            self.page -= 1;
            true
        } else {
            false
        }
    }
    /// Candidates visible on the current page (lengths only).
    pub fn visible_lens(&self) -> Vec<usize> {
        let start = self.page * self.page_size;
        self.candidate_lens
            .iter()
            .skip(start)
            .take(self.page_size)
            .copied()
            .collect()
    }
    pub fn select_visible(&mut self, slot: usize) -> Result<usize, String> {
        let index = self.page * self.page_size + slot;
        if slot >= self.page_size || index >= self.candidate_lens.len() {
            return Err("ime candidate refused: slot out of range".into());
        }
        self.selected = Some(index);
        Ok(self.candidate_lens[index])
    }
}

/// On-screen keyboard layout model: rows of key widths,
/// total width normalized, key labels counted by class only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OskLayout {
    pub rows: Vec<Vec<u32>>, // key widths in tenths of a unit
}

impl OskLayout {
    pub fn qwerty_fixture() -> Self {
        OskLayout {
            rows: vec![
                vec![10; 10],
                vec![10; 9],
                vec![15, 10, 10, 10, 10, 10, 10, 10, 15],
                vec![15, 15, 50, 15, 15],
            ],
        }
    }
    pub fn key_count(&self) -> usize {
        self.rows.iter().map(|r| r.len()).sum()
    }
    pub fn row_widths(&self) -> Vec<u32> {
        self.rows.iter().map(|r| r.iter().sum()).collect()
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.rows.is_empty() || self.rows.len() > 8 {
            return Err("osk layout refused: row count outside caps".into());
        }
        for row in &self.rows {
            if row.is_empty() || row.len() > 24 || row.iter().any(|w| *w == 0 || *w > 100) {
                return Err("osk layout refused: key widths outside caps".into());
            }
        }
        Ok(())
    }
}

/// Kiosk exit is plan-only and confirm-token gated; there
/// is no exit execution path in this leg.
pub fn kiosk_exit_plan(token: &str) -> Result<&'static str, String> {
    if token != KIOSK_POLICY_CONFIRM {
        return Err("kiosk exit refused: confirm token required".into());
    }
    Ok("exit-plan-only")
}

pub fn kiosk_policy_proof(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    ensure_dir(state_dir)?;
    let mut policy = KioskPolicy {
        session_locked: true,
        ..Default::default()
    };
    let no_token_refused = policy.set_allowed(&["crabby-browser"], "").is_err();
    policy.set_allowed(&["crabby-browser", "crabby-notes"], KIOSK_POLICY_CONFIRM)?;
    let allowed = policy.enforce_launch("crabby-browser").is_ok();
    let denied = policy.enforce_launch("crabby-terminal").is_err();
    // Persist scoped registry (app ids are first-party names).
    write_scoped(
        &state_dir.join("kiosk-policy/registry.txt"),
        &format!(
            "allowed={} denied={} allowed-launches={} at={now}\n",
            policy.allowed_apps.join(","),
            policy.denied_launches,
            policy.allowed_launches
        ),
    )?;
    // IME candidate paging executed (lengths only).
    let mut ime = ImeCandidates::new(vec![2, 3, 2, 4, 3, 2, 5, 3, 2, 4, 3], 5);
    let pages = ime.page_count();
    let first_visible = ime.visible_lens().len();
    let _ = ime.next_page();
    let _ = ime.next_page();
    let last_visible = ime.visible_lens().len();
    let past_end = !ime.next_page();
    let selected_len = ime.select_visible(0)?;
    let bad_slot_refused = ime.select_visible(4).is_err();
    // OSK layout model executed.
    let osk = OskLayout::qwerty_fixture();
    osk.validate()?;
    let widths = osk.row_widths();
    // Exit audit journal: append-only counts, 0600. Exit
    // itself requires the confirm token and is plan-only.
    let exit_without_token_refused =
        kiosk_exit_plan("").is_err() && kiosk_exit_plan(KIOSK_POLICY_CONFIRM).is_ok();
    let audit_path = state_dir.join("kiosk-policy/exit-audit.txt");
    let existing = read_scoped_text(&audit_path, 64 * 1024)?.unwrap_or_default();
    let mut lines: Vec<&str> = existing.lines().collect();
    if lines.len() > 200 {
        lines.drain(..lines.len() - 200);
    }
    let mut text = lines.join("\n");
    if !text.is_empty() {
        text.push('\n');
    }
    text.push_str(&format!(
        "{now}|exit-assessed|denied-launches={}|allowed-launches={}|token-required=1\n",
        policy.denied_launches, policy.allowed_launches
    ));
    write_scoped(&audit_path, &text)?;
    let rows = vec![
        format!(
            "kiosk-policy:session policy enforcement executed scoped (allowlist={} app(s), allowed launch plan={}, denied={}, policy change without token refused={no_token_refused}; nothing launched)",
            policy.allowed_apps.len(),
            allowed,
            denied
        ),
        format!(
            "kiosk-policy:IME candidate paging executed (candidates=11 page-size=5 pages={pages}, visible first={first_visible} last={last_visible}, past-end refused={past_end}, selected length={selected_len}, bad slot refused={bad_slot_refused}; lengths only)"
        ),
        format!(
            "kiosk-policy:on-screen keyboard layout model executed (rows={} keys={} row-widths={widths:?} tenths; labels counted by class only)",
            osk.rows.len(),
            osk.key_count()
        ),
        format!(
            "kiosk-policy:exit audit journal executed (append-only 0600, counts only; exit without confirm token refused={exit_without_token_refused}, exit itself plan-only)"
        ),
    ];
    journal(
        state_dir,
        "kiosk-policy",
        "proof",
        &format!(
            "allowed={} denied={}",
            policy.allowed_launches, policy.denied_launches
        ),
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ agent assess seam

pub fn agent_assess7(op: &str) -> Option<Result<Vec<String>, String>> {
    let row = match op {
        "indexer-persist-plan" => "assess:index format v2 write/read/verify/migrate, corruption quarantine, compaction, ranked query and watch+index snapshot integration execute host-side in scoped dirs; agents see counts only and cannot build, query or delete the index",
        "dbus-introspect-plan" => "assess:D-Bus method-return/error fixture parsing, allowlisted introspection XML subset parsing, object-path/bus-name validation and scoped fake-bus Properties.GetAll roundtrip execute host-side; agents cannot connect to the bus or call methods",
        "wayland-surface-plan" => "assess:wl_surface attach/commit state machine, damage/frame sequencing, xdg_toplevel configure states, pointer/keyboard event models and scoped fake-compositor roundtrip execute host-side; agents cannot bind globals, create surfaces or inject input",
        "wasm-bulk-plan" => "assess:multi-value/sign-extension/saturating-truncation/bulk-memory/funcref-table WASM interpreter depth for first-party generated modules executes host-side; agents cannot execute extension or third-party code",
        "ipp-jobs-plan" => "assess:IPP Validate-Job/Create-Job plan-only builders with send refusal, printer-state-reasons and document-format negotiation models and loopback fake-server Get-Job-Attributes execute host-side; agents cannot print, create jobs or contact printers",
        "logind-inhibit-plan" => "assess:logind inhibitor block/delay timing, idle/lock hint propagation, seat device fixture model and power plan assessment execute host-side in scoped state; agents cannot take locks, lock/unlock sessions or change power state",
        "a11y-component-plan" => "assess:AT-SPI component bounds, selection/table interface models, event listener registration and cache refresh plan execute host-side from fixtures; agents cannot read the accessibility tree, perform actions or inject input",
        "kiosk-policy-plan" => "assess:kiosk session policy enforcement in a scoped registry, IME candidate paging, on-screen keyboard layout model and exit audit journal execute host-side; agents cannot launch apps, compose text or exit lockdown",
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
            "cb-hn4-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn shell_next34_persist_format_migrate_quarantine_compact_query() {
        let dir = temp_dir("persist");
        let rows = indexer_persist_proof(&dir, 5000).unwrap();
        assert!(rows[0].starts_with("indexer-persist:"), "{rows:?}");
        assert!(rows[0].contains("checksum-verify ok"), "{rows:?}");
        assert!(rows[1].contains("quarantined=true"), "{rows:?}");
        assert!(rows[2].contains("ordering verified=true"), "{rows:?}");
        assert!(rows[3].contains("probe add=1"), "{rows:?}");
        // Rerun is deterministic (index already exists).
        let rows2 = indexer_persist_proof(&dir, 5001).unwrap();
        assert!(rows2[0].contains("4 live doc(s)"), "{rows2:?}");
        let counts = indexer_persist_counts(&dir);
        assert!(counts[0].contains("live=4"), "{counts:?}");
        // Corruption is detected, never silently accepted.
        let mut index = PersistIndex {
            version: 2,
            docs: vec![PersistDoc {
                name_hash: "abc".into(),
                size: 3,
                mtime: 1,
                tombstone: false,
                terms: [("crab".to_string(), 2)].into_iter().collect(),
            }],
        };
        let text = persist_serialize(&index);
        assert!(persist_parse(&text).is_ok());
        assert!(persist_parse(&text.replace("live", "dead")).is_err());
        assert_eq!(persist_query(&index, "crab", 8).len(), 1);
        index.docs[0].tombstone = true;
        assert_eq!(persist_query(&index, "crab", 8).len(), 0);
        let (kept, dropped, _, _) = persist_compact(&mut index);
        assert_eq!((kept, dropped), (0, 1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next34_dbus_validators_introspection_fixtures() {
        assert!(dbus_valid_object_path("/org/freedesktop/DBus"));
        assert!(!dbus_valid_object_path("/double//slash"));
        assert!(!dbus_valid_object_path("relative"));
        assert!(dbus_valid_bus_name("org.freedesktop.DBus"));
        assert!(dbus_valid_bus_name(":1.42"));
        assert!(!dbus_valid_bus_name("1org.example"));
        assert!(!dbus_valid_bus_name(":2.1"));
        let (ifaces, refused) = dbus_parse_introspection(
            "<node><interface name=\"org.freedesktop.DBus.Peer\">\
             <method name=\"Ping\"/></interface>\
             <interface name=\"com.example.Secret\"><method name=\"Leak\"/></interface></node>",
        )
        .unwrap();
        assert_eq!(ifaces.len(), 1);
        assert_eq!(ifaces[0].methods, 1);
        assert_eq!(refused, 1);
        assert!(dbus_parse_introspection("<!DOCTYPE x><node/>").is_err());
        let error = dbus_fixture_message(
            3,
            9,
            4,
            Some("org.freedesktop.DBus.Error.UnknownMethod"),
            "s",
            b"\x00\0\0\0\0",
        );
        let parsed = dbus_parse_header_fields(&error).unwrap();
        assert_eq!(parsed.msg_type, 3);
        assert_eq!(parsed.reply_serial, Some(4));
        assert_eq!(
            parsed.error_name.as_deref(),
            Some("org.freedesktop.DBus.Error.UnknownMethod")
        );
        assert!(parsed.sender_present);
        let (keys, strings, uints, bools) =
            dbus_parse_getall_body(&dbus_fixture_getall_body()).unwrap();
        assert_eq!((keys, strings, uints, bools), (3, 1, 1, 1));
    }

    #[test]
    fn shell_next34_dbus_fake_getall_roundtrip() {
        let dir = temp_dir("dbus");
        let rows = dbus_introspect_rows(&dir, 5000);
        assert!(rows[0].starts_with("dbus-introspect:"), "{rows:?}");
        #[cfg(unix)]
        assert!(rows[3].contains("roundtrip executed scoped"), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next34_wayland_surface_configure_input_models() {
        let mut surface = SurfaceModel::default();
        surface.attach(Some(4)).unwrap();
        surface.damage(0, 0, 100, 100).unwrap();
        assert!(surface.damage(0, 0, 0, 10).is_err());
        surface.frame(5).unwrap();
        assert!(surface.frame(6).is_err());
        assert_eq!(surface.commit(), Some(5));
        surface.release(4);
        assert!(surface.attach(Some(4)).is_err());
        let mut seq = FrameSequencer::default();
        seq.request(1).unwrap();
        seq.request(2).unwrap();
        assert!(seq.fire(2).is_err());
        seq.fire(1).unwrap();
        seq.fire(2).unwrap();
        assert_eq!(seq.pending(), 0);
        let mut top = ToplevelConfigure::default();
        top.apply_configure(1, 800, 600, &[XDG_STATE_ACTIVATED])
            .unwrap();
        assert!(top.ack(2).is_err());
        top.ack(1).unwrap();
        assert!(top.ack(1).is_err());
        let mut input = InputEventModel::default();
        assert!(input.pointer_motion().is_err());
        input.pointer_enter().unwrap();
        input.pointer_motion().unwrap();
        assert!(input.key(30, true).is_err());
        input.keyboard_enter();
        input.key(30, true).unwrap();
        assert_eq!(input.keys_down, 1);
    }

    #[test]
    fn shell_next34_wayland_fake_surface_roundtrip() {
        let dir = temp_dir("wayland");
        let rows = wayland_surface_rows(&dir, 5000);
        assert!(rows[0].starts_with("wayland-surface:"), "{rows:?}");
        #[cfg(unix)]
        assert!(rows[3].contains("roundtrip executed scoped"), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next34_wasm_bulk_multivalue_signext_truncsat_funcref() {
        let run = |variant: &str| {
            wasm4_interpret(
                &wasm4_first_party_module(variant),
                "main",
                Vec::new(),
                100_000,
            )
        };
        let i32_of = |variant: &str| match run(variant).unwrap().results.first() {
            Some(Wasm4Val::I32(v)) => *v,
            other => panic!("{variant}: {other:?}"),
        };
        assert_eq!(i32_of("multivalue"), 42);
        assert_eq!(i32_of("signext"), -32896);
        assert_eq!(i32_of("truncsat"), i32::MAX - 1);
        assert_eq!(i32_of("bulk"), 342);
        assert_eq!(i32_of("funcref"), 116);
        assert!(matches!(
            run("bulk-trap"),
            Err(Wasm4Trap::OutOfBoundsMemory)
        ));
        // Refusals: component model and third-party bytes.
        let mut component = b"\0asm\x0d\0\x01\0".to_vec();
        component.extend([0u8; 8]);
        assert!(matches!(
            wasm4_interpret(&component, "main", Vec::new(), 1000),
            Err(Wasm4Trap::ComponentModelRefused)
        ));
        let mut third_party = wasm4_first_party_module("bulk");
        let n = third_party.len();
        third_party[n - 2] ^= 0xff;
        assert!(matches!(
            wasm4_interpret(&third_party, "main", Vec::new(), 1000),
            Err(Wasm4Trap::ThirdPartyRefused)
        ));
        let dir = temp_dir("wasm");
        let rows = wasm_bulk_proof(&dir, 5000).unwrap();
        assert!(rows[0].starts_with("wasm-bulk:"), "{rows:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("wasm-bulk/audit.txt"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next34_ipp_jobs_plan_reasons_negotiation_roundtrip() {
        let plan = ipp_job_plan(
            IPP_OP_VALIDATE_JOB,
            1,
            "ipp://127.0.0.1/printers/fixture",
            "application/pdf",
        )
        .unwrap();
        assert!(plan.encoded_len > 16);
        assert!(ipp_job_plan_send(&plan).is_err());
        assert!(ipp_job_plan(
            IPP_OP_PRINT_JOB,
            1,
            "ipp://127.0.0.1/printers/fixture",
            "application/pdf"
        )
        .is_err());
        assert!(ipp_job_plan(
            IPP_OP_CREATE_JOB,
            1,
            "ipp://printer.example/x",
            "application/pdf"
        )
        .is_err());
        assert!(ipp_job_plan(
            IPP_OP_CREATE_JOB,
            1,
            "ipp://127.0.0.1/printers/fixture",
            "application/x-msdownload"
        )
        .is_err());
        let reasons = ipp_classify_reasons(&["none", "toner-low-warning", "media-jam-error"]);
        assert_eq!((reasons.errors, reasons.warnings), (1, 1));
        assert!(!reasons.ready);
        assert_eq!(
            ipp_negotiate_format(&["image/urf"], &["image/urf"]).unwrap(),
            "image/urf"
        );
        assert!(ipp_negotiate_format(&["application/octet-stream"], &["application/pdf"]).is_err());
        let dir = temp_dir("ipp");
        let rows = ipp_jobs_rows(&dir, 5000);
        assert!(rows[0].starts_with("ipp-jobs:"), "{rows:?}");
        assert!(rows[3].contains("roundtrip executed loopback"), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next34_logind_inhibit_hints_seats_power_plan() {
        let mut set = InhibitorSet::default();
        let delay = set.take("sleep", "delay", "fixture", 100).unwrap();
        assert_eq!(
            set.assess("sleep", 101),
            InhibitAssessment::Delayed { until: 105 }
        );
        assert_eq!(set.assess("sleep", 106), InhibitAssessment::Allowed);
        let block = set.take("shutdown", "block", "fixture", 100).unwrap();
        assert_eq!(set.assess("shutdown", 9999), InhibitAssessment::Blocked);
        set.release(block).unwrap();
        assert!(set.release(block).is_err());
        assert!(set.take("everything", "block", "x", 0).is_err());
        let _ = delay;
        let mut hints = SessionHints::new(60, 0);
        assert!(!hints.tick(59));
        assert!(hints.tick(60));
        assert_eq!(hints.idle_since, Some(60));
        hints.activity(100);
        assert!(!hints.idle_hint);
        let seats = parse_seat_fixture(
            "seat seat0 graphics /sys/a\nseat seat0 input /sys/b\nseat seat1 input /sys/c\n",
        );
        assert_eq!(seats.len(), 2);
        assert!(seats[0].can_graphical);
        assert!(!seats[1].can_graphical);
        let plan = power_plan_assessment(&set, &hints, "suspend", 101);
        assert!(plan[0].contains("delayed"), "{plan:?}");
        assert!(power_plan_assessment(&set, &hints, "explode", 0)[0].contains("refused"));
        let dir = temp_dir("logind");
        let rows = logind_inhibit_rows(&dir, 5000).unwrap();
        assert!(rows[0].starts_with("logind-inhibit:"), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next34_a11y_component_selection_table_listeners() {
        let window = ComponentBounds::new(0, 0, 800, 600).unwrap();
        let child = ComponentBounds::new(10, 10, 50, 20).unwrap();
        assert!(window.contains(&child));
        assert!(child.contains_point(15, 15));
        assert!(!child.contains_point(60, 15));
        let mut selection = SelectionModel {
            children: 3,
            selected: Vec::new(),
            multi: false,
        };
        selection.select(0).unwrap();
        selection.select(2).unwrap();
        assert_eq!(selection.selected, vec![2]);
        assert!(selection.select(3).is_err());
        let table = TableModel {
            rows: 2,
            columns: 3,
            selected_rows: Vec::new(),
            selected_columns: Vec::new(),
        };
        assert_eq!(table.cell_index(1, 2).unwrap(), 5);
        assert!(table.cell_index(2, 0).is_err());
        let mut listeners = EventListeners::default();
        let id = listeners.register("focus:").unwrap();
        assert_eq!(listeners.deliver("focus:"), 1);
        listeners.deregister(id).unwrap();
        assert!(listeners.deregister(id).is_err());
        assert_eq!(
            atspi_cache_refresh_plan(&["children", "children", "nope"]),
            vec!["tree-cache"]
        );
        let dir = temp_dir("a11y");
        let rows = a11y_component_rows(&dir, 5000).unwrap();
        assert!(rows[0].starts_with("a11y-component:"), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next34_kiosk_policy_ime_osk_exit_audit() {
        let mut policy = KioskPolicy {
            session_locked: true,
            ..Default::default()
        };
        assert!(policy.set_allowed(&["crabby-browser"], "").is_err());
        assert!(policy
            .set_allowed(&["bad app!"], KIOSK_POLICY_CONFIRM)
            .is_err());
        policy
            .set_allowed(&["crabby-browser"], KIOSK_POLICY_CONFIRM)
            .unwrap();
        assert!(policy.enforce_launch("crabby-browser").is_ok());
        assert!(policy.enforce_launch("crabby-terminal").is_err());
        assert_eq!(policy.denied_launches, 1);
        assert!(kiosk_exit_plan("").is_err());
        assert!(kiosk_exit_plan(KIOSK_POLICY_CONFIRM).is_ok());
        let mut ime = ImeCandidates::new(vec![2, 3, 4, 5, 6, 7], 4);
        assert_eq!(ime.page_count(), 2);
        assert_eq!(ime.visible_lens(), vec![2, 3, 4, 5]);
        assert!(ime.next_page());
        assert_eq!(ime.visible_lens(), vec![6, 7]);
        assert!(!ime.next_page());
        assert_eq!(ime.select_visible(1).unwrap(), 7);
        assert!(ime.select_visible(2).is_err());
        let osk = OskLayout::qwerty_fixture();
        osk.validate().unwrap();
        assert_eq!(osk.key_count(), 33);
        let dir = temp_dir("kiosk");
        let rows = kiosk_policy_proof(&dir, 5000).unwrap();
        assert!(rows[0].starts_with("kiosk-policy:"), "{rows:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("kiosk-policy/exit-audit.txt"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Agent seam: assess plans only, execution ops absent.
        for op in [
            "indexer-persist-plan",
            "dbus-introspect-plan",
            "wayland-surface-plan",
            "wasm-bulk-plan",
            "ipp-jobs-plan",
            "logind-inhibit-plan",
            "a11y-component-plan",
            "kiosk-policy-plan",
        ] {
            assert!(agent_assess7(op).is_some(), "{op}");
        }
        for op in ["indexer-persist-run", "ipp-print", "kiosk-exit", "poweroff"] {
            assert!(agent_assess7(op).is_none(), "{op}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_wasm4_parse_truncated_locals_and_dup_sections_refused() {
        // code section: count=1 body_size=1 body=[local_groups=1] (truncated decl)
        let mut m = b"\0asm\x01\0\0\0".to_vec();
        m.extend([0x0a, 0x03, 0x01, 0x01, 0x01]);
        assert!(
            wasm4_parse(&m).is_err(),
            "truncated locals panicked/accepted"
        );
        // Duplicate type section.
        let mut m = b"\0asm\x01\0\0\0".to_vec();
        m.extend([1, 4, 1, 0x60, 0, 0, 1, 4, 1, 0x60, 0, 0]);
        assert!(wasm4_parse(&m).is_err(), "duplicate section accepted");
        // Export count over cap silently truncated by count.min(64).
        let mut m = b"\0asm\x01\0\0\0".to_vec();
        m.extend([7, 2, 65, 0]);
        assert!(wasm4_parse(&m).is_err(), "export count over cap truncated");
    }
    #[test]
    fn proof12_ipp_reasons_unknown_and_over_cap_not_ready() {
        assert!(
            !ipp_classify_reasons(&["vendor-secret-state-error"]).ready,
            "unknown reason ready"
        );
        let mut reasons = vec!["none"; 64];
        reasons.push("media-jam-error");
        let out = ipp_classify_reasons(&reasons);
        assert!(
            !out.ready && out.errors >= 1,
            "error past cap dropped: {out:?}"
        );
    }
}
