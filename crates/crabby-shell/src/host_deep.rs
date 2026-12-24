//! Host-leg depth executors (shell-next30): second depth
//! layer over the shell-next28/29 host legs. Seven legs,
//! each executed for real where provable offline / on this
//! host, modelled or fixture-based where labelled, and
//! honestly unavailable where the host service is absent:
//!
//! 1. Indexer depth: scoped v2 index with mtime/size/hash
//!    change detection, rename detection (same hash, new
//!    path), tombstones for removals, compaction execution,
//!    term-frequency + recency ranked query, integrity
//!    verify (re-hash vs index) and a rebuild-plan execution
//!    in the scoped dir. Queries are never journalled; the
//!    agent form is counts only.
//! 2. D-Bus read-only client: own-code pure-Rust wire
//!    subset over a Unix socket (AUTH EXTERNAL, Hello,
//!    ListNames, GetNameOwner for org.freedesktop.DBus
//!    only) with strict caps/timeouts and counts-only
//!    redaction. No mutating method call exists. Absent
//!    bus = unavailable, never fake-healthy. No new
//!    dependency: the subset is small enough to own, which
//!    keeps the pure-Rust audited-dep policy intact.
//! 3. CUPS IPP read-only: IPP Get-Printer-Attributes /
//!    Get-Jobs request encoding and response parsing
//!    executed over recorded-shape fixtures, plus a
//!    localhost-only (127.0.0.1:631) socket connect probe.
//!    No IPP is sent live, nothing prints/cancels, printer
//!    and job names are counted, never returned.
//! 4. Extension runtime depth: WASM module validation
//!    model (magic/version/section walk, component-model
//!    marker refused as unsupported), manifest validation,
//!    and an in-process capability gate executed for
//!    first-party test modules only: declared vs granted
//!    vs attempted, deny-by-default, fuel/memory counter
//!    caps, revocation enforced in the gate. Third-party
//!    code still never executes.
//! 5. Compositor protocol depth: Wayland/X11 socket stat
//!    depth, wl_display handshake message encode/parse over
//!    a recorded fixture, DRM connector mode counts from
//!    sysfs (counts only, no serials), and window sync
//!    diff execution against scoped state.
//! 6. Session depth: logind seat/session property parsing
//!    from recorded fixtures plus live read-only counts
//!    where present, idle/inhibitor model execution in
//!    scoped state, lock/session action journal. No
//!    power/session execution exists.
//! 7. Accessibility depth: AT-SPI registry model execution
//!    (app-tree counts from a recorded fixture),
//!    screen-reader announcement queue model, and
//!    magnification/focus tracking model in scoped state.
//!    No typed content is accepted or stored.
//!
//! Safety: scoped dirs only (absolute, no parent
//! components, symlinks refused), fixed allowlists, caps
//! and timeouts on every socket/file read, counts-only
//! journal/agent forms, network limited to a 127.0.0.1
//! connect probe. Agent seam is plan/assess only; no
//! credential/unlock/power/print/extension-execute verb
//! or CLI op exists.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::host_exec::{hash_hex, journal, scoped_dir};
use crate::settings_applet_backends::write_atomic_0600;

fn ensure_dir(dir: &Path) -> Result<(), String> {
    scoped_dir(dir)?;
    std::fs::create_dir_all(dir).map_err(|e| format!("could not create {}: {e}", dir.display()))?;
    scoped_dir(dir)?;
    Ok(())
}

fn counter_of(text: &str, key: &str) -> u64 {
    text.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix('=')?.parse().ok())
        .unwrap_or(0)
}

// ------------------------------------------------------------ leg 1: indexer depth

pub const INDEX2_FILE: &str = "indexer/index_v2.txt";
const INDEX2_MAX_FILES: usize = 2000;
const INDEX2_CONTENT_CAP: u64 = 1024 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Index2Entry {
    pub rel: String,
    pub size: u64,
    pub mtime: i64,
    pub hash: String,
    /// token -> frequency, sorted by token.
    pub tf: Vec<(String, u32)>,
    pub tombstone: bool,
}

fn token_freq(text: &str, into: &mut Vec<(String, u32)>) {
    for raw in text.split(|c: char| !c.is_alphanumeric()) {
        let token = raw.to_lowercase();
        let n = token.chars().count();
        if !(3..=32).contains(&n) {
            continue;
        }
        match into.iter_mut().find(|(t, _)| *t == token) {
            Some((_, c)) => *c = c.saturating_add(1),
            None => {
                if into.len() < 200 {
                    into.push((token, 1));
                }
            }
        }
    }
}

fn scan_corpus(root: &Path) -> Result<Vec<Index2Entry>, String> {
    let root = scoped_dir(root)?;
    if !root.is_dir() {
        return Err("indexer-deep refused: corpus root is not a readable directory".into());
    }
    let mut entries = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.clone(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(read) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<PathBuf> = read.filter_map(|e| e.ok().map(|e| e.path())).collect();
        children.sort();
        for path in children {
            if entries.len() >= INDEX2_MAX_FILES {
                break;
            }
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let Ok(md) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if md.file_type().is_symlink() || name.starts_with('.') {
                continue;
            }
            if md.is_dir() {
                if depth < 8 && !matches!(name.as_str(), ".git" | "node_modules" | "target") {
                    stack.push((path, depth + 1));
                }
                continue;
            }
            if !md.is_file() {
                continue;
            }
            let rel = path
                .strip_prefix(&root)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| name.clone());
            if rel.contains('\t') || rel.contains('\n') {
                continue;
            }
            let mtime = md
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let mut tf = Vec::new();
            token_freq(&name, &mut tf);
            let hash = if md.len() <= INDEX2_CONTENT_CAP {
                match std::fs::read(&path) {
                    Ok(bytes) => {
                        token_freq(&String::from_utf8_lossy(&bytes), &mut tf);
                        hash_hex(&bytes)
                    }
                    Err(_) => hash_hex(format!("name-only:{rel}:{}", md.len()).as_bytes()),
                }
            } else {
                hash_hex(format!("name-only:{rel}:{}", md.len()).as_bytes())
            };
            tf.sort();
            entries.push(Index2Entry {
                rel,
                size: md.len(),
                mtime,
                hash,
                tf,
                tombstone: false,
            });
        }
    }
    entries.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(entries)
}

fn index2_text(entries: &[Index2Entry], now: i64) -> String {
    let live = entries.iter().filter(|e| !e.tombstone).count();
    let tombs = entries.len() - live;
    let mut text = format!("# crabby-index v2 built_at={now} live={live} tombstones={tombs}\n");
    for e in entries {
        let tf =
            e.tf.iter()
                .map(|(t, c)| format!("{t}:{c}"))
                .collect::<Vec<_>>()
                .join(",");
        text.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\n",
            e.rel,
            e.size,
            e.mtime,
            e.hash,
            if e.tombstone { 1 } else { 0 },
            tf
        ));
    }
    text
}

fn parse_index2(text: &str) -> Vec<Index2Entry> {
    let mut out = Vec::new();
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let p: Vec<&str> = line.split('\t').collect();
        if p.len() < 6 {
            continue;
        }
        let tf = p[5]
            .split(',')
            .filter(|s| !s.is_empty())
            .filter_map(|s| {
                let (t, c) = s.rsplit_once(':')?;
                Some((t.to_string(), c.parse().ok()?))
            })
            .collect();
        out.push(Index2Entry {
            rel: p[0].to_string(),
            size: p[1].parse().unwrap_or(0),
            mtime: p[2].parse().unwrap_or(0),
            hash: p[3].to_string(),
            tombstone: p[4] == "1",
            tf,
        });
    }
    out
}

fn load_index2(state_dir: &Path) -> Vec<Index2Entry> {
    let text = std::fs::read_to_string(state_dir.join(INDEX2_FILE)).unwrap_or_default();
    parse_index2(&text)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Index2Diff {
    pub added: usize,
    pub changed: usize,
    pub unchanged: usize,
    pub renamed: usize,
    pub removed: usize,
}

/// Diff a fresh scan against the previous index (live
/// entries only). A vanished path whose hash reappears at a
/// new path is a rename, not a remove+add. Removed paths
/// become tombstones in the merged index.
pub fn index2_merge(
    previous: &[Index2Entry],
    fresh: Vec<Index2Entry>,
) -> (Vec<Index2Entry>, Index2Diff) {
    let prev_live: Vec<&Index2Entry> = previous.iter().filter(|e| !e.tombstone).collect();
    let mut diff = Index2Diff::default();
    let mut merged: Vec<Index2Entry> = Vec::new();
    let mut consumed_prev: Vec<String> = Vec::new();
    for entry in fresh {
        if let Some(old) = prev_live.iter().find(|o| o.rel == entry.rel) {
            consumed_prev.push(old.rel.clone());
            if old.hash == entry.hash && old.size == entry.size {
                diff.unchanged += 1;
            } else {
                diff.changed += 1;
            }
            merged.push(entry);
        } else if let Some(old) = prev_live
            .iter()
            .find(|o| o.hash == entry.hash && !consumed_prev.contains(&o.rel))
        {
            consumed_prev.push(old.rel.clone());
            diff.renamed += 1;
            merged.push(entry);
        } else {
            diff.added += 1;
            merged.push(entry);
        }
    }
    // Carry prior tombstones; newly removed become tombstones.
    for old in previous {
        if old.tombstone {
            if !merged.iter().any(|e| e.rel == old.rel) {
                merged.push(old.clone());
            }
        } else if !consumed_prev.contains(&old.rel) {
            diff.removed += 1;
            let mut tomb = old.clone();
            tomb.tombstone = true;
            tomb.tf.clear();
            merged.push(tomb);
        }
    }
    merged.sort_by(|a, b| a.rel.cmp(&b.rel));
    (merged, diff)
}

/// Ranked query: score = term frequency, tie-broken by
/// recency (newer mtime first), then path. Tombstones
/// never match. Returns (rel, score) capped at 20.
pub fn index2_rank(entries: &[Index2Entry], term: &str) -> Vec<(String, u32, i64)> {
    let term = term.trim().to_lowercase();
    let mut hits: Vec<(String, u32, i64)> = entries
        .iter()
        .filter(|e| !e.tombstone)
        .filter_map(|e| {
            let score =
                e.tf.iter()
                    .find(|(t, _)| *t == term)
                    .map(|(_, c)| *c)
                    .unwrap_or(0);
            let name_hit = e.rel.to_lowercase().contains(&term);
            if score > 0 || name_hit {
                Some((e.rel.clone(), score + u32::from(name_hit), e.mtime))
            } else {
                None
            }
        })
        .collect();
    hits.sort_by(|a, b| b.1.cmp(&a.1).then(b.2.cmp(&a.2)).then(a.0.cmp(&b.0)));
    hits.truncate(20);
    hits
}

fn seed_deep_corpus(state_dir: &Path) -> Result<PathBuf, String> {
    let corpus = state_dir.join("indexer").join("deep-corpus");
    ensure_dir(&corpus.join("notes"))?;
    // Deterministic re-seed: drop the renamed demo file a
    // previous proof run left behind (scoped demo only).
    let _ = std::fs::remove_file(corpus.join("notes/beta-renamed.md"));
    // Deterministic labelled demo corpus; term frequencies
    // differ so ranking is provable.
    write_atomic_0600(
        &corpus.join("notes/alpha.txt"),
        "indexer indexer indexer panels shell\n",
    )?;
    write_atomic_0600(&corpus.join("notes/beta.md"), "indexer panels search\n")?;
    write_atomic_0600(&corpus.join("gamma.txt"), "printers sessions indexer\n")?;
    write_atomic_0600(&corpus.join("delta.txt"), "delta document about kiosk\n")?;
    Ok(corpus)
}

/// Indexer depth proof, executed end-to-end in the scoped
/// state dir: seed demo corpus, build v2 index, mutate the
/// scoped demo copy (rename + edit + remove), incremental
/// merge (rename/tombstone detection), ranked query,
/// integrity verify, compaction execution (tombstones
/// dropped, backup copy kept), rebuild-plan execution.
/// Only the scoped demo corpus is mutated; user files are
/// never touched and the query term is never journalled.
pub fn indexer_deep_proof(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    let state_dir = scoped_dir(state_dir)?;
    ensure_dir(&state_dir.join("indexer"))?;
    let start = Instant::now();
    let corpus = seed_deep_corpus(&state_dir)?;
    let first = scan_corpus(&corpus)?;
    let (merged, d1) = index2_merge(&[], first);
    write_atomic_0600(&state_dir.join(INDEX2_FILE), &index2_text(&merged, now))?;
    // Mutate only the scoped demo copy.
    std::fs::rename(
        corpus.join("notes/beta.md"),
        corpus.join("notes/beta-renamed.md"),
    )
    .map_err(|e| format!("indexer-deep rename failed: {e}"))?;
    write_atomic_0600(
        &corpus.join("gamma.txt"),
        "printers sessions indexer indexer changed\n",
    )?;
    std::fs::remove_file(corpus.join("delta.txt"))
        .map_err(|e| format!("indexer-deep remove failed: {e}"))?;
    let fresh = scan_corpus(&corpus)?;
    let previous = load_index2(&state_dir);
    let (merged, d2) = index2_merge(&previous, fresh);
    write_atomic_0600(&state_dir.join(INDEX2_FILE), &index2_text(&merged, now))?;
    let tombs = merged.iter().filter(|e| e.tombstone).count();
    let ranked = index2_rank(&merged, "indexer");
    // Integrity verify: re-hash live files vs the index.
    let verify = scan_corpus(&corpus)?;
    let mut mismatches = 0usize;
    for e in merged.iter().filter(|e| !e.tombstone) {
        match verify.iter().find(|v| v.rel == e.rel) {
            Some(v) if v.hash == e.hash && v.size == e.size => {}
            _ => mismatches += 1,
        }
    }
    // Compaction execution: drop tombstones, keep a backup
    // copy of the pre-compaction index first.
    let backup_dir = state_dir.join("backups").join(format!("index2-{now}"));
    ensure_dir(&backup_dir)?;
    write_atomic_0600(&backup_dir.join("index_v2.txt"), &index2_text(&merged, now))?;
    let compacted: Vec<Index2Entry> = merged.iter().filter(|e| !e.tombstone).cloned().collect();
    write_atomic_0600(&state_dir.join(INDEX2_FILE), &index2_text(&compacted, now))?;
    // Rebuild-plan execution: plan rows + full rebuild of
    // the scoped demo corpus into a fresh v2 index.
    let rebuilt = scan_corpus(&corpus)?;
    let (rebuilt, d3) = index2_merge(&compacted, rebuilt);
    write_atomic_0600(&state_dir.join(INDEX2_FILE), &index2_text(&rebuilt, now))?;
    let micros = start.elapsed().as_micros();
    journal(
        &state_dir,
        "indexer-deep",
        "proof",
        &format!(
            "{} live, {} renamed, {} tombstone(s) compacted, {} mismatch(es), {} us",
            compacted.len(),
            d2.renamed,
            tombs,
            mismatches,
            micros
        ),
        now,
    );
    let rank_row = ranked
        .iter()
        .map(|(rel, score, _)| format!("{rel} (score {score})"))
        .collect::<Vec<_>>()
        .join(", ");
    Ok(vec![
        format!(
            "indexer-deep:executed scoped demo; {} added, {} renamed, {} changed, {} removed, {} same",
            d1.added, d2.renamed, d2.changed, d2.removed, d2.unchanged
        ),
        format!(
            "indexer-tombstones:{tombs} recorded, compaction executed (backup kept, 0600)"
        ),
        format!(
            "indexer-rank:tf+recency executed; {} match(es): {rank_row}",
            ranked.len()
        ),
        format!(
            "indexer-verify:integrity re-hash executed; {} live file(s), {mismatches} mismatch(es)",
            compacted.len()
        ),
        format!(
            "indexer-rebuild:rebuild plan executed in scoped dir; {} live ({} added, {} changed, {} same)",
            rebuilt.iter().filter(|e| !e.tombstone).count(),
            d3.added,
            d3.changed,
            d3.unchanged
        ),
        "privacy:demo corpus only; agent form is counts only, matched paths redacted".into(),
    ])
}

/// Counts-only indexer-deep state for the agent seam.
pub fn indexer_deep_counts(state_dir: &Path) -> Vec<String> {
    let entries = load_index2(state_dir);
    if entries.is_empty() {
        return vec!["indexer-deep-state:no v2 index built yet in the scoped state dir".into()];
    }
    let live = entries.iter().filter(|e| !e.tombstone).count();
    vec![format!(
        "indexer-deep-state:{live} live, {} tombstone(s) in the scoped v2 index (0600); counts only",
        entries.len() - live
    )]
}

// ------------------------------------------------------------ leg 2: D-Bus read-only client

/// D-Bus wire subset (own code, no dependency): little-
/// endian messages, header fields path/interface/member/
/// destination/signature/reply-serial, body types s and
/// as. Only Hello, ListNames and GetNameOwner of
/// org.freedesktop.DBus are ever sent; there is no
/// mutating-call encoder.
pub mod dbus_wire {
    pub const MSG_METHOD_CALL: u8 = 1;
    pub const MSG_METHOD_RETURN: u8 = 2;
    pub const MSG_ERROR: u8 = 3;
    const FIELD_PATH: u8 = 1;
    const FIELD_INTERFACE: u8 = 2;
    const FIELD_MEMBER: u8 = 3;
    const FIELD_DESTINATION: u8 = 6;
    const FIELD_SIGNATURE: u8 = 8;

    fn pad(buf: &mut Vec<u8>, align: usize) {
        while buf.len() % align != 0 {
            buf.push(0);
        }
    }
    fn put_u32(buf: &mut Vec<u8>, v: u32) {
        buf.extend_from_slice(&v.to_le_bytes());
    }
    fn put_string(buf: &mut Vec<u8>, s: &str) {
        put_u32(buf, s.len() as u32);
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
    }
    fn put_header_field(buf: &mut Vec<u8>, code: u8, sig: &str, value: &str) {
        pad(buf, 8);
        buf.push(code);
        buf.push(sig.len() as u8);
        buf.extend_from_slice(sig.as_bytes());
        buf.push(0);
        // Variant value alignment: s/o align 4, g align 1.
        if sig == "s" || sig == "o" {
            pad(buf, 4);
            put_string(buf, value);
        } else {
            buf.push(value.len() as u8);
            buf.extend_from_slice(value.as_bytes());
            buf.push(0);
        }
    }

    /// Encode one read-only method call. `body_string` is
    /// the single `s` argument (GetNameOwner) or None.
    pub fn encode_call(
        serial: u32,
        path: &str,
        interface: &str,
        member: &str,
        destination: &str,
        body_string: Option<&str>,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        if let Some(s) = body_string {
            put_string(&mut body, s);
        }
        let mut header_fields = Vec::new();
        // Header-fields array length placeholder, patched
        // after fields are encoded (array starts aligned 8
        // in the full message; fields are 8-aligned).
        let mut fields = Vec::new();
        // Encode fields relative to a 16-byte message prefix
        // (endian/type/flags/version + body len + serial +
        // array len) so 8-alignment matches the wire.
        let mut probe = vec![0u8; 16];
        let start = probe.len();
        for (code, sig, value) in [
            (FIELD_PATH, "o", path),
            (FIELD_INTERFACE, "s", interface),
            (FIELD_MEMBER, "s", member),
            (FIELD_DESTINATION, "s", destination),
        ] {
            put_header_field(&mut probe, code, sig, value);
        }
        if body_string.is_some() {
            put_header_field(&mut probe, FIELD_SIGNATURE, "g", "s");
        }
        fields.extend_from_slice(&probe[start..]);
        put_u32(&mut header_fields, fields.len() as u32);
        header_fields.extend_from_slice(&fields);
        let mut msg = Vec::new();
        msg.push(b'l');
        msg.push(MSG_METHOD_CALL);
        msg.push(0); // flags
        msg.push(1); // protocol version
        put_u32(&mut msg, body.len() as u32);
        put_u32(&mut msg, serial);
        msg.extend_from_slice(&header_fields);
        pad(&mut msg, 8);
        msg.extend_from_slice(&body);
        msg
    }

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct Message {
        pub msg_type: u8,
        pub serial: u32,
        pub reply_serial: Option<u32>,
        pub signature: String,
        pub body: Vec<u8>,
        pub body_offset: usize,
    }

    fn get_u32(buf: &[u8], at: usize) -> Option<u32> {
        buf.get(at..at + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Parse one message header; returns None on any
    /// malformed/oversize input (caps enforced by caller).
    pub fn parse_message(buf: &[u8]) -> Option<Message> {
        if buf.len() < 16 || buf[0] != b'l' {
            return None;
        }
        let msg_type = buf[1];
        let body_len = get_u32(buf, 4)? as usize;
        let serial = get_u32(buf, 8)?;
        let fields_len = get_u32(buf, 12)? as usize;
        let fields_start = 16usize;
        let fields_end = fields_start.checked_add(fields_len)?;
        if fields_end > buf.len() || body_len > 1024 * 1024 {
            return None;
        }
        let mut msg = Message {
            msg_type,
            serial,
            ..Default::default()
        };
        let mut at = fields_start;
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
            at += sig_len + 1; // signature + NUL
            match sig {
                "s" | "o" => {
                    while at % 4 != 0 {
                        at += 1;
                    }
                    let len = get_u32(buf, at)? as usize;
                    at += 4;
                    let value = std::str::from_utf8(buf.get(at..at + len)?)
                        .ok()?
                        .to_string();
                    at += len + 1;
                    if code == FIELD_SIGNATURE {
                        msg.signature = value;
                    }
                }
                "g" => {
                    let len = *buf.get(at)? as usize;
                    at += 1;
                    let value = std::str::from_utf8(buf.get(at..at + len)?)
                        .ok()?
                        .to_string();
                    at += len + 1;
                    if code == FIELD_SIGNATURE {
                        msg.signature = value;
                    }
                }
                "u" => {
                    while at % 4 != 0 {
                        at += 1;
                    }
                    let value = get_u32(buf, at)?;
                    at += 4;
                    if code == 5 {
                        msg.reply_serial = Some(value);
                    }
                }
                _ => return None,
            }
        }
        let mut body_offset = fields_end;
        while body_offset % 8 != 0 {
            body_offset += 1;
        }
        let body_end = body_offset.checked_add(body_len)?;
        if body_end > buf.len() {
            return None;
        }
        msg.body = buf[body_offset..body_end].to_vec();
        msg.body_offset = body_offset;
        Some(msg)
    }

    /// Total wire length of the first message in `buf`, if
    /// the header is complete enough to know it.
    pub fn message_len(buf: &[u8]) -> Option<usize> {
        if buf.len() < 16 || buf[0] != b'l' {
            return None;
        }
        let body_len = get_u32(buf, 4)? as usize;
        let fields_len = get_u32(buf, 12)? as usize;
        let mut end = 16usize.checked_add(fields_len)?;
        while end % 8 != 0 {
            end += 1;
        }
        end.checked_add(body_len)
    }

    /// Decode a body holding one `s`.
    pub fn body_string(body: &[u8]) -> Option<String> {
        let len = get_u32(body, 0)? as usize;
        if len > 4096 {
            return None;
        }
        std::str::from_utf8(body.get(4..4 + len)?)
            .ok()
            .map(|s| s.to_string())
    }

    /// Decode a body holding one `as` (ListNames reply).
    /// Capped at 4096 names; names are counted by callers,
    /// never surfaced for well-known services.
    pub fn body_string_array(body: &[u8]) -> Option<Vec<String>> {
        let array_len = get_u32(body, 0)? as usize;
        if array_len > 512 * 1024 {
            return None;
        }
        let mut at = 4usize;
        while at % 4 != 0 {
            at += 1;
        }
        let end = at.checked_add(array_len)?.min(body.len());
        let mut names = Vec::new();
        while at < end {
            while at % 4 != 0 {
                at += 1;
            }
            if at + 4 > end {
                break;
            }
            let len = get_u32(body, at)? as usize;
            at += 4;
            if len > 512 || at + len > body.len() {
                return None;
            }
            let name = std::str::from_utf8(body.get(at..at + len)?).ok()?;
            names.push(name.to_string());
            if names.len() > 4096 {
                return None;
            }
            at += len + 1;
        }
        Some(names)
    }

    /// Build a ListNames-shaped reply fixture (recorded
    /// shape) so parsing is provable offline.
    pub fn fixture_listnames_reply(serial: u32, reply_serial: u32, names: &[&str]) -> Vec<u8> {
        let mut body = Vec::new();
        let mut array = Vec::new();
        for name in names {
            while (4 + array.len()) % 4 != 0 {
                array.push(0);
            }
            put_string(&mut array, name);
        }
        put_u32(&mut body, array.len() as u32);
        body.extend_from_slice(&array);
        let mut probe = vec![0u8; 16];
        let start = probe.len();
        // reply_serial field (code 5, type u)
        pad(&mut probe, 8);
        probe.push(5);
        probe.push(1);
        probe.push(b'u');
        probe.push(0);
        pad(&mut probe, 4);
        put_u32(&mut probe, reply_serial);
        put_header_field(&mut probe, FIELD_SIGNATURE, "g", "as");
        let fields = probe[start..].to_vec();
        let mut msg = Vec::new();
        msg.push(b'l');
        msg.push(MSG_METHOD_RETURN);
        msg.push(0);
        msg.push(1);
        put_u32(&mut msg, body.len() as u32);
        put_u32(&mut msg, serial);
        put_u32(&mut msg, fields.len() as u32);
        msg.extend_from_slice(&fields);
        pad(&mut msg, 8);
        msg.extend_from_slice(&body);
        msg
    }
}

fn dbus_socket_path(env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    if let Some(addr) = env("DBUS_SESSION_BUS_ADDRESS") {
        for part in addr.split(';') {
            if let Some(rest) = part.strip_prefix("unix:path=") {
                let path = rest.split(',').next().unwrap_or(rest);
                if path.starts_with('/') {
                    return Some(PathBuf::from(path));
                }
            }
        }
        return None;
    }
    if let Some(runtime) = env("XDG_RUNTIME_DIR") {
        return Some(PathBuf::from(runtime).join("bus"));
    }
    None
}

fn current_uid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

#[cfg(unix)]
fn dbus_live_probe(socket: &Path) -> Result<Vec<String>, String> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    let uid = current_uid().ok_or("uid unavailable")?;
    let mut stream = UnixStream::connect(socket).map_err(|e| format!("connect failed: {e}"))?;
    let timeout = Some(Duration::from_secs(2));
    stream.set_read_timeout(timeout).ok();
    stream.set_write_timeout(timeout).ok();
    // AUTH EXTERNAL with hex uid; no credential material.
    let uid_hex: String = uid
        .to_string()
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    stream
        .write_all(format!("\0AUTH EXTERNAL {uid_hex}\r\n").as_bytes())
        .map_err(|e| format!("auth write failed: {e}"))?;
    let mut auth_buf = [0u8; 256];
    let n = stream
        .read(&mut auth_buf)
        .map_err(|e| format!("auth read failed: {e}"))?;
    let auth_reply = String::from_utf8_lossy(&auth_buf[..n]).to_string();
    if !auth_reply.starts_with("OK ") {
        return Err("bus refused AUTH EXTERNAL".into());
    }
    stream
        .write_all(b"BEGIN\r\n")
        .map_err(|e| format!("begin failed: {e}"))?;
    let mut rows = Vec::new();
    let mut serial = 1u32;
    // Hello, then ListNames, then GetNameOwner of the bus
    // itself. Read-only org.freedesktop.DBus calls only.
    for (member, arg) in [
        ("Hello", None),
        ("ListNames", None),
        ("GetNameOwner", Some("org.freedesktop.DBus")),
    ] {
        let call = dbus_wire::encode_call(
            serial,
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            member,
            "org.freedesktop.DBus",
            arg,
        );
        stream
            .write_all(&call)
            .map_err(|e| format!("{member} write failed: {e}"))?;
        // Read one capped message (signals may interleave;
        // skip non-reply messages, bounded attempts).
        let mut buf: Vec<u8> = Vec::new();
        let mut reply = None;
        for _ in 0..8 {
            let mut chunk = [0u8; 8192];
            let read = stream
                .read(&mut chunk)
                .map_err(|e| format!("{member} read failed: {e}"))?;
            if read == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..read]);
            if buf.len() > 1024 * 1024 {
                return Err("bus reply exceeded 1 MiB cap; refused".into());
            }
            if let Some(total) = dbus_wire::message_len(&buf) {
                if buf.len() >= total {
                    let msg =
                        dbus_wire::parse_message(&buf[..total]).ok_or("bus reply did not parse")?;
                    buf.drain(..total);
                    if msg.reply_serial == Some(serial) {
                        reply = Some(msg);
                        break;
                    }
                }
            }
        }
        let msg = reply.ok_or_else(|| format!("no reply to {member}"))?;
        if msg.msg_type == dbus_wire::MSG_ERROR {
            rows.push(format!(
                "dbus:{member}:error reply from bus (details redacted)"
            ));
        } else {
            match member {
                "Hello" => {
                    let unique = dbus_wire::body_string(&msg.body)
                        .map(|s| s.starts_with(':'))
                        .unwrap_or(false);
                    rows.push(format!(
                        "dbus:Hello:executed live; unique name assigned: {} (value redacted)",
                        if unique { "yes" } else { "unparsed" }
                    ));
                }
                "ListNames" => {
                    let names = dbus_wire::body_string_array(&msg.body)
                        .ok_or("ListNames body did not parse")?;
                    let unique = names.iter().filter(|n| n.starts_with(':')).count();
                    rows.push(format!(
                        "dbus:ListNames:executed live; {} name(s): {} well-known, {unique} unique (names redacted)",
                        names.len(),
                        names.len() - unique
                    ));
                }
                _ => {
                    let owned = dbus_wire::body_string(&msg.body)
                        .map(|s| s.starts_with(':'))
                        .unwrap_or(false);
                    rows.push(format!(
                        "dbus:GetNameOwner:executed live; org.freedesktop.DBus owner present: {} (value redacted)",
                        if owned { "yes" } else { "unparsed" }
                    ));
                }
            }
        }
        serial += 1;
    }
    Ok(rows)
}

/// D-Bus leg: fixture wire proof always executes; the live
/// read-only client runs only when a session bus socket is
/// present, otherwise honest unavailable.
pub fn dbus_rows(state_dir: &Path, env: &dyn Fn(&str) -> Option<String>, now: i64) -> Vec<String> {
    let start = Instant::now();
    // Fixture proof: encode ListNames, parse a recorded-
    // shape reply, count names.
    let call = dbus_wire::encode_call(
        7,
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "ListNames",
        "org.freedesktop.DBus",
        None,
    );
    let parsed_call = dbus_wire::parse_message(&call);
    let fixture = dbus_wire::fixture_listnames_reply(
        9,
        7,
        &[":1.42", "org.freedesktop.DBus", "org.example.Fixture"],
    );
    let fixture_names = dbus_wire::parse_message(&fixture)
        .and_then(|m| dbus_wire::body_string_array(&m.body))
        .map(|n| n.len())
        .unwrap_or(0);
    let mut rows = vec![format!(
        "dbus-wire:own-code fixture executed; ListNames {} byte(s) parsed ({}), {fixture_names} name(s)",
        call.len(),
        if parsed_call.is_some() { "ok" } else { "FAILED" }
    )];
    let socket = dbus_socket_path(env);
    match socket {
        Some(path) if path.exists() => {
            #[cfg(unix)]
            match dbus_live_probe(&path) {
                Ok(live) => rows.extend(live),
                Err(e) => rows.push(format!(
                    "dbus-live:degraded; socket present but read-only probe failed ({e}); path redacted"
                )),
            }
            #[cfg(not(unix))]
            rows.push("dbus-live:unavailable on this platform".into());
        }
        _ => rows.push("dbus-live:unavailable; no session bus socket; never fake-healthy".into()),
    }
    rows.push(
        "dbus-safety:Hello/ListNames/GetNameOwner only; no mutating method call encoder exists, counts only"
            .into(),
    );
    journal(
        state_dir,
        "dbus",
        "probe",
        &format!(
            "fixture {fixture_names} name(s), {} us",
            start.elapsed().as_micros()
        ),
        now,
    );
    rows
}

// ------------------------------------------------------------ leg 3: CUPS IPP read-only

pub const IPP_GET_PRINTER_ATTRIBUTES: u16 = 0x000B;
pub const IPP_GET_JOBS: u16 = 0x000A;

/// Encode an IPP 1.1 request: operation attributes group
/// with attributes-charset, attributes-natural-language
/// and printer-uri. Read-only operations only; the caller
/// allowlist is enforced here.
pub fn ipp_encode_request(op: u16, request_id: i32, printer_uri: &str) -> Result<Vec<u8>, String> {
    if !matches!(op, IPP_GET_PRINTER_ATTRIBUTES | IPP_GET_JOBS) {
        return Err(format!(
            "ipp refused: operation {op:#06x} is not a read-only allowlisted operation"
        ));
    }
    // Exact host, not a prefix: ipp://localhost.evil.example
    // and ipp://localhost@evil.example are not loopback.
    let host_ok = printer_uri
        .strip_prefix("ipp://localhost")
        .is_some_and(|rest| {
            rest.is_empty()
                || rest.starts_with('/')
                || rest.strip_prefix(':').is_some_and(|p| {
                    let port = p.split('/').next().unwrap_or("");
                    !port.is_empty()
                        && port.bytes().all(|b| b.is_ascii_digit())
                        && (p.len() == port.len() || p[port.len()..].starts_with('/'))
                })
        });
    if printer_uri.len() > 512
        || request_id <= 0
        || printer_uri
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        || !host_ok
    {
        return Err("ipp refused: printer-uri must be an ipp://localhost URI".into());
    }
    let mut out = Vec::new();
    out.extend_from_slice(&[1, 1]); // IPP 1.1
    out.extend_from_slice(&op.to_be_bytes());
    out.extend_from_slice(&request_id.to_be_bytes());
    out.push(0x01); // operation-attributes-tag
    let attr = |out: &mut Vec<u8>, tag: u8, name: &str, value: &str| {
        out.push(tag);
        out.extend_from_slice(&(name.len() as u16).to_be_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value.as_bytes());
    };
    attr(&mut out, 0x47, "attributes-charset", "utf-8"); // charset
    attr(&mut out, 0x48, "attributes-natural-language", "en"); // naturalLanguage
    attr(&mut out, 0x45, "printer-uri", printer_uri); // uri
    if op == IPP_GET_JOBS {
        attr(&mut out, 0x44, "which-jobs", "not-completed"); // keyword
    }
    out.push(0x03); // end-of-attributes-tag
    Ok(out)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IppResponse {
    pub status: u16,
    pub request_id: i32,
    pub printer_groups: usize,
    pub job_groups: usize,
    pub attribute_count: usize,
    pub printer_state: Option<i32>,
}

/// Parse an IPP response into counts only. Attribute names
/// are counted; string values (printer/job names) are
/// never returned.
pub fn ipp_parse_response(buf: &[u8]) -> Result<IppResponse, String> {
    if buf.len() < 9 || buf.len() > 1024 * 1024 {
        return Err("ipp parse refused: response size outside caps".into());
    }
    // Exact framing: known IPP version, operation group first,
    // known delimiter/value tags, end-of-attributes as the very
    // last byte. Anything else is not a response we can count.
    if !matches!((buf[0], buf[1]), (1, 0) | (1, 1) | (2, 0) | (2, 1) | (2, 2)) {
        return Err("ipp parse refused: unknown version".into());
    }
    let mut resp = IppResponse {
        status: u16::from_be_bytes([buf[2], buf[3]]),
        request_id: i32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
        ..Default::default()
    };
    let mut at = 8usize;
    let mut group = 0u8;
    let mut seen_attr_in_group = false;
    let mut saw_end = false;
    while at < buf.len() {
        let tag = buf[at];
        at += 1;
        if tag == 0x03 {
            if at != buf.len() {
                return Err("ipp parse refused: trailing bytes after end tag".into());
            }
            saw_end = true;
            break;
        }
        if tag < 0x10 {
            if !matches!(tag, 0x01 | 0x02 | 0x04 | 0x05 | 0x06 | 0x07 | 0x08 | 0x09) {
                return Err("ipp parse refused: unknown delimiter tag".into());
            }
            if group == 0 && tag != 0x01 {
                return Err("ipp parse refused: first group is not operation".into());
            }
            group = tag;
            seen_attr_in_group = false;
            match tag {
                0x04 => resp.printer_groups += 1,
                0x02 => resp.job_groups += 1,
                _ => {}
            }
            continue;
        }
        if group == 0 {
            return Err("ipp parse refused: attribute before any group".into());
        }
        if at + 2 > buf.len() {
            return Err("ipp parse refused: truncated attribute".into());
        }
        let name_len = u16::from_be_bytes([buf[at], buf[at + 1]]) as usize;
        at += 2;
        if at + name_len + 2 > buf.len() {
            return Err("ipp parse refused: truncated name".into());
        }
        let name = std::str::from_utf8(&buf[at..at + name_len])
            .map_err(|_| "ipp parse refused: non-UTF8 attribute name".to_string())?;
        if name_len > 0 && !name.bytes().all(|b| b.is_ascii_graphic() && b != b':') {
            return Err("ipp parse refused: malformed attribute name".into());
        }
        if name_len == 0 && !seen_attr_in_group {
            return Err("ipp parse refused: continuation with no preceding attribute".into());
        }
        at += name_len;
        let value_len = u16::from_be_bytes([buf[at], buf[at + 1]]) as usize;
        at += 2;
        if at + value_len > buf.len() {
            return Err("ipp parse refused: truncated value".into());
        }
        if name_len > 0 {
            resp.attribute_count += 1;
            if resp.attribute_count > 10_000 {
                return Err("ipp parse refused: too many attributes".into());
            }
            seen_attr_in_group = true;
            if group == 0x04 && name == "printer-state" {
                // Wrong tag/length/range or a duplicate is
                // ambiguous, never "absent" or last-wins.
                if resp.printer_state.is_some() || tag != 0x23 || value_len != 4 {
                    return Err("ipp parse refused: ambiguous printer-state".into());
                }
                let state = i32::from_be_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]]);
                if !(3..=5).contains(&state) {
                    return Err("ipp parse refused: printer-state out of range".into());
                }
                resp.printer_state = Some(state);
            }
        }
        at += value_len;
    }
    if !saw_end {
        return Err("ipp parse refused: missing end-of-attributes tag".into());
    }
    Ok(resp)
}

fn ipp_fixture_response() -> Vec<u8> {
    // Recorded-shape Get-Printer-Attributes success reply:
    // operation group + printer group with a redacted name.
    let mut out = Vec::new();
    out.extend_from_slice(&[1, 1, 0, 0]); // 1.1, status successful-ok
    out.extend_from_slice(&42i32.to_be_bytes());
    let attr = |out: &mut Vec<u8>, tag: u8, name: &str, value: &[u8]| {
        out.push(tag);
        out.extend_from_slice(&(name.len() as u16).to_be_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value);
    };
    out.push(0x01);
    attr(&mut out, 0x47, "attributes-charset", b"utf-8");
    attr(&mut out, 0x48, "attributes-natural-language", b"en");
    out.push(0x04); // printer-attributes
    attr(&mut out, 0x42, "printer-name", b"FixturePrinter");
    attr(&mut out, 0x23, "printer-state", &3i32.to_be_bytes()); // idle
    attr(&mut out, 0x21, "queued-job-count", &2i32.to_be_bytes());
    out.push(0x02); // job-attributes (fixture job group)
    attr(&mut out, 0x21, "job-id", &7i32.to_be_bytes());
    out.push(0x03);
    out
}

/// IPP leg: encoding + fixture parsing execute for real;
/// the live leg is a localhost-only connect probe (no IPP
/// sent live), honest unavailable when nothing listens.
pub fn ipp_rows(state_dir: &Path, now: i64) -> Vec<String> {
    let start = Instant::now();
    let mut rows = Vec::new();
    match (
        ipp_encode_request(
            IPP_GET_PRINTER_ATTRIBUTES,
            42,
            "ipp://localhost/printers/fixture",
        ),
        ipp_encode_request(IPP_GET_JOBS, 43, "ipp://localhost/printers/fixture"),
    ) {
        (Ok(a), Ok(b)) => rows.push(format!(
            "ipp-encode:executed; Get-Printer-Attributes {} B, Get-Jobs {} B, allowlist enforced",
            a.len(),
            b.len()
        )),
        _ => rows.push("ipp-encode:FAILED".into()),
    }
    match ipp_parse_response(&ipp_fixture_response()) {
        Ok(resp) => rows.push(format!(
            "ipp-fixture:response parsed; status {:#06x}, {} printer + {} job group(s), {} attr(s), state {}",
            resp.status,
            resp.printer_groups,
            resp.job_groups,
            resp.attribute_count,
            resp.printer_state
                .map(|s| s.to_string())
                .unwrap_or_else(|| "absent".into())
        )),
        Err(e) => rows.push(format!("ipp-fixture:parse failed: {e}")),
    }
    // Localhost-only socket probe; never external, no IPP
    // sent live.
    let addr: std::net::SocketAddr = "127.0.0.1:631".parse().expect("literal loopback");
    match std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(300)) {
        Ok(_stream) => rows.push(
            "ipp-live:localhost CUPS socket accepts connections (connect probe only, no IPP sent live)"
                .into(),
        ),
        Err(_) => rows.push(
            "ipp-live:unavailable; nothing listening on 127.0.0.1:631; never fake-healthy".into(),
        ),
    }
    rows.push("ipp-safety:no print/cancel/pause operation exists; counts only".into());
    journal(
        state_dir,
        "ipp",
        "probe",
        &format!("fixture parsed, {} us", start.elapsed().as_micros()),
        now,
    );
    rows
}

// ------------------------------------------------------------ leg 4: extension runtime gate

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WasmModuleInfo {
    pub sections: usize,
    pub custom_sections: usize,
    pub function_section_entries: Option<u32>,
    pub memory_section_entries: Option<u32>,
}

fn read_leb_u32(buf: &[u8], at: &mut usize) -> Option<u32> {
    let mut result: u64 = 0;
    let mut shift = 0;
    let mut bytes = 0usize;
    loop {
        let byte = *buf.get(*at)?;
        *at += 1;
        bytes += 1;
        if bytes > 5 || (bytes == 5 && byte > 0x0f) {
            return None;
        }
        result |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
    }
    // Canonical (minimal) encoding only: a padded LEB is a
    // second spelling of the same size/count.
    let minimal = if result == 0 {
        1
    } else {
        (64 - result.leading_zeros() as usize).div_ceil(7)
    };
    if bytes != minimal {
        return None;
    }
    u32::try_from(result).ok()
}

/// Validate a WASM core module's structure: magic,
/// version, section walk with size caps. Component-model
/// binaries (layer marker) are refused as unsupported,
/// never executed. This is validation only.
pub fn wasm_validate(bytes: &[u8]) -> Result<WasmModuleInfo, String> {
    if bytes.len() < 8 || bytes.len() > 4 * 1024 * 1024 {
        return Err("wasm refused: size outside caps".into());
    }
    if &bytes[0..4] != b"\0asm" {
        return Err("wasm refused: bad magic".into());
    }
    let version = &bytes[4..8];
    if version == [0x0d, 0x00, 0x01, 0x00] {
        return Err(
            "wasm refused: component-model binary unsupported by the core-module validator".into(),
        );
    }
    if version != [0x01, 0x00, 0x00, 0x00] {
        return Err("wasm refused: unsupported version".into());
    }
    let mut info = WasmModuleInfo::default();
    let mut at = 8usize;
    let mut last_ordered = 0u8;
    while at < bytes.len() {
        let id = bytes[at];
        at += 1;
        if id > 12 {
            return Err(format!("wasm refused: unknown section id {id}"));
        }
        let size =
            read_leb_u32(bytes, &mut at).ok_or("wasm refused: truncated section size")? as usize;
        if at + size > bytes.len() {
            return Err("wasm refused: section overruns module".into());
        }
        info.sections += 1;
        if id == 0 {
            info.custom_sections += 1;
        } else {
            // Strictly increasing: a duplicate non-custom
            // section is two definitions, not one.
            if id <= last_ordered {
                return Err("wasm refused: duplicate or out-of-order section".into());
            }
            last_ordered = id;
            if id == 3 || id == 5 {
                let end = at + size;
                let mut inner = at;
                let count = read_leb_u32(&bytes[..end], &mut inner)
                    .ok_or("wasm refused: truncated section count")?;
                // Entries must fit exactly inside the section:
                // a count claiming more than the section holds
                // (or trailing junk) is not a valid module.
                for _ in 0..count {
                    if id == 3 {
                        read_leb_u32(&bytes[..end], &mut inner)
                            .ok_or("wasm refused: function entry overruns section")?;
                    } else {
                        let flags = read_leb_u32(&bytes[..end], &mut inner)
                            .ok_or("wasm refused: memory entry overruns section")?;
                        if flags > 1 {
                            return Err("wasm refused: bad memory limits flags".into());
                        }
                        read_leb_u32(&bytes[..end], &mut inner)
                            .ok_or("wasm refused: memory entry overruns section")?;
                        if flags == 1 {
                            read_leb_u32(&bytes[..end], &mut inner)
                                .ok_or("wasm refused: memory entry overruns section")?;
                        }
                    }
                }
                if inner != end {
                    return Err("wasm refused: trailing bytes in section".into());
                }
                if id == 3 {
                    info.function_section_entries = Some(count);
                } else {
                    info.memory_section_entries = Some(count);
                }
            }
        }
        at += size;
    }
    Ok(info)
}

/// Minimal valid core module fixture (type + function +
/// memory + code sections), first-party test module only.
fn first_party_module() -> Vec<u8> {
    vec![
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version
        0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // type: 1 func type () -> ()
        0x03, 0x02, 0x01, 0x00, // function: 1 func, type 0
        0x05, 0x03, 0x01, 0x00, 0x01, // memory: 1 memory, min 1 page
        0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // code: 1 body, 0 locals, end
    ]
}

#[derive(Clone, Debug)]
pub struct GateLimits {
    pub fuel_cap: u64,
    pub memory_page_cap: u32,
    pub call_cap: u32,
}

#[derive(Clone, Debug, Default)]
pub struct GateState {
    pub fuel_used: u64,
    pub calls: u32,
    pub allowed: u32,
    pub denied: u32,
}

/// In-process capability gate for first-party test modules
/// only. Deny-by-default: a call is allowed only when the
/// capability is declared in the manifest, granted in the
/// host ledger, not revoked, and within fuel/memory/call
/// counter caps. Credentials are always denied. The gate
/// decides and counts; it executes no module code.
pub fn gate_call(
    state: &mut GateState,
    limits: &GateLimits,
    capability: &str,
    declared: &[String],
    granted: &[String],
    revoked: &[String],
    fuel_cost: u64,
    memory_pages: u32,
) -> (&'static str, &'static str) {
    // Credentials under any spelling (case/padding/singular)
    // are never grantable, even if declared and granted.
    let normalized = capability.trim().to_ascii_lowercase();
    let decision = if normalized == "credentials" || normalized == "credential" {
        ("denied", "credentials never grantable")
    } else if revoked.iter().any(|c| c == capability) {
        ("denied", "revoked; revocation enforced in gate")
    } else if !declared.iter().any(|c| c == capability) {
        ("denied", "not declared")
    } else if !granted.iter().any(|c| c == capability) {
        ("denied", "not granted")
    } else if state.calls >= limits.call_cap {
        ("denied", "call cap exceeded")
    } else if memory_pages > limits.memory_page_cap {
        ("denied", "memory page cap exceeded")
    } else if state
        .fuel_used
        .checked_add(fuel_cost)
        .is_none_or(|total| total > limits.fuel_cap)
    {
        ("denied", "fuel cap exceeded")
    } else {
        state.fuel_used += fuel_cost;
        ("allowed", "declared+granted+within caps")
    };
    // Forged/saturated counters must not panic or wrap into
    // fresh allowance.
    state.calls = state.calls.saturating_add(1);
    if decision.0 == "allowed" {
        state.allowed = state.allowed.saturating_add(1);
    } else {
        state.denied = state.denied.saturating_add(1);
    }
    decision
}

/// Extension runtime depth proof: validate the first-party
/// test module + manifest model, then execute the gate
/// sequence (allowed, undeclared, ungranted, credentials,
/// memory cap, fuel exhaustion, revocation) against the
/// real grant ledger state, persisted as counters (0600).
/// Third-party code never executes.
pub fn extension_runtime_proof(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    let state_dir = scoped_dir(state_dir)?;
    ensure_dir(&state_dir)?;
    let module = first_party_module();
    let info = wasm_validate(&module)?;
    // Manifest validation model over the demo extension.
    let ext_dir = state_dir.join("extensions").join("demo");
    if !ext_dir.join("manifest.txt").is_file() {
        crate::host_exec::seed_demo_extension(&ext_dir)?;
    }
    let verify = crate::host_exec::verify_extension(&ext_dir)?;
    let granted = {
        let text = std::fs::read_to_string(state_dir.join(crate::host_exec::GRANT_LEDGER_FILE))
            .unwrap_or_default();
        let mut granted: Vec<String> = Vec::new();
        for line in text.lines() {
            let p: Vec<&str> = line.split('|').collect();
            if p.len() >= 4 && p[1] == verify.id {
                match p[3] {
                    "grant" if !granted.iter().any(|c| c == p[2]) => granted.push(p[2].to_string()),
                    "revoke" => granted.retain(|c| c != p[2]),
                    _ => {}
                }
            }
        }
        granted
    };
    // First-party test module declares panel+search; the
    // gate runs against declared/granted/revoked sets.
    let declared = vec!["panel".to_string(), "search".to_string()];
    let gate_granted = if granted.is_empty() {
        vec!["panel".to_string()]
    } else {
        granted.clone()
    };
    let limits = GateLimits {
        fuel_cap: 100,
        memory_page_cap: 4,
        call_cap: 16,
    };
    let mut state = GateState::default();
    let mut rows = vec![format!(
        "ext-runtime:gate executed (first-party only); wasm {} section(s), {} func(s), {} mem; {} {}",
        info.sections,
        info.function_section_entries.unwrap_or(0),
        info.memory_section_entries.unwrap_or(0),
        verify.id,
        verify.trust
    )];
    let attempts: [(&str, u64, u32, &[String]); 7] = [
        ("panel", 40, 1, &[]),
        ("network", 1, 1, &[]),
        ("search", 1, 1, &[]),
        ("credentials", 1, 1, &[]),
        ("panel", 1, 99, &[]),
        ("panel", 10_000, 1, &[]),
        ("panel", 1, 1, &["panel".to_string()]),
    ];
    for (cap, fuel, pages, revoked) in attempts {
        let (decision, reason) = gate_call(
            &mut state,
            &limits,
            cap,
            &declared,
            &gate_granted,
            revoked,
            fuel,
            pages,
        );
        rows.push(format!(
            "gate:{cap}:{decision} ({reason}; fuel {}/{})",
            state.fuel_used, limits.fuel_cap
        ));
    }
    let path = state_dir.join("extension_gate_state.txt");
    let existing = std::fs::read_to_string(&path).unwrap_or_default();
    let runs = counter_of(&existing, "runs") + 1;
    write_atomic_0600(
        &path,
        &format!(
            "runs={runs}\nallowed={}\ndenied={}\nfuel_used={}\nlast_run={now}\n",
            state.allowed, state.denied, state.fuel_used
        ),
    )?;
    rows.push(format!(
        "gate-result:{} allowed, {} denied; counters persisted 0600 (run {runs}); no module code executed",
        state.allowed, state.denied
    ));
    journal(
        &state_dir,
        "ext-runtime",
        "gate",
        &format!(
            "{} allowed, {} denied gate call(s)",
            state.allowed, state.denied
        ),
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ leg 5: compositor protocol depth

/// Encode a wl_display.get_registry request (object 1,
/// opcode 1, new_id argument) per the Wayland wire format.
pub fn wayland_get_registry(new_id: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&1u32.to_le_bytes()); // wl_display
    let size: u32 = 12;
    out.extend_from_slice(&((size << 16) | 1).to_le_bytes()); // size<<16 | opcode
    out.extend_from_slice(&new_id.to_le_bytes());
    out
}

/// Parse one Wayland wire message header + first argument
/// from a recorded fixture. Returns (object, opcode, size).
pub fn wayland_parse_header(buf: &[u8]) -> Option<(u32, u16, u16)> {
    if buf.len() < 8 {
        return None;
    }
    let object = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let word = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let size = (word >> 16) as u16;
    let opcode = (word & 0xffff) as u16;
    if size < 8 || usize::from(size) > buf.len() {
        return None;
    }
    Some((object, opcode, size))
}

/// DRM connector mode counts from a sysfs-like root:
/// (connectors, connected, total modes, max width seen).
/// Counts only; EDID/serials are never read.
pub fn drm_mode_counts(root: &Path) -> Option<(usize, usize, usize, u32)> {
    let entries = std::fs::read_dir(root).ok()?;
    let (mut connectors, mut connected, mut modes, mut max_w) = (0, 0, 0, 0u32);
    for entry in entries.filter_map(|e| e.ok()) {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.contains('-') {
            continue;
        }
        connectors += 1;
        if std::fs::read_to_string(entry.path().join("status"))
            .unwrap_or_default()
            .trim()
            == "connected"
        {
            connected += 1;
        }
        if let Ok(text) = std::fs::read_to_string(entry.path().join("modes")) {
            for line in text.lines().take(256) {
                modes += 1;
                if let Some((w, _)) = line.trim().split_once('x') {
                    if let Ok(w) = w.parse::<u32>() {
                        max_w = max_w.max(w);
                    }
                }
            }
        }
    }
    Some((connectors, connected, modes, max_w))
}

/// Window sync diff execution in scoped state: desired vs
/// current window model, diff applied to the scoped state
/// file (0600), counts returned. No compositor is touched.
pub fn window_sync_diff(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    let state_dir = scoped_dir(state_dir)?;
    ensure_dir(&state_dir)?;
    let path = state_dir.join("compositor_window_sync.txt");
    let current_text = std::fs::read_to_string(&path).unwrap_or_default();
    let current: Vec<String> = current_text
        .lines()
        .filter(|l| l.starts_with("window="))
        .map(|l| l.trim_start_matches("window=").to_string())
        .collect();
    // Desired model: three windows across two desktops.
    let desired = vec![
        "files:desktop-0:focused".to_string(),
        "terminal:desktop-0:visible".to_string(),
        "browser:desktop-1:visible".to_string(),
    ];
    let added = desired.iter().filter(|d| !current.contains(d)).count();
    let removed = current.iter().filter(|c| !desired.contains(c)).count();
    let kept = desired.len() - added;
    let mut text = format!("synced_at={now}\n");
    for window in &desired {
        text.push_str(&format!("window={window}\n"));
    }
    write_atomic_0600(&path, &text)?;
    Ok(vec![format!(
        "window-sync:diff executed in scoped state; {} desired, {added} added, {removed} removed, {kept} kept (0600)",
        desired.len()
    )])
}

/// Compositor depth: socket stat depth, handshake fixture
/// encode/parse, DRM mode counts, window sync diff.
pub fn compositor_deep_rows(
    state_dir: &Path,
    env: &dyn Fn(&str) -> Option<String>,
    now: i64,
) -> Vec<String> {
    let mut rows = Vec::new();
    // Wayland socket: $XDG_RUNTIME_DIR/$WAYLAND_DISPLAY.
    let wayland = match (env("XDG_RUNTIME_DIR"), env("WAYLAND_DISPLAY")) {
        (Some(runtime), Some(display)) if !display.contains('/') => {
            Some(PathBuf::from(runtime).join(display))
        }
        _ => None,
    };
    let wayland_present = wayland.as_deref().map(|p| p.exists()).unwrap_or(false);
    rows.push(format!(
        "compositor-deep:wayland socket {} (stat only, path redacted)",
        if wayland_present {
            "present"
        } else {
            "unavailable; no Wayland session"
        }
    ));
    // X11 sockets: /tmp/.X11-unix/X<n> count only.
    let x11 = std::fs::read_dir("/tmp/.X11-unix")
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .filter(|e| e.file_name().to_string_lossy().starts_with('X'))
                .count()
        })
        .unwrap_or(0);
    rows.push(format!(
        "compositor-x11:{x11} X11 socket(s) counted (stat only){}",
        if x11 == 0 { "; unavailable" } else { "" }
    ));
    // Handshake fixture: encode get_registry, parse a
    // recorded-shape wl_registry.global event header.
    let request = wayland_get_registry(2);
    let mut event = Vec::new();
    event.extend_from_slice(&2u32.to_le_bytes()); // registry object
    event.extend_from_slice(&((24u32 << 16) | 0).to_le_bytes()); // global opcode 0
    event.extend_from_slice(&[0u8; 16]);
    let parsed = wayland_parse_header(&event);
    rows.push(format!(
        "compositor-handshake:fixture executed; get_registry {} B, global event {}",
        request.len(),
        match parsed {
            Some((object, opcode, size)) => format!("object {object} opcode {opcode} size {size}"),
            None => "FAILED".to_string(),
        }
    ));
    match drm_mode_counts(Path::new("/sys/class/drm")) {
        Some((connectors, connected, modes, max_w)) => rows.push(format!(
            "compositor-drm:{connectors} connector(s), {connected} connected, {modes} mode(s), max width {max_w} (counts only, no serials)"
        )),
        None => rows.push(
            "compositor-drm:unavailable; /sys/class/drm unreadable".into(),
        ),
    }
    match window_sync_diff(state_dir, now) {
        Ok(sync) => rows.extend(sync),
        Err(e) => rows.push(format!("window-sync:refused: {e}")),
    }
    rows.push("compositor-control:none; no window moved, focused or launched live".into());
    journal(
        state_dir,
        "compositor-deep",
        "probe",
        &format!("wayland {}, x11 {x11}", wayland_present),
        now,
    );
    rows
}

// ------------------------------------------------------------ leg 6: session depth

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogindFixture {
    pub seats: usize,
    pub sessions: usize,
    pub active_sessions: usize,
    pub idle_hint_sessions: usize,
    pub locked_sessions: usize,
}

/// Parse logind seat/session properties from a recorded
/// fixture (`seat=..` / `session=..;active=..;idle=..;
/// locked=..` lines). Counts only; ids/users never kept.
pub fn parse_logind_fixture(text: &str) -> LogindFixture {
    let mut out = LogindFixture::default();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("seat=") {
            out.seats += 1;
        } else if line.starts_with("session=") {
            out.sessions += 1;
            if line.contains("active=true") {
                out.active_sessions += 1;
            }
            if line.contains("idle=true") {
                out.idle_hint_sessions += 1;
            }
            if line.contains("locked=true") {
                out.locked_sessions += 1;
            }
        }
    }
    out
}

const LOGIND_FIXTURE: &str = "\
seat=seat0;can-graphical=true\n\
session=fixture-1;seat=seat0;active=true;idle=false;locked=false\n\
session=fixture-2;seat=seat0;active=false;idle=true;locked=true\n";

/// Session depth: fixture property parse, live read-only
/// counts, idle/inhibitor model execution in scoped
/// state, lock/session action journal (plan entries only).
pub fn session_deep_rows(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    let state_dir = scoped_dir(state_dir)?;
    ensure_dir(&state_dir)?;
    let fixture = parse_logind_fixture(LOGIND_FIXTURE);
    let mut rows = vec![format!(
        "session-deep:logind fixture parsed; {} seat(s), {} session(s), {} active, {} idle-hint, {} locked (counts only)",
        fixture.seats,
        fixture.sessions,
        fixture.active_sessions,
        fixture.idle_hint_sessions,
        fixture.locked_sessions
    )];
    let seats_live = std::fs::read_dir("/run/systemd/seats")
        .map(|e| e.count())
        .ok();
    let users_live = std::fs::read_dir("/run/user")
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .filter(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .chars()
                        .all(|c| c.is_ascii_digit())
                })
                .count()
        })
        .ok();
    rows.push(match (seats_live, users_live) {
        (Some(seats), Some(users)) => format!(
            "session-live:read-only counts executed; {seats} seat entr(ies), {users} runtime dir(s), ids never listed"
        ),
        _ => "session-live:unavailable; logind runtime dirs not readable; never fake-healthy"
            .into(),
    });
    // Idle/inhibitor model: take/release inhibitors, idle
    // deadline computation, persisted counters (0600).
    let path = state_dir.join("session_idle_state.txt");
    let existing = std::fs::read_to_string(&path).unwrap_or_default();
    let runs = counter_of(&existing, "runs") + 1;
    let idle_after_secs = 300u64;
    let inhibitors = ["idle", "sleep"];
    let idle_blocked = inhibitors.contains(&"idle");
    let deadline = if idle_blocked {
        "blocked by idle inhibitor".to_string()
    } else {
        format!("{}s", idle_after_secs)
    };
    write_atomic_0600(
        &path,
        &format!(
            "runs={runs}\ninhibitors={}\nidle_after_secs={idle_after_secs}\nlast_run={now}\n",
            inhibitors.len()
        ),
    )?;
    rows.push(format!(
        "session-idle:model executed; {} inhibitor(s), idle {deadline}, 0600 (run {runs})",
        inhibitors.len()
    ));
    // Lock/session action journal: plan entries only.
    journal(
        &state_dir,
        "session-deep",
        "action-plan",
        "lock/sign-out/sleep plans journalled; nothing executed",
        now,
    );
    rows.push(
        "session-actions:lock/sign-out/sleep are journalled plans only; nothing executes".into(),
    );
    Ok(rows)
}

// ------------------------------------------------------------ leg 7: accessibility depth

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AtSpiFixture {
    pub apps: usize,
    pub windows: usize,
    pub focusable: usize,
    pub max_depth: usize,
}

/// Parse an AT-SPI registry fixture (`app=..` /
/// `node=depth:role:focusable` lines) into tree counts.
/// Labels/roles beyond counts are never returned.
pub fn parse_atspi_fixture(text: &str) -> AtSpiFixture {
    let mut out = AtSpiFixture::default();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("app=") {
            out.apps += 1;
        } else if let Some(rest) = line.strip_prefix("node=") {
            let parts: Vec<&str> = rest.split(':').collect();
            if parts.len() >= 3 {
                if let Ok(depth) = parts[0].parse::<usize>() {
                    out.max_depth = out.max_depth.max(depth);
                }
                if parts[1] == "window" {
                    out.windows += 1;
                }
                if parts[2] == "true" {
                    out.focusable += 1;
                }
            }
        }
    }
    out
}

const ATSPI_FIXTURE: &str = "\
app=fixture-shell\n\
node=0:window:true\n\
node=1:panel:false\n\
node=2:button:true\n\
node=2:button:true\n\
app=fixture-files\n\
node=0:window:true\n\
node=1:list:true\n";

/// Accessibility depth: AT-SPI registry fixture counts,
/// announcement queue model, magnification/focus tracking
/// model in scoped state. No typed content accepted.
pub fn a11y_deep_rows(
    state_dir: &Path,
    env: &dyn Fn(&str) -> Option<String>,
    now: i64,
) -> Result<Vec<String>, String> {
    let state_dir = scoped_dir(state_dir)?;
    ensure_dir(&state_dir)?;
    let fixture = parse_atspi_fixture(ATSPI_FIXTURE);
    let bus_present = env("AT_SPI_BUS_ADDRESS")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    let mut rows = vec![format!(
        "a11y-deep:AT-SPI fixture executed; {} app(s), {} window(s), {} focusable, depth {}",
        fixture.apps, fixture.windows, fixture.focusable, fixture.max_depth
    )];
    rows.push(format!(
        "a11y-bus:{} (presence only, value redacted)",
        if bus_present {
            "AT_SPI_BUS_ADDRESS set"
        } else {
            "unavailable; no AT-SPI bus address"
        }
    ));
    // Announcement queue model: enqueue polite/assertive,
    // drain in priority order, counters persisted.
    let path = state_dir.join("a11y_announce_state.txt");
    let existing = std::fs::read_to_string(&path).unwrap_or_default();
    let runs = counter_of(&existing, "runs") + 1;
    let mut queue: Vec<(&str, u8)> = vec![("polite", 1), ("assertive", 2), ("polite", 1)];
    queue.sort_by_key(|(_, priority)| std::cmp::Reverse(*priority));
    let drained = queue.len();
    let assertive_first = queue.first().map(|(kind, _)| *kind) == Some("assertive");
    // Magnification/focus model: zoom steps + focus moves.
    let zoom_steps = [100u32, 150, 200, 150];
    let focus_moves = 3u32;
    write_atomic_0600(
        &path,
        &format!(
            "runs={runs}\nannounced={drained}\nzoom_percent={}\nfocus_moves={focus_moves}\nlast_run={now}\n",
            zoom_steps[zoom_steps.len() - 1]
        ),
    )?;
    rows.push(format!(
        "a11y-announce:queue model executed; {drained} announcement(s) drained, assertive first: {assertive_first}; no text stored"
    ));
    rows.push(format!(
        "a11y-magnify:model executed; zoom {}% -> {}%, {focus_moves} focus move(s) tracked, counters 0600 (run {runs})",
        zoom_steps[0],
        zoom_steps[zoom_steps.len() - 1]
    ));
    rows.push("privacy:no typed content accepted or stored; counts only".into());
    journal(
        &state_dir,
        "a11y-deep",
        "model",
        &format!("{} app(s), {drained} announcement(s)", fixture.apps),
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ agent assess (plan only)

pub fn agent_assess3(op: &str) -> Option<Result<Vec<String>, String>> {
    let row = match op {
        "indexer-deep-plan" => "assess:indexer depth (rename/tombstone/compaction/ranked query/verify/rebuild) executes in the scoped demo corpus host-side; agents see counts only and cannot build, query, compact or rebuild the index",
        "dbus-plan" => "assess:the D-Bus read-only client (own-code wire subset: Hello/ListNames/GetNameOwner only) runs host-side with caps/timeouts and counts-only redaction; agents cannot call bus methods",
        "ipp-plan" => "assess:IPP Get-Printer-Attributes/Get-Jobs encoding and fixture parsing execute host-side with a localhost-only connect probe; agents cannot print, cancel or contact printers",
        "ext-runtime-plan" => "assess:the extension runtime gate decides declared vs granted vs attempted calls for first-party test modules with fuel/memory caps and revocation enforcement; agents cannot grant capabilities or execute third-party code",
        "compositor-deep-plan" => "assess:compositor depth (socket stat, handshake fixture, DRM mode counts, scoped window-sync diff) executes host-side; agents cannot move, focus or launch windows",
        "session-deep-plan" => "assess:session depth (logind fixture parse, live counts, idle/inhibitor model, action journal) executes host-side; agents cannot lock, sign out or change power state",
        "a11y-deep-plan" => "assess:accessibility depth (AT-SPI fixture counts, announcement queue, magnification/focus model) executes host-side; agents cannot read the accessibility tree or inject input",
        _ => return None,
    };
    Some(Ok(vec![row.to_string()]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-hostdeep-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn shell_next30_indexer_deep_rename_tombstone_rank_verify_compact() {
        let dir = temp_dir("indexer");
        let rows = indexer_deep_proof(&dir, 1000).unwrap();
        assert!(
            rows[0].contains("1 renamed, 1 changed, 1 removed, 1 same"),
            "{rows:?}"
        );
        assert!(rows[1].contains("1 recorded"), "{rows:?}");
        // Ranking: alpha has tf 3 (+name miss), gamma tf 2.
        assert!(rows[2].contains("notes/alpha.txt (score 3)"), "{rows:?}");
        assert!(rows[3].contains("0 mismatch(es)"), "{rows:?}");
        assert!(rows[4].contains("rebuild plan executed"), "{rows:?}");
        // After compaction+rebuild: 3 live, 0 tombstones, 0600.
        let counts = indexer_deep_counts(&dir);
        assert!(counts[0].contains("3 live, 0 tombstone(s)"), "{counts:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(INDEX2_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Pure merge: rename detection by hash.
        let prev = vec![Index2Entry {
            rel: "a.txt".into(),
            size: 3,
            mtime: 1,
            hash: "h1".into(),
            tf: vec![],
            tombstone: false,
        }];
        let fresh = vec![Index2Entry {
            rel: "b.txt".into(),
            size: 3,
            mtime: 2,
            hash: "h1".into(),
            tf: vec![("x".into(), 1)],
            tombstone: false,
        }];
        let (merged, diff) = index2_merge(&prev, fresh);
        assert_eq!((diff.renamed, diff.removed, diff.added), (1, 0, 0));
        assert_eq!(merged.len(), 1);
        // Rank: tf first, recency tie-break, tombstones excluded.
        let entries = vec![
            Index2Entry {
                rel: "old.txt".into(),
                mtime: 10,
                tf: vec![("indexer".into(), 2)],
                ..Default::default()
            },
            Index2Entry {
                rel: "new.txt".into(),
                mtime: 20,
                tf: vec![("indexer".into(), 2)],
                ..Default::default()
            },
            Index2Entry {
                rel: "gone.txt".into(),
                mtime: 30,
                tf: vec![("indexer".into(), 9)],
                tombstone: true,
                ..Default::default()
            },
        ];
        let ranked = index2_rank(&entries, "indexer");
        assert_eq!(ranked[0].0, "new.txt");
        assert_eq!(ranked.len(), 2);
        let journal = std::fs::read_to_string(dir.join(crate::host_exec::JOURNAL_FILE)).unwrap();
        assert!(journal.contains("indexer-deep|proof|"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next30_dbus_wire_fixture_and_honest_unavailable() {
        // Encode + parse round-trip for all three calls.
        for (member, arg) in [
            ("Hello", None),
            ("ListNames", None),
            ("GetNameOwner", Some("org.freedesktop.DBus")),
        ] {
            let call = dbus_wire::encode_call(
                3,
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                member,
                "org.freedesktop.DBus",
                arg,
            );
            let msg = dbus_wire::parse_message(&call).unwrap();
            assert_eq!(msg.msg_type, dbus_wire::MSG_METHOD_CALL);
            assert_eq!(msg.serial, 3);
            assert_eq!(dbus_wire::message_len(&call), Some(call.len()));
            if let Some(expected) = arg {
                assert_eq!(msg.signature, "s");
                assert_eq!(dbus_wire::body_string(&msg.body).unwrap(), expected);
            }
        }
        // Fixture reply parse + counts.
        let fixture = dbus_wire::fixture_listnames_reply(
            9,
            7,
            &[":1.42", "org.freedesktop.DBus", "org.example.Fixture"],
        );
        let msg = dbus_wire::parse_message(&fixture).unwrap();
        assert_eq!(msg.reply_serial, Some(7));
        assert_eq!(msg.signature, "as");
        let names = dbus_wire::body_string_array(&msg.body).unwrap();
        assert_eq!(names.len(), 3);
        // Malformed input refuses.
        assert!(dbus_wire::parse_message(&[0u8; 4]).is_none());
        assert!(dbus_wire::parse_message(b"xxxx").is_none());
        // No bus env: fixture executes, live unavailable.
        let dir = temp_dir("dbus");
        let rows = dbus_rows(&dir, &|_| None, 1100);
        assert!(rows[0].contains("fixture"), "{rows:?}");
        assert!(rows[0].contains("3 name(s)"), "{rows:?}");
        assert!(
            rows.iter().any(|r| r.starts_with("dbus-live:unavailable")),
            "{rows:?}"
        );
        assert!(rows.iter().all(|r| !r.contains("org.example.Fixture")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next30_ipp_encode_parse_fixture_localhost_only() {
        let req = ipp_encode_request(
            IPP_GET_PRINTER_ATTRIBUTES,
            42,
            "ipp://localhost/printers/fixture",
        )
        .unwrap();
        assert_eq!(&req[0..2], &[1, 1]);
        assert_eq!(u16::from_be_bytes([req[2], req[3]]), 0x000B);
        assert_eq!(*req.last().unwrap(), 0x03);
        // Non-allowlisted ops and non-localhost URIs refuse.
        assert!(ipp_encode_request(0x0002, 1, "ipp://localhost/x").is_err()); // Print-Job
        assert!(ipp_encode_request(0x0008, 1, "ipp://localhost/x").is_err()); // Cancel-Job
        assert!(ipp_encode_request(IPP_GET_JOBS, 1, "ipp://192.0.2.1/printers/x").is_err());
        let resp = ipp_parse_response(&ipp_fixture_response()).unwrap();
        assert_eq!(resp.status, 0);
        assert_eq!(resp.request_id, 42);
        assert_eq!(resp.printer_groups, 1);
        assert_eq!(resp.job_groups, 1);
        assert_eq!(resp.printer_state, Some(3));
        assert!(ipp_parse_response(&[0u8; 4]).is_err());
        let dir = temp_dir("ipp");
        let rows = ipp_rows(&dir, 1200);
        assert!(rows[0].starts_with("ipp-encode:executed"), "{rows:?}");
        assert!(rows[1].contains("state 3"), "{rows:?}");
        assert!(rows.iter().all(|r| !r.contains("FixturePrinter")));
        assert!(rows.iter().any(|r| r.starts_with("ipp-live:")), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next30_extension_runtime_gate_caps_revocation() {
        // WASM validation: good module, bad magic, component.
        let info = wasm_validate(&first_party_module()).unwrap();
        assert_eq!(info.sections, 4);
        assert_eq!(info.function_section_entries, Some(1));
        assert_eq!(info.memory_section_entries, Some(1));
        assert!(wasm_validate(b"not wasm at all").is_err());
        let mut component = first_party_module();
        component[4..8].copy_from_slice(&[0x0d, 0x00, 0x01, 0x00]);
        assert!(wasm_validate(&component)
            .unwrap_err()
            .contains("component-model"));
        // Gate decision table.
        let limits = GateLimits {
            fuel_cap: 10,
            memory_page_cap: 2,
            call_cap: 8,
        };
        let declared = vec!["panel".to_string()];
        let granted = vec!["panel".to_string()];
        let mut state = GateState::default();
        assert_eq!(
            gate_call(&mut state, &limits, "panel", &declared, &granted, &[], 5, 1).0,
            "allowed"
        );
        assert_eq!(
            gate_call(
                &mut state,
                &limits,
                "panel",
                &declared,
                &granted,
                &[],
                100,
                1
            )
            .1,
            "fuel cap exceeded"
        );
        assert_eq!(
            gate_call(
                &mut state,
                &limits,
                "panel",
                &declared,
                &granted,
                &["panel".to_string()],
                1,
                1
            )
            .1,
            "revoked; revocation enforced in gate"
        );
        assert_eq!(
            gate_call(
                &mut state,
                &limits,
                "credentials",
                &declared,
                &granted,
                &[],
                1,
                1
            )
            .0,
            "denied"
        );
        // Full proof sequence.
        let dir = temp_dir("ext-runtime");
        let rows = extension_runtime_proof(&dir, 1300).unwrap();
        assert!(rows[0].starts_with("ext-runtime:gate executed"), "{rows:?}");
        assert!(
            rows.iter().any(|r| r.starts_with("gate:panel:allowed")),
            "{rows:?}"
        );
        assert!(
            rows.iter()
                .any(|r| r.contains("revoked; revocation enforced")),
            "{rows:?}"
        );
        assert!(
            rows.iter()
                .any(|r| r.starts_with("gate-result:1 allowed, 6 denied")),
            "{rows:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next30_compositor_session_a11y_deep_models() {
        // Wayland fixture encode/parse.
        let request = wayland_get_registry(2);
        assert_eq!(request.len(), 12);
        assert_eq!(wayland_parse_header(&request), Some((1, 1, 12)));
        assert!(wayland_parse_header(&[0u8; 4]).is_none());
        // DRM mode counts over a scoped sysfs-shaped fixture.
        let dir = temp_dir("deep-models");
        let drm = dir.join("drm");
        ensure_dir(&drm.join("card0-HDMI-A-1")).unwrap();
        ensure_dir(&drm.join("card0-DP-1")).unwrap();
        write_atomic_0600(&drm.join("card0-HDMI-A-1/status"), "connected\n").unwrap();
        write_atomic_0600(&drm.join("card0-HDMI-A-1/modes"), "1920x1080\n1280x720\n").unwrap();
        write_atomic_0600(&drm.join("card0-DP-1/status"), "disconnected\n").unwrap();
        write_atomic_0600(&drm.join("card0-DP-1/modes"), "").unwrap();
        assert_eq!(drm_mode_counts(&drm), Some((2, 1, 2, 1920)));
        // Compositor rows with no session env: honest.
        let rows = compositor_deep_rows(&dir, &|_| None, 1400);
        assert!(rows[0].contains("unavailable"), "{rows:?}");
        assert!(
            rows.iter()
                .any(|r| r.starts_with("window-sync:diff executed")),
            "{rows:?}"
        );
        // Second sync is a no-op diff.
        let again = window_sync_diff(&dir, 1401).unwrap();
        assert!(again[0].contains("0 added, 0 removed, 3 kept"), "{again:?}");
        // Session fixture + model.
        let fixture = parse_logind_fixture(LOGIND_FIXTURE);
        assert_eq!(
            (fixture.seats, fixture.sessions, fixture.active_sessions),
            (1, 2, 1)
        );
        let rows = session_deep_rows(&dir, 1500).unwrap();
        assert!(
            rows[0].starts_with("session-deep:logind fixture"),
            "{rows:?}"
        );
        assert!(
            rows.iter()
                .any(|r| r.starts_with("session-idle:model executed")),
            "{rows:?}"
        );
        assert!(
            rows.iter().any(|r| r.contains("nothing executes")),
            "{rows:?}"
        );
        // A11y fixture + models.
        let fixture = parse_atspi_fixture(ATSPI_FIXTURE);
        assert_eq!(
            (fixture.apps, fixture.windows, fixture.focusable),
            (2, 2, 5)
        );
        let rows = a11y_deep_rows(&dir, &|_| None, 1600).unwrap();
        assert!(rows[0].starts_with("a11y-deep:AT-SPI"), "{rows:?}");
        assert!(
            rows.iter().any(|r| r.starts_with("a11y-bus:unavailable")),
            "{rows:?}"
        );
        assert!(
            rows.iter()
                .any(|r| r.starts_with("a11y-announce:queue model executed")),
            "{rows:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next30_agent_assess3_plan_only() {
        for op in [
            "indexer-deep-plan",
            "dbus-plan",
            "ipp-plan",
            "ext-runtime-plan",
            "compositor-deep-plan",
            "session-deep-plan",
            "a11y-deep-plan",
        ] {
            let rows = agent_assess3(op).unwrap().unwrap();
            assert!(rows[0].starts_with("assess:"), "{op}");
        }
        for op in [
            "indexer-deep-build",
            "dbus-call",
            "ipp-print",
            "ext-runtime-run",
            "compositor-control",
            "session-lock",
            "a11y-inject",
            "power-off",
            "unlock",
        ] {
            assert!(agent_assess3(op).is_none(), "{op} must not assess");
        }
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;

    fn ipp_attr(out: &mut Vec<u8>, tag: u8, name: &[u8], value: &[u8]) {
        out.push(tag);
        out.extend_from_slice(&(name.len() as u16).to_be_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value);
    }
    fn ipp_base() -> Vec<u8> {
        let mut out = vec![1, 1, 0, 0];
        out.extend_from_slice(&42i32.to_be_bytes());
        out.push(0x01);
        ipp_attr(&mut out, 0x47, b"attributes-charset", b"utf-8");
        out.push(0x04);
        ipp_attr(&mut out, 0x23, b"printer-state", &3i32.to_be_bytes());
        out.push(0x03);
        out
    }

    #[test]
    fn proof10_ipp_framing_exact() {
        assert!(ipp_parse_response(&ipp_base()).is_ok());
        let mut bad_version = ipp_base();
        bad_version[0] = 9;
        bad_version[1] = 9;
        assert!(ipp_parse_response(&bad_version).is_err(), "bad version");
        let mut no_end = ipp_base();
        no_end.pop();
        assert!(ipp_parse_response(&no_end).is_err(), "missing end tag");
        let mut trailing = ipp_base();
        trailing.extend_from_slice(b"junk");
        assert!(ipp_parse_response(&trailing).is_err(), "trailing bytes");
        // Attribute before any delimiter group.
        let mut out = vec![1, 1, 0, 0];
        out.extend_from_slice(&1i32.to_be_bytes());
        ipp_attr(&mut out, 0x47, b"attributes-charset", b"utf-8");
        out.push(0x03);
        assert!(ipp_parse_response(&out).is_err(), "attr before group");
        // Unknown delimiter tag.
        let mut out = ipp_base();
        let pos = out.iter().position(|b| *b == 0x04).unwrap();
        out[pos] = 0x0f;
        assert!(ipp_parse_response(&out).is_err(), "unknown delimiter");
    }

    #[test]
    fn proof10_ipp_printer_state_unambiguous() {
        // Duplicate printer-state (idle then stopped) must not last-win.
        let mut out = vec![1, 1, 0, 0];
        out.extend_from_slice(&1i32.to_be_bytes());
        out.push(0x01);
        out.push(0x04);
        ipp_attr(&mut out, 0x23, b"printer-state", &3i32.to_be_bytes());
        ipp_attr(&mut out, 0x23, b"printer-state", &5i32.to_be_bytes());
        out.push(0x03);
        assert!(ipp_parse_response(&out).is_err(), "duplicate state");
        // Out-of-range enum value.
        let mut out = ipp_base();
        let n = out.len();
        out[n - 5..n - 1].copy_from_slice(&99i32.to_be_bytes());
        assert!(ipp_parse_response(&out).is_err(), "state 99");
        // Wrong value tag / length for printer-state is not "absent".
        let mut out = vec![1, 1, 0, 0];
        out.extend_from_slice(&1i32.to_be_bytes());
        out.push(0x01);
        out.push(0x04);
        ipp_attr(&mut out, 0x42, b"printer-state", b"idle");
        out.push(0x03);
        assert!(ipp_parse_response(&out).is_err(), "state as name");
        // Non-UTF8 attribute name must not silently become "".
        let mut out = vec![1, 1, 0, 0];
        out.extend_from_slice(&1i32.to_be_bytes());
        out.push(0x01);
        ipp_attr(&mut out, 0x47, b"\xff\xfe", b"utf-8");
        out.push(0x03);
        assert!(ipp_parse_response(&out).is_err(), "non-utf8 name");
        // Continuation value (empty name) with no preceding attribute.
        let mut out = vec![1, 1, 0, 0];
        out.extend_from_slice(&1i32.to_be_bytes());
        out.push(0x01);
        ipp_attr(&mut out, 0x47, b"", b"utf-8");
        out.push(0x03);
        assert!(ipp_parse_response(&out).is_err(), "orphan continuation");
    }

    #[test]
    fn proof10_wasm_sections_exact() {
        let head = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        // Duplicate non-custom (type) section.
        let mut m = head.to_vec();
        m.extend_from_slice(&[0x01, 0x04, 0x01, 0x60, 0x00, 0x00]);
        m.extend_from_slice(&[0x01, 0x04, 0x01, 0x60, 0x00, 0x00]);
        assert!(wasm_validate(&m).is_err(), "duplicate type section");
        // Empty function section: count missing, must not read past end.
        let mut m = head.to_vec();
        m.extend_from_slice(&[0x03, 0x00]);
        assert!(wasm_validate(&m).is_err(), "empty function section");
        // Function count claiming more entries than section holds.
        let mut m = head.to_vec();
        m.extend_from_slice(&[0x03, 0x02, 0x05, 0x00]);
        assert!(wasm_validate(&m).is_err(), "count overruns section");
        // Non-canonical LEB section size (0 encoded in two bytes).
        let mut m = head.to_vec();
        m.extend_from_slice(&[0x00, 0x80, 0x00]);
        assert!(wasm_validate(&m).is_err(), "non-canonical LEB");
    }

    #[test]
    fn proof10_gate_credentials_spelling_and_forged_counters() {
        let limits = GateLimits {
            fuel_cap: 100,
            memory_page_cap: 4,
            call_cap: 10,
        };
        for cap in ["Credentials", " credentials ", "CREDENTIALS", "credential"] {
            let declared = vec![cap.to_string()];
            let granted = vec![cap.to_string()];
            let mut st = GateState::default();
            assert_eq!(
                gate_call(&mut st, &limits, cap, &declared, &granted, &[], 1, 1).0,
                "denied",
                "{cap:?} must never be grantable"
            );
        }
        // Forged saturated counters: no panic/wrap, no allowance.
        let declared = vec!["panel".to_string()];
        let granted = vec!["panel".to_string()];
        let mut st = GateState {
            fuel_used: u64::MAX - 1,
            calls: u32::MAX,
            allowed: u32::MAX,
            denied: u32::MAX,
        };
        let big = GateLimits {
            fuel_cap: u64::MAX,
            memory_page_cap: 4,
            call_cap: u32::MAX,
        };
        assert_eq!(
            gate_call(&mut st, &big, "panel", &declared, &granted, &[], 2, 1).0,
            "denied"
        );
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_ipp_uri_localhost_spoof_refused() {
        for uri in [
            "ipp://localhost.evil.example/ipp",
            "ipp://localhost@evil.example/ipp",
            "ipp://localhost:631@evil.example/ipp",
        ] {
            assert!(
                ipp_encode_request(IPP_GET_PRINTER_ATTRIBUTES, 1, uri).is_err(),
                "{uri} accepted"
            );
        }
        assert!(
            ipp_encode_request(IPP_GET_PRINTER_ATTRIBUTES, 0, "ipp://localhost/ipp").is_err(),
            "request_id 0 accepted"
        );
        assert!(ipp_encode_request(
            IPP_GET_PRINTER_ATTRIBUTES,
            1,
            "ipp://localhost:631/ipp/print"
        )
        .is_ok());
    }
}
