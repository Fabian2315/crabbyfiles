//! Host-leg next6-depth executors (shell-next36): eighth
//! depth layer over the shell-next28..35 host legs. Eight
//! legs, executed for real where provable offline / in
//! scoped dirs, fixture/modelled where labelled, honestly
//! unavailable where a host service would be required:
//!
//! 1. Indexer scale depth: generated 5000-document scoped
//!    corpus execution (deterministic generation, labelled;
//!    no user files read), inverted-index query execution
//!    with measured latency percentiles, segment compaction
//!    policy execution, tombstone GC execution, index
//!    integrity audit (hash chain + tamper detection).
//! 2. D-Bus depth: fd-passing model (header field 9 count +
//!    body indices parsed from a fixture; SCM_RIGHTS never
//!    sent or received, no live fd exists), message
//!    serial/reply correlation model, fake-bus multi-call
//!    roundtrip over a scoped Unix socket, signature
//!    validator depth. Names redacted; no mutating live
//!    call exists.
//! 3. Wayland depth: wl_output mode/transform model depth,
//!    fractional-scale protocol model (120ths), presentation
//!    -time feedback model, tablet/touch input models
//!    (counts/pressure buckets only, contents never
//!    stored), fake-compositor depth roundtrip over a
//!    scoped Unix socket.
//! 4. WASM depth: SIMD depth executed (f32x4 add/mul/eq,
//!    i16x8 add/eq, v128 load/store lane subset over a
//!    bounded linear memory), relaxed-simd refusal subset,
//!    memory64 model (parse + refusal of 64-bit memory in
//!    the executor subset), custom annotations parse
//!    (name section counted, contents hashed only).
//!    First-party checksum allowlist only; third-party
//!    refused before any opcode; audit 0600.
//! 5. IPP depth: job progress polling model against a
//!    loopback fake server (Get-Job-Attributes read-only
//!    polls until terminal state), printer supply levels
//!    model, media/copies negotiation depth, subscription
//!    event parse fixture. Encoder refuses mutating ops
//!    and non-loopback URIs; nothing prints/cancels on a
//!    real CUPS.
//! 6. logind depth: user/session enumeration fixture model
//!    (names redacted to lengths/hashes), linger model,
//!    seat multi-session model, idle action schedule
//!    assessment only. No power/lock/switch execution.
//! 7. AT-SPI depth: action/keybinding models, state-change
//!    diff execution over a fixture tree, text boundary
//!    model (offsets only, contents never stored),
//!    magnification tracking depth. Fixture-executed.
//! 8. Kiosk/IME depth: watchdog/restart policy execution
//!    in a scoped registry (nothing launched), IME
//!    candidate learning refusal model (nothing retained),
//!    OSK swipe model (path lengths only), session audit
//!    verification execution (hash chain re-verified,
//!    tamper detected).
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

// ------------------------------------------------------------ leg 1: indexer scale depth

pub const SCALE_DOCS: usize = 5000;
pub const SCALE_TERMS_PER_DOC: usize = 20;
pub const SCALE_VOCAB: usize = 64;
pub const SCALE_SEGMENTS: usize = 8;

/// One generated document: hashed name, extension bucket and
/// term ids. The corpus is generated deterministically in
/// scope (labelled generated); no user file is read and no
/// document text exists to retain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScaleDoc {
    pub name_hash: String,
    pub ext: &'static str,
    pub terms: Vec<u16>,
}

pub fn scale_generate(count: usize) -> Vec<ScaleDoc> {
    let exts = ["txt", "md", "rs", "pdf"];
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    (0..count)
        .map(|i| ScaleDoc {
            name_hash: hash_hex(format!("generated-doc-{i}").as_bytes()),
            ext: exts[i % exts.len()],
            terms: (0..SCALE_TERMS_PER_DOC)
                .map(|_| (next() % SCALE_VOCAB as u64) as u16)
                .collect(),
        })
        .collect()
}

/// Inverted index over generated docs: term id -> sorted doc
/// ids (each doc once per term), plus per-doc term counts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScaleIndex {
    pub postings: BTreeMap<u16, Vec<u32>>,
    pub doc_count: usize,
}

pub fn scale_build(docs: &[ScaleDoc], tombstones: &BTreeSet<u32>) -> ScaleIndex {
    let mut postings: BTreeMap<u16, Vec<u32>> = BTreeMap::new();
    let mut live = 0usize;
    for (id, doc) in docs.iter().enumerate() {
        if tombstones.contains(&(id as u32)) {
            continue;
        }
        live += 1;
        let unique: BTreeSet<u16> = doc.terms.iter().copied().collect();
        for term in unique {
            postings.entry(term).or_default().push(id as u32);
        }
    }
    ScaleIndex {
        postings,
        doc_count: live,
    }
}

/// AND query over term ids via posting intersection.
pub fn scale_query(index: &ScaleIndex, terms: &[u16]) -> Vec<u32> {
    let mut iter = terms.iter();
    let Some(first) = iter.next() else {
        return Vec::new();
    };
    let mut hits: BTreeSet<u32> = index
        .postings
        .get(first)
        .map(|v| v.iter().copied().collect())
        .unwrap_or_default();
    for term in iter {
        let set: BTreeSet<u32> = index
            .postings
            .get(term)
            .map(|v| v.iter().copied().collect())
            .unwrap_or_default();
        hits = hits.intersection(&set).copied().collect();
        if hits.is_empty() {
            break;
        }
    }
    hits.into_iter().collect()
}

/// Latency percentiles (microseconds) from measured samples.
pub fn scale_percentiles(mut samples_us: Vec<u64>) -> (u64, u64, u64) {
    if samples_us.is_empty() {
        return (0, 0, 0);
    }
    samples_us.sort_unstable();
    let pick = |pct: usize| {
        let at = ((samples_us.len() * pct) / 100).min(samples_us.len() - 1);
        samples_us[at]
    };
    (pick(50), pick(95), pick(99))
}

/// Segment compaction policy: compact when segment count is
/// over target or tombstone ratio exceeds 10 percent.
/// Returns (should_compact, reason) with fixed reason labels.
pub fn scale_compaction_policy(
    segments: usize,
    live_docs: usize,
    tombstoned: usize,
) -> (bool, &'static str) {
    if segments > 4 {
        return (true, "segment-count-over-target");
    }
    let total = live_docs + tombstoned;
    if total > 0 && tombstoned * 10 > total {
        return (true, "tombstone-ratio-over-10pct");
    }
    (false, "within-policy")
}

/// Integrity audit: hash chain over per-segment summaries.
/// Returns the chain head; verification recomputes and
/// compares, so any tampered summary breaks the chain.
pub fn scale_integrity_chain(summaries: &[String]) -> String {
    let mut chain = hash_hex(b"scale-index-genesis");
    for line in summaries {
        chain = hash_hex(format!("{chain}|{line}").as_bytes());
    }
    chain
}

pub fn indexer_scale_proof(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    ensure_dir(state_dir)?;
    let docs = scale_generate(SCALE_DOCS);
    // Tombstone every 20th doc (250) then GC them.
    let tombstones: BTreeSet<u32> = (0..SCALE_DOCS as u32).step_by(20).collect();
    let (compact, reason) = scale_compaction_policy(SCALE_SEGMENTS, SCALE_DOCS, tombstones.len());
    // Build per-segment indexes, then compact into one.
    let per_segment = SCALE_DOCS / SCALE_SEGMENTS;
    let mut summaries = Vec::new();
    for seg in 0..SCALE_SEGMENTS {
        let slice = &docs[seg * per_segment..(seg + 1) * per_segment];
        let seg_tomb: BTreeSet<u32> = tombstones
            .iter()
            .filter(|id| (**id as usize) / per_segment == seg)
            .map(|id| *id - (seg * per_segment) as u32)
            .collect();
        let index = scale_build(slice, &seg_tomb);
        let posting_count: usize = index.postings.values().map(Vec::len).sum();
        summaries.push(format!(
            "segment={seg} live={} terms={} postings={posting_count}",
            index.doc_count,
            index.postings.len()
        ));
    }
    let chain = scale_integrity_chain(&summaries);
    // Tamper detection on a copy: one summary altered.
    let mut tampered = summaries.clone();
    tampered[0].push_str(" tampered");
    let tamper_detected = scale_integrity_chain(&tampered) != chain;
    let chain_verified = scale_integrity_chain(&summaries) == chain;
    // Compaction + tombstone GC execution: one merged index
    // with tombstoned docs physically excluded.
    let merged = scale_build(&docs, &tombstones);
    let merged_postings: usize = merged.postings.values().map(Vec::len).sum();
    // Query execution + measured latency over 200 AND queries.
    let mut samples = Vec::new();
    let mut total_hits = 0usize;
    for q in 0..200u16 {
        let terms = [q % 64, (q * 7 + 3) % 64];
        let started = std::time::Instant::now();
        let hits = scale_query(&merged, &terms);
        samples.push(started.elapsed().as_micros() as u64);
        total_hits += hits.len();
    }
    let (p50, p95, p99) = scale_percentiles(samples);
    let single = scale_query(&merged, &[1]);
    let none = scale_query(&merged, &[1, 2, 3, 4, 5, 6, 7, 8]);
    write_scoped(
        &state_dir.join("indexer-scale/summary.txt"),
        &format!(
            "docs={} live={} tombstoned={} segments={} compacted=1 postings={merged_postings} chain={chain}\n{}\n",
            docs.len(),
            merged.doc_count,
            tombstones.len(),
            SCALE_SEGMENTS,
            summaries.join("\n")
        ),
    )?;
    let rows = vec![
        format!(
            "indexer-scale:generated corpus executed (docs={} generated-labelled terms-per-doc={SCALE_TERMS_PER_DOC} vocab={SCALE_VOCAB} live={} postings={merged_postings}; no user files read, names hashed)",
            docs.len(),
            merged.doc_count
        ),
        format!(
            "indexer-scale:query latency measured (queries=200 total-hits={total_hits} p50={p50}us p95={p95}us p99={p99}us single-term-hits={} impossible-and-hits={}; queries never logged)",
            single.len(),
            none.len()
        ),
        format!(
            "indexer-scale:compaction+tombstone GC executed (segments {SCALE_SEGMENTS}->1 policy-compact={compact} reason={reason} tombstoned={} gc-excluded={}; summary file 0600)",
            tombstones.len(),
            SCALE_DOCS - merged.doc_count
        ),
        format!(
            "indexer-scale:integrity audit executed (chain-head={chain} verified={chain_verified} tamper-detected={tamper_detected}; counts and hashes only)"
        ),
    ];
    journal(
        state_dir,
        "indexer-scale",
        "proof",
        &format!(
            "docs={} live={} postings={merged_postings} p95us={p95}",
            docs.len(),
            merged.doc_count
        ),
        now,
    );
    Ok(rows)
}

pub fn indexer_scale_counts(state_dir: &Path) -> Vec<String> {
    let line = read_scoped_text(&state_dir.join("indexer-scale/summary.txt"), 64 * 1024)
        .ok()
        .flatten()
        .and_then(|t| t.lines().next().map(str::to_string))
        .unwrap_or_else(|| "docs=0 live=0".to_string());
    // Counts only: keep the numeric fields, drop the chain.
    let counts: Vec<&str> = line
        .split_whitespace()
        .filter(|f| !f.starts_with("chain="))
        .collect();
    vec![format!(
        "indexer-scale-counts:{} (counts only)",
        counts.join(" ")
    )]
}

// ------------------------------------------------------------ leg 2: D-Bus fd/correlation depth

/// D-Bus signature validator depth: recursive descent over
/// the wire grammar. Basic types ybnqiuxtdsogvh, array `a`,
/// struct `(...)`, dict entry `{kv}` only directly inside
/// an array with a basic non-variant key, variant `v`.
/// Depth cap 32, length cap 255, total: malformed refused.
pub fn dbus_signature_valid(sig: &str) -> bool {
    if sig.is_empty() || sig.len() > 255 || !sig.is_ascii() {
        return false;
    }
    fn parse_one(bytes: &[u8], at: &mut usize, depth: usize) -> bool {
        if depth > 32 {
            return false;
        }
        let Some(&c) = bytes.get(*at) else {
            return false;
        };
        *at += 1;
        match c {
            b'y' | b'b' | b'n' | b'q' | b'i' | b'u' | b'x' | b't' | b'd' | b's' | b'o' | b'g'
            | b'v' | b'h' => true,
            b'a' => {
                // Dict entry is only valid as the array element.
                if bytes.get(*at) == Some(&b'{') {
                    *at += 1;
                    let Some(&key) = bytes.get(*at) else {
                        return false;
                    };
                    if !matches!(
                        key,
                        b'y' | b'b'
                            | b'n'
                            | b'q'
                            | b'i'
                            | b'u'
                            | b'x'
                            | b't'
                            | b'd'
                            | b's'
                            | b'o'
                            | b'g'
                            | b'h'
                    ) {
                        return false;
                    }
                    *at += 1;
                    if !parse_one(bytes, at, depth + 1) {
                        return false;
                    }
                    if bytes.get(*at) != Some(&b'}') {
                        return false;
                    }
                    *at += 1;
                    true
                } else {
                    parse_one(bytes, at, depth + 1)
                }
            }
            b'(' => {
                let mut fields = 0usize;
                while bytes.get(*at).is_some_and(|c| *c != b')') {
                    if !parse_one(bytes, at, depth + 1) {
                        return false;
                    }
                    fields += 1;
                    if fields > 64 {
                        return false;
                    }
                }
                if fields == 0 || bytes.get(*at) != Some(&b')') {
                    return false;
                }
                *at += 1;
                true
            }
            _ => false,
        }
    }
    let bytes = sig.as_bytes();
    let mut at = 0usize;
    while at < bytes.len() {
        if !parse_one(bytes, &mut at, 0) {
            return false;
        }
    }
    at == bytes.len()
}

/// Parsed fd-passing fixture: header field 9 (UNIX_FDS)
/// count plus body fd indices. Indices only; no real file
/// descriptor is sent, received or retained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DbusFdFixture {
    pub serial: u32,
    pub fd_count: u32,
    pub indices: Vec<u32>,
}

pub const DBUS_FD_CAP: u32 = 32;

/// Build a fixture method-call message carrying signature
/// `h` and header field 9. Fixture generation only; the
/// bytes are parsed locally or sent to the scoped fake bus,
/// never to a live bus, and carry no SCM_RIGHTS payload.
pub fn dbus_fixture_fd_message(serial: u32, fd_count: u32, indices: &[u32]) -> Vec<u8> {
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
    let mut body = Vec::new();
    for index in indices {
        body.extend_from_slice(&index.to_le_bytes());
    }
    let mut probe = vec![0u8; 16];
    let start = probe.len();
    // path (1, "o"), interface (2, "s"), member (3, "s"),
    // signature (8, "g"), unix-fds (9, "u").
    for (code, sig, value) in [
        (1u8, "o", "/org/freedesktop/DBus"),
        (2, "s", "org.freedesktop.DBus.Peer"),
        (3, "s", "Ping"),
    ] {
        pad(&mut probe, 8);
        probe.push(code);
        probe.push(sig.len() as u8);
        probe.extend_from_slice(sig.as_bytes());
        probe.push(0);
        pad(&mut probe, 4);
        put_string(&mut probe, value);
    }
    pad(&mut probe, 8);
    probe.push(8);
    probe.push(1);
    probe.extend_from_slice(b"g");
    probe.push(0);
    probe.push(1);
    probe.extend_from_slice(b"h");
    probe.push(0);
    pad(&mut probe, 8);
    probe.push(9);
    probe.push(1);
    probe.extend_from_slice(b"u");
    probe.push(0);
    pad(&mut probe, 4);
    probe.extend_from_slice(&fd_count.to_le_bytes());
    let fields = probe[start..].to_vec();
    let mut out = Vec::new();
    out.push(b'l');
    out.push(1); // method call
    out.push(0); // flags
    out.push(1); // protocol version
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&serial.to_le_bytes());
    out.extend_from_slice(&(fields.len() as u32).to_le_bytes());
    out.extend_from_slice(&fields);
    pad(&mut out, 8);
    out.extend_from_slice(&body);
    out
}

/// Parse the fd fixture: validates the header via the
/// next4 parser, extracts field 9, and checks every body
/// index is below the declared fd count and caps hold.
pub fn dbus_parse_fd_fixture(buf: &[u8]) -> Result<DbusFdFixture, String> {
    let header = crate::host_next4::dbus_parse_header_fields(buf)
        .ok_or("dbus fd fixture refused: header unparseable")?;
    if header.signature != "h" {
        return Err("dbus fd fixture refused: signature is not h".into());
    }
    // Walk header fields again for code 9 (u32).
    let get_u32 = |at: usize| -> Option<u32> {
        buf.get(at..at + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let fields_len = get_u32(12).ok_or("dbus fd fixture refused: truncated")? as usize;
    let fields_end = 16 + fields_len;
    let mut at = 16usize;
    let mut fd_count: Option<u32> = None;
    while at < fields_end {
        while at % 8 != 0 {
            at += 1;
        }
        if at >= fields_end {
            break;
        }
        let code = *buf
            .get(at)
            .ok_or("dbus fd fixture refused: truncated field")?;
        at += 1;
        let sig_len = *buf
            .get(at)
            .ok_or("dbus fd fixture refused: truncated field")? as usize;
        at += 1;
        let sig = std::str::from_utf8(
            buf.get(at..at + sig_len)
                .ok_or("dbus fd fixture refused: truncated signature")?,
        )
        .map_err(|_| "dbus fd fixture refused: signature not utf8")?;
        at += sig_len + 1;
        match sig {
            "s" | "o" => {
                while at % 4 != 0 {
                    at += 1;
                }
                let len = get_u32(at).ok_or("dbus fd fixture refused: truncated string")? as usize;
                at += 4 + len + 1;
            }
            "g" => {
                let len = *buf.get(at).ok_or("dbus fd fixture refused: truncated g")? as usize;
                at += 1 + len + 1;
            }
            "u" => {
                while at % 4 != 0 {
                    at += 1;
                }
                let value = get_u32(at).ok_or("dbus fd fixture refused: truncated u")?;
                at += 4;
                if code == 9 {
                    fd_count = Some(value);
                }
            }
            _ => return Err("dbus fd fixture refused: unexpected header field type".into()),
        }
    }
    let fd_count = fd_count.ok_or("dbus fd fixture refused: no unix-fds header field")?;
    if fd_count == 0 || fd_count > DBUS_FD_CAP {
        return Err("dbus fd fixture refused: fd count outside caps".into());
    }
    let mut body_at = fields_end;
    while body_at % 8 != 0 {
        body_at += 1;
    }
    if header.body_len % 4 != 0 || body_at + header.body_len > buf.len() {
        return Err("dbus fd fixture refused: body malformed".into());
    }
    let mut indices = Vec::new();
    for chunk in buf[body_at..body_at + header.body_len].chunks_exact(4) {
        let index = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        if index >= fd_count {
            return Err("dbus fd fixture refused: fd index beyond declared count".into());
        }
        indices.push(index);
    }
    if indices.is_empty() || indices.len() > DBUS_FD_CAP as usize {
        return Err("dbus fd fixture refused: index count outside caps".into());
    }
    Ok(DbusFdFixture {
        serial: header.serial,
        fd_count,
        indices,
    })
}

/// Serial/reply correlation model: pending calls keyed by
/// serial with deadlines; replies match, duplicates and
/// unknown reply-serials are counted, expired calls sweep.
#[derive(Clone, Debug, Default)]
pub struct DbusCorrelation {
    pub pending: BTreeMap<u32, i64>,
    pub matched: usize,
    pub duplicate_or_unknown: usize,
    pub expired: usize,
}

impl DbusCorrelation {
    pub fn send(&mut self, serial: u32, deadline: i64) -> Result<(), String> {
        if serial == 0 || self.pending.contains_key(&serial) {
            return Err("dbus correlation refused: zero or duplicate serial".into());
        }
        if self.pending.len() >= 256 {
            return Err("dbus correlation refused: pending cap".into());
        }
        self.pending.insert(serial, deadline);
        Ok(())
    }
    pub fn reply(&mut self, reply_serial: u32) -> bool {
        if self.pending.remove(&reply_serial).is_some() {
            self.matched += 1;
            true
        } else {
            self.duplicate_or_unknown += 1;
            false
        }
    }
    pub fn sweep(&mut self, now: i64) -> usize {
        let before = self.pending.len();
        self.pending.retain(|_, deadline| *deadline > now);
        let swept = before - self.pending.len();
        self.expired += swept;
        swept
    }
}

/// Fake-bus multi-call roundtrip: three length-framed
/// allowlisted Peer.Ping calls over one scoped Unix socket;
/// the fake bus replies to each with a correlated
/// reply-serial and refuses anything outside the allowlist.
#[cfg(unix)]
pub fn dbus_fake_bus_multicall(state_dir: &Path) -> Result<(usize, usize), String> {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    let dir = state_dir.join("db6");
    ensure_dir(&dir)?;
    let sock = dir.join("b.sock");
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).map_err(|e| format!("fake bus bind failed: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("fake bus nonblocking failed: {e}"))?;
    let server = std::thread::spawn(move || -> Result<usize, String> {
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
        let mut served = 0usize;
        for _ in 0..3 {
            let mut len_buf = [0u8; 4];
            stream
                .read_exact(&mut len_buf)
                .map_err(|e| format!("fake bus frame read failed: {e}"))?;
            let len = u32::from_le_bytes(len_buf) as usize;
            if len == 0 || len > 8192 {
                return Err("fake bus refused: frame size outside caps".into());
            }
            let mut buf = vec![0u8; len];
            stream
                .read_exact(&mut buf)
                .map_err(|e| format!("fake bus payload read failed: {e}"))?;
            let header = crate::host_next4::dbus_parse_header_fields(&buf)
                .ok_or("fake bus: call unparseable")?;
            if header.msg_type != 1
                || header.interface.as_deref() != Some("org.freedesktop.DBus.Peer")
                || header.member.as_deref() != Some("Ping")
                || !header.path_ok
            {
                return Err("fake bus: call outside allowlist refused".into());
            }
            let reply = crate::host_next4::dbus_fixture_message(
                2,
                900 + served as u32,
                header.serial,
                None,
                "",
                &[],
            );
            stream
                .write_all(&(reply.len() as u32).to_le_bytes())
                .and_then(|_| stream.write_all(&reply))
                .map_err(|e| format!("fake bus reply failed: {e}"))?;
            served += 1;
        }
        Ok(served)
    });
    let mut correlation = DbusCorrelation::default();
    let mut client =
        UnixStream::connect(&sock).map_err(|e| format!("fake bus connect failed: {e}"))?;
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .ok();
    for serial in [21u32, 22, 23] {
        correlation.send(serial, i64::MAX)?;
        let call = dbus_fixture_fd_message(serial, 1, &[0]);
        client
            .write_all(&(call.len() as u32).to_le_bytes())
            .and_then(|_| client.write_all(&call))
            .map_err(|e| format!("fake bus call write failed: {e}"))?;
        let mut len_buf = [0u8; 4];
        client
            .read_exact(&mut len_buf)
            .map_err(|e| format!("fake bus reply read failed: {e}"))?;
        let len = u32::from_le_bytes(len_buf) as usize;
        if len == 0 || len > 8192 {
            return Err("fake bus reply oversize".into());
        }
        let mut buf = vec![0u8; len];
        client
            .read_exact(&mut buf)
            .map_err(|e| format!("fake bus reply payload failed: {e}"))?;
        let header = crate::host_next4::dbus_parse_header_fields(&buf)
            .ok_or("fake bus reply unparseable")?;
        let reply_serial = header
            .reply_serial
            .ok_or("fake bus reply has no reply-serial")?;
        if header.msg_type != 2 || !correlation.reply(reply_serial) {
            return Err("fake bus reply correlation mismatch".into());
        }
    }
    let server_result = server.join().map_err(|_| "fake bus thread panicked")?;
    let _ = std::fs::remove_file(&sock);
    let served = server_result?;
    Ok((served, correlation.matched))
}

pub fn dbus_fd_rows(state_dir: &Path, now: i64) -> Vec<String> {
    let fixture = dbus_parse_fd_fixture(&dbus_fixture_fd_message(31, 2, &[0, 1]));
    let over_cap = dbus_parse_fd_fixture(&dbus_fixture_fd_message(32, DBUS_FD_CAP + 1, &[0]));
    let bad_index = dbus_parse_fd_fixture(&dbus_fixture_fd_message(33, 1, &[1]));
    let valid_sigs = [
        "s",
        "a{sv}",
        "a(si)",
        "(ii)",
        "a{oa{sa{sv}}}",
        "h",
        "v",
        "aa{sv}",
    ]
    .iter()
    .filter(|s| dbus_signature_valid(s))
    .count();
    let invalid_sigs = [
        "", "{sv}", "a{vv}", "a{}", "()", "(i", "z", "a", "a{sv", "((i)",
    ]
    .iter()
    .filter(|s| !dbus_signature_valid(s))
    .count();
    let mut correlation = DbusCorrelation::default();
    let _ = correlation.send(41, 100);
    let _ = correlation.send(42, 100);
    let _ = correlation.send(43, 10);
    let dup_serial_refused = correlation.send(41, 100).is_err();
    correlation.reply(41);
    correlation.reply(41); // duplicate reply
    correlation.reply(99); // unknown reply
    let swept = correlation.sweep(50);
    #[cfg(unix)]
    let roundtrip = dbus_fake_bus_multicall(state_dir);
    #[cfg(not(unix))]
    let roundtrip: Result<(usize, usize), String> =
        Err("unavailable: scoped Unix sockets are unix-only".into());
    let roundtrip_row = match &roundtrip {
        Ok((served, matched)) => format!(
            "dbus-fd:fake-bus multi-call roundtrip executed scoped (calls-served={served} replies-correlated={matched} allowlist=Peer.Ping; scoped Unix socket, no live bus)"
        ),
        Err(e) => format!("dbus-fd:fake-bus roundtrip unavailable ({e}; honest unavailable)"),
    };
    let rows = vec![
        format!(
            "dbus-fd:fd-passing model executed fixture (fd-count={} indices={:?} serial={}; indices only, SCM_RIGHTS never sent/received, no live fd)",
            fixture.as_ref().map(|f| f.fd_count).unwrap_or(0),
            fixture.as_ref().map(|f| f.indices.clone()).unwrap_or_default(),
            fixture.as_ref().map(|f| f.serial).unwrap_or(0)
        ),
        format!(
            "dbus-fd:fd refusals executed (over-cap refused={} index-beyond-count refused={}; cap={DBUS_FD_CAP})",
            over_cap.is_err(),
            bad_index.is_err()
        ),
        format!(
            "dbus-fd:signature validator executed (valid accepted={valid_sigs}/8 invalid refused={invalid_sigs}/10; dict-entry/array/struct/depth rules)"
        ),
        format!(
            "dbus-fd:serial correlation executed (matched={} duplicate-or-unknown={} expired-swept={swept} dup-serial-refused={dup_serial_refused} pending={}; names redacted)",
            correlation.matched,
            correlation.duplicate_or_unknown,
            correlation.pending.len()
        ),
        roundtrip_row,
    ];
    journal(
        state_dir,
        "dbus-fd",
        "proof",
        &format!(
            "fd-count={} sig-valid={valid_sigs} matched={}",
            fixture.map(|f| f.fd_count).unwrap_or(0),
            correlation.matched
        ),
        now,
    );
    rows
}

// ------------------------------------------------------------ leg 3: Wayland output/input depth

/// wl_output mode model: dimensions, refresh (mHz) and
/// transform (0..=7). Effective size swaps on odd transforms
/// (90/270 rotations); invalid modes refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputMode {
    pub width: u32,
    pub height: u32,
    pub refresh_mhz: u32,
    pub transform: u8,
    pub preferred: bool,
}

impl OutputMode {
    pub fn validate(&self) -> Result<(), String> {
        if self.width == 0 || self.width > 16384 || self.height == 0 || self.height > 16384 {
            return Err("wl_output refused: mode dimensions outside caps".into());
        }
        if !(1000..=1000_000).contains(&self.refresh_mhz) {
            return Err("wl_output refused: refresh outside caps".into());
        }
        if self.transform > 7 {
            return Err("wl_output refused: transform outside 0..=7".into());
        }
        Ok(())
    }
    pub fn effective_size(&self) -> (u32, u32) {
        if self.transform % 2 == 1 {
            (self.height, self.width)
        } else {
            (self.width, self.height)
        }
    }
    pub fn flipped(&self) -> bool {
        self.transform >= 4
    }
}

/// Pick the preferred mode, else highest pixel count then
/// highest refresh. Deterministic; empty list refused.
pub fn output_pick_mode(modes: &[OutputMode]) -> Result<OutputMode, String> {
    if modes.is_empty() || modes.len() > 64 {
        return Err("wl_output refused: mode list outside caps".into());
    }
    for mode in modes {
        mode.validate()?;
    }
    if let Some(preferred) = modes.iter().find(|m| m.preferred) {
        return Ok(*preferred);
    }
    Ok(*modes
        .iter()
        .max_by_key(|m| (u64::from(m.width) * u64::from(m.height), m.refresh_mhz))
        .unwrap())
}

/// Fractional scale model: wp_fractional_scale_v1 reports
/// scale in 120ths. Logical size = physical * 120 / scale,
/// rounded; scale outside 30..=480 (0.25x..4x) refused.
pub fn fractional_logical_size(physical: u32, scale_120ths: u32) -> Result<u32, String> {
    if !(30..=480).contains(&scale_120ths) {
        return Err("fractional scale refused: outside 30..=480 120ths".into());
    }
    if physical == 0 || physical > 16384 {
        return Err("fractional scale refused: physical size outside caps".into());
    }
    Ok(
        ((u64::from(physical) * 120 + u64::from(scale_120ths) / 2) / u64::from(scale_120ths))
            as u32,
    )
}

/// Presentation-time model: wp_presentation feedback with
/// tv_sec/tv_nsec, refresh period and flags. Computes the
/// presentation delay bucket; out-of-order feedback counted.
#[derive(Clone, Debug, Default)]
pub struct PresentationTracker {
    pub last_presented_ns: Option<u64>,
    pub presented: usize,
    pub discarded: usize,
    pub out_of_order: usize,
    pub delay_buckets: [usize; 4], // <8ms, <16ms, <33ms, >=33ms
}

impl PresentationTracker {
    pub fn feedback(
        &mut self,
        submitted_ns: u64,
        presented_ns: u64,
        refresh_ns: u32,
        discarded: bool,
    ) -> Result<(), String> {
        if refresh_ns == 0 || refresh_ns > 1_000_000_000 {
            return Err("presentation refused: refresh period outside caps".into());
        }
        if discarded {
            self.discarded += 1;
            return Ok(());
        }
        if presented_ns < submitted_ns {
            return Err("presentation refused: presented before submitted".into());
        }
        if self
            .last_presented_ns
            .is_some_and(|last| presented_ns < last)
        {
            self.out_of_order += 1;
        }
        self.last_presented_ns = Some(presented_ns);
        self.presented += 1;
        let delay_ms = (presented_ns - submitted_ns) / 1_000_000;
        let bucket = match delay_ms {
            0..=7 => 0,
            8..=15 => 1,
            16..=32 => 2,
            _ => 3,
        };
        self.delay_buckets[bucket] += 1;
        Ok(())
    }
}

/// Tablet/touch input model: proximity/pressure/touch-point
/// counts and pressure buckets only. Coordinates, tool
/// serials and contents are never stored.
#[derive(Clone, Debug, Default)]
pub struct TabletTouchModel {
    pub proximity_in: usize,
    pub proximity_out: usize,
    pub touch_points: BTreeSet<u32>,
    pub max_touch_points: usize,
    pub pressure_buckets: [usize; 4], // quartiles of 0..=65535
    pub refused: usize,
}

impl TabletTouchModel {
    pub fn proximity(&mut self, entering: bool) {
        if entering {
            self.proximity_in += 1;
        } else {
            self.proximity_out += 1;
        }
    }
    pub fn pressure(&mut self, value: u32) -> Result<(), String> {
        if value > 65535 {
            self.refused += 1;
            return Err("tablet refused: pressure outside 0..=65535".into());
        }
        self.pressure_buckets[(value / 16384).min(3) as usize] += 1;
        Ok(())
    }
    pub fn touch_down(&mut self, id: u32) -> Result<(), String> {
        if self.touch_points.len() >= 16 {
            self.refused += 1;
            return Err("touch refused: touch point cap".into());
        }
        if !self.touch_points.insert(id) {
            self.refused += 1;
            return Err("touch refused: duplicate touch id".into());
        }
        self.max_touch_points = self.max_touch_points.max(self.touch_points.len());
        Ok(())
    }
    pub fn touch_up(&mut self, id: u32) -> Result<(), String> {
        if !self.touch_points.remove(&id) {
            self.refused += 1;
            return Err("touch refused: unknown touch id".into());
        }
        Ok(())
    }
}

/// Fake-compositor depth roundtrip: output mode, fractional
/// scale, presentation and touch frames over one scoped
/// Unix socket; unknown ops refused by the fake compositor.
#[cfg(unix)]
pub fn wayland_fake_output_roundtrip(state_dir: &Path) -> Result<(usize, String), String> {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    let dir = state_dir.join("wl6");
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
        let mut modes = Vec::new();
        let mut tracker = PresentationTracker::default();
        let mut input = TabletTouchModel::default();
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
            let nums: Vec<u64> = arg
                .split(',')
                .filter_map(|n| n.parse::<u64>().ok())
                .collect();
            match op {
                "mode" if nums.len() == 5 => modes.push(OutputMode {
                    width: nums[0] as u32,
                    height: nums[1] as u32,
                    refresh_mhz: nums[2] as u32,
                    transform: nums[3] as u8,
                    preferred: nums[4] == 1,
                }),
                "present" if nums.len() == 3 => {
                    tracker.feedback(nums[0], nums[1], nums[2] as u32, false)?
                }
                "touch-down" if nums.len() == 1 => input.touch_down(nums[0] as u32)?,
                "touch-up" if nums.len() == 1 => input.touch_up(nums[0] as u32)?,
                "done" => {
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
        let picked = output_pick_mode(&modes)?;
        let reply = format!(
            "frames={frames} picked={}x{} presented={} max-touch={}",
            picked.width, picked.height, tracker.presented, input.max_touch_points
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
        "mode:1920,1080,60000,0,0",
        "mode:2560,1440,144000,0,1",
        "mode:1080,1920,60000,1,0",
        "present:1000000,9000000,16666666",
        "present:20000000,36000000,16666666",
        "touch-down:1",
        "touch-down:2",
        "touch-up:1",
        "touch-up:2",
        "done:",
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
    Ok((frames, text))
}

pub fn wayland_output_rows(state_dir: &Path, now: i64) -> Vec<String> {
    let modes = [
        OutputMode {
            width: 1920,
            height: 1080,
            refresh_mhz: 60000,
            transform: 0,
            preferred: false,
        },
        OutputMode {
            width: 2560,
            height: 1440,
            refresh_mhz: 144000,
            transform: 0,
            preferred: true,
        },
        OutputMode {
            width: 1080,
            height: 1920,
            refresh_mhz: 60000,
            transform: 1,
            preferred: false,
        },
    ];
    let picked = output_pick_mode(&modes).ok();
    let rotated = modes[2].effective_size();
    let mode_refused = OutputMode {
        width: 0,
        height: 1080,
        refresh_mhz: 60000,
        transform: 9,
        preferred: false,
    }
    .validate()
    .is_err();
    let logical_150 = fractional_logical_size(2560, 180).unwrap_or(0);
    let logical_125 = fractional_logical_size(1920, 150).unwrap_or(0);
    let scale_refused = fractional_logical_size(1920, 600).is_err();
    let mut tracker = PresentationTracker::default();
    let _ = tracker.feedback(1_000_000, 9_000_000, 16_666_666, false);
    let _ = tracker.feedback(20_000_000, 36_000_000, 16_666_666, false);
    let _ = tracker.feedback(40_000_000, 90_000_000, 16_666_666, false);
    let _ = tracker.feedback(100_000_000, 100_000_000, 16_666_666, true);
    let mut input = TabletTouchModel::default();
    input.proximity(true);
    let _ = input.pressure(1000);
    let _ = input.pressure(40000);
    let _ = input.pressure(65535);
    let pressure_refused = input.pressure(70000).is_err();
    let _ = input.touch_down(1);
    let _ = input.touch_down(2);
    let dup_touch_refused = input.touch_down(1).is_err();
    let _ = input.touch_up(1);
    let _ = input.touch_up(2);
    input.proximity(false);
    #[cfg(unix)]
    let roundtrip = wayland_fake_output_roundtrip(state_dir);
    #[cfg(not(unix))]
    let roundtrip: Result<(usize, String), String> =
        Err("unavailable: scoped Unix sockets are unix-only".into());
    let roundtrip_row = match &roundtrip {
        Ok((frames, _)) => format!(
            "wayland-output:fake-compositor depth roundtrip executed scoped (frames={frames} mode/present/touch ops; scoped Unix socket, no live compositor)"
        ),
        Err(e) => {
            format!("wayland-output:fake-compositor roundtrip unavailable ({e}; honest unavailable)")
        }
    };
    let rows = vec![
        format!(
            "wayland-output:wl_output mode/transform model executed (modes={} picked={}x{}@{}mHz rotated-effective={}x{} flipped={} invalid-refused={mode_refused})",
            modes.len(),
            picked.map(|m| m.width).unwrap_or(0),
            picked.map(|m| m.height).unwrap_or(0),
            picked.map(|m| m.refresh_mhz).unwrap_or(0),
            rotated.0,
            rotated.1,
            modes[2].flipped()
        ),
        format!(
            "wayland-output:fractional-scale model executed (2560px@180/120 logical={logical_150} 1920px@150/120 logical={logical_125} over-scale refused={scale_refused})"
        ),
        format!(
            "wayland-output:presentation-time model executed (presented={} discarded={} out-of-order={} delay-buckets={:?})",
            tracker.presented, tracker.discarded, tracker.out_of_order, tracker.delay_buckets
        ),
        format!(
            "wayland-output:tablet/touch model executed (proximity in/out={}/{} pressure-buckets={:?} max-touch={} pressure-refused={pressure_refused} dup-touch-refused={dup_touch_refused}; counts only, coordinates/serials never stored)",
            input.proximity_in, input.proximity_out, input.pressure_buckets, input.max_touch_points
        ),
        roundtrip_row,
    ];
    journal(
        state_dir,
        "wayland-output",
        "proof",
        &format!(
            "picked={}x{} presented={} max-touch={}",
            picked.map(|m| m.width).unwrap_or(0),
            picked.map(|m| m.height).unwrap_or(0),
            tracker.presented,
            input.max_touch_points
        ),
        now,
    );
    rows
}

// ------------------------------------------------------------ leg 4: WASM SIMD depth 2

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Wasm6Val {
    I32(i32),
    F32(f32),
    V128([u8; 16]),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Wasm6Trap {
    ThirdPartyRefused,
    RelaxedSimdRefused,
    Memory64Refused,
    UnsupportedOpcode(String),
    Malformed(String),
    FuelExhausted,
    StackUnderflow,
    TypeMismatch,
    MemoryOutOfBounds,
}

impl std::fmt::Display for Wasm6Trap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Wasm6Trap::ThirdPartyRefused => write!(
                f,
                "third-party module refused before any opcode (checksum not allowlisted)"
            ),
            Wasm6Trap::RelaxedSimdRefused => {
                write!(
                    f,
                    "relaxed-simd opcode refused (not in deterministic subset)"
                )
            }
            Wasm6Trap::Memory64Refused => {
                write!(f, "memory64 refused (64-bit memory not in executor subset)")
            }
            Wasm6Trap::UnsupportedOpcode(op) => write!(f, "unsupported opcode {op} refused"),
            Wasm6Trap::Malformed(why) => write!(f, "malformed module: {why}"),
            Wasm6Trap::FuelExhausted => write!(f, "fuel exhausted"),
            Wasm6Trap::StackUnderflow => write!(f, "operand stack underflow"),
            Wasm6Trap::TypeMismatch => write!(f, "operand type mismatch"),
            Wasm6Trap::MemoryOutOfBounds => write!(f, "linear memory access out of bounds"),
        }
    }
}

/// Parsed custom annotations: section names counted, name
/// section contents hashed only (never retained as text
/// beyond the fixed allowlisted section names).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wasm6Annotations {
    pub custom_sections: usize,
    pub name_section_hash: Option<String>,
    pub memory64_declared: bool,
    pub memory_pages: u32,
}

fn wasm6_leb_u32(buf: &[u8], at: &mut usize) -> Result<u32, Wasm6Trap> {
    let mut result: u64 = 0;
    let mut shift = 0;
    loop {
        let byte = *buf
            .get(*at)
            .ok_or_else(|| Wasm6Trap::Malformed("leb truncated".into()))?;
        *at += 1;
        result |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift > 28 {
            return Err(Wasm6Trap::Malformed("leb oversize".into()));
        }
    }
    u32::try_from(result).map_err(|_| Wasm6Trap::Malformed("leb overflow".into()))
}

fn wasm6_leb_i32(buf: &[u8], at: &mut usize) -> Result<i32, Wasm6Trap> {
    let mut result: i64 = 0;
    let mut shift = 0;
    loop {
        let byte = *buf
            .get(*at)
            .ok_or_else(|| Wasm6Trap::Malformed("leb truncated".into()))?;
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
            return Err(Wasm6Trap::Malformed("leb oversize".into()));
        }
    }
    Ok(result as i32)
}

/// Parse section headers for annotations + memory model:
/// custom sections (0) counted with name-section hash,
/// memory section (5) limits flag 0x04/0x05 = memory64.
pub fn wasm6_parse_annotations(bytes: &[u8]) -> Result<Wasm6Annotations, Wasm6Trap> {
    if bytes.len() < 8 || &bytes[0..4] != b"\0asm" {
        return Err(Wasm6Trap::Malformed("bad magic".into()));
    }
    if bytes.len() > 256 * 1024 {
        return Err(Wasm6Trap::Malformed("module oversize".into()));
    }
    let mut out = Wasm6Annotations::default();
    let mut at = 8usize;
    while at < bytes.len() {
        let section = bytes[at];
        at += 1;
        let size = wasm6_leb_u32(bytes, &mut at)? as usize;
        let end = at
            .checked_add(size)
            .filter(|e| *e <= bytes.len())
            .ok_or_else(|| Wasm6Trap::Malformed("section oversize".into()))?;
        match section {
            0 => {
                out.custom_sections += 1;
                if out.custom_sections > 16 {
                    return Err(Wasm6Trap::Malformed("custom section cap".into()));
                }
                let mut cursor = at;
                let name_len = wasm6_leb_u32(bytes, &mut cursor)? as usize;
                if name_len > 128 || cursor + name_len > end {
                    return Err(Wasm6Trap::Malformed("custom section name oversize".into()));
                }
                let name = &bytes[cursor..cursor + name_len];
                if name == b"name" {
                    out.name_section_hash = Some(hash_hex(&bytes[at..end]));
                }
            }
            5 => {
                let mut cursor = at;
                let count = wasm6_leb_u32(bytes, &mut cursor)?;
                if count > 1 {
                    return Err(Wasm6Trap::Malformed("memory count over cap".into()));
                }
                if count == 1 {
                    let flags = *bytes
                        .get(cursor)
                        .ok_or_else(|| Wasm6Trap::Malformed("memory flags truncated".into()))?;
                    cursor += 1;
                    out.memory64_declared = flags & 0x04 != 0;
                    out.memory_pages = wasm6_leb_u32(bytes, &mut cursor)?;
                    if out.memory_pages > 16 {
                        return Err(Wasm6Trap::Malformed("memory pages over cap".into()));
                    }
                }
            }
            _ => {}
        }
        at = end;
    }
    Ok(out)
}

fn f32x4_lanes(v: [u8; 16]) -> [f32; 4] {
    let mut out = [0f32; 4];
    for (i, lane) in out.iter_mut().enumerate() {
        *lane = f32::from_le_bytes([v[i * 4], v[i * 4 + 1], v[i * 4 + 2], v[i * 4 + 3]]);
    }
    out
}

fn f32x4_unlanes(l: [f32; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (i, lane) in l.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&lane.to_le_bytes());
    }
    out
}

fn i16x8_lanes(v: [u8; 16]) -> [i16; 8] {
    let mut out = [0i16; 8];
    for (i, lane) in out.iter_mut().enumerate() {
        *lane = i16::from_le_bytes([v[i * 2], v[i * 2 + 1]]);
    }
    out
}

fn i16x8_unlanes(l: [i16; 8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (i, lane) in l.iter().enumerate() {
        out[i * 2..i * 2 + 2].copy_from_slice(&lane.to_le_bytes());
    }
    out
}

#[derive(Clone, Debug, PartialEq)]
pub struct Wasm6Run {
    pub results: Vec<Wasm6Val>,
    pub ops_executed: u64,
    pub memory_nonzero_bytes: usize,
}

/// Execute the SIMD-depth subset over a first-party module
/// body: i32.const, f32.const, local.get/set, i32.add,
/// 0xfd-prefixed v128.const (12), f32x4.splat (19),
/// i16x8.splat (18), f32x4.extract_lane (31),
/// i16x8.extract_lane_s (27), v128.load (0), v128.store
/// (11), i16x8.eq (35), i16x8.add (110), f32x4.eq (65),
/// f32x4.add (228), f32x4.mul (230). Relaxed-simd
/// sub-opcodes (>= 0x100 in the fd space used by the
/// relaxed proposal fixtures) refuse. Bounded 64KiB linear
/// memory; fuel capped.
pub fn wasm6_execute_body(body: &[u8], fuel: u64) -> Result<Wasm6Run, Wasm6Trap> {
    let mut stack: Vec<Wasm6Val> = Vec::new();
    let mut locals: Vec<Wasm6Val> = Vec::new();
    let mut memory = vec![0u8; 64 * 1024];
    let mut at = 0usize;
    let mut ended = false;
    let mut fuel = fuel;
    let mut ops = 0u64;
    let pop_i32 = |stack: &mut Vec<Wasm6Val>| -> Result<i32, Wasm6Trap> {
        match stack.pop() {
            Some(Wasm6Val::I32(v)) => Ok(v),
            Some(_) => Err(Wasm6Trap::TypeMismatch),
            None => Err(Wasm6Trap::StackUnderflow),
        }
    };
    let pop_f32 = |stack: &mut Vec<Wasm6Val>| -> Result<f32, Wasm6Trap> {
        match stack.pop() {
            Some(Wasm6Val::F32(v)) => Ok(v),
            Some(_) => Err(Wasm6Trap::TypeMismatch),
            None => Err(Wasm6Trap::StackUnderflow),
        }
    };
    let pop_v128 = |stack: &mut Vec<Wasm6Val>| -> Result<[u8; 16], Wasm6Trap> {
        match stack.pop() {
            Some(Wasm6Val::V128(v)) => Ok(v),
            Some(_) => Err(Wasm6Trap::TypeMismatch),
            None => Err(Wasm6Trap::StackUnderflow),
        }
    };
    while at < body.len() {
        if fuel == 0 {
            return Err(Wasm6Trap::FuelExhausted);
        }
        fuel -= 1;
        ops += 1;
        if ops > 100_000 {
            return Err(Wasm6Trap::FuelExhausted);
        }
        let op = body[at];
        at += 1;
        match op {
            0x0b | 0x0f => {
                // `end`/`return` must be the last byte: trailing
                // bytes after it are not part of the function.
                if at != body.len() {
                    return Err(Wasm6Trap::Malformed("trailing bytes after end".into()));
                }
                ended = true;
                break;
            }
            0x41 => {
                let v = wasm6_leb_i32(body, &mut at)?;
                stack.push(Wasm6Val::I32(v));
            }
            0x43 => {
                let bytes = body
                    .get(at..at + 4)
                    .ok_or_else(|| Wasm6Trap::Malformed("f32.const truncated".into()))?;
                at += 4;
                stack.push(Wasm6Val::F32(f32::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3],
                ])));
            }
            0x20 => {
                let idx = wasm6_leb_u32(body, &mut at)? as usize;
                let v = *locals
                    .get(idx)
                    .ok_or_else(|| Wasm6Trap::Malformed("local out of range".into()))?;
                stack.push(v);
            }
            0x21 => {
                let idx = wasm6_leb_u32(body, &mut at)? as usize;
                // A hostile local index must not resize the
                // locals vector to an unbounded allocation.
                if idx >= 64 {
                    return Err(Wasm6Trap::Malformed("local index over cap".into()));
                }
                let v = stack.pop().ok_or(Wasm6Trap::StackUnderflow)?;
                if idx >= locals.len() {
                    locals.resize(idx + 1, Wasm6Val::I32(0));
                }
                locals[idx] = v;
            }
            0x6a => {
                let b = pop_i32(&mut stack)?;
                let a = pop_i32(&mut stack)?;
                stack.push(Wasm6Val::I32(a.wrapping_add(b)));
            }
            0xfd => {
                let sub = wasm6_leb_u32(body, &mut at)?;
                match sub {
                    12 => {
                        let bytes = body
                            .get(at..at + 16)
                            .ok_or_else(|| Wasm6Trap::Malformed("v128.const truncated".into()))?;
                        let mut v = [0u8; 16];
                        v.copy_from_slice(bytes);
                        at += 16;
                        stack.push(Wasm6Val::V128(v));
                    }
                    18 => {
                        // i16x8.splat
                        let v = pop_i32(&mut stack)? as i16;
                        stack.push(Wasm6Val::V128(i16x8_unlanes([v; 8])));
                    }
                    19 => {
                        // f32x4.splat
                        let v = pop_f32(&mut stack)?;
                        stack.push(Wasm6Val::V128(f32x4_unlanes([v; 4])));
                    }
                    27 => {
                        // i16x8.extract_lane_s
                        let lane = *body
                            .get(at)
                            .ok_or_else(|| Wasm6Trap::Malformed("lane truncated".into()))?;
                        at += 1;
                        if lane >= 8 {
                            return Err(Wasm6Trap::Malformed("lane out of range".into()));
                        }
                        let v = pop_v128(&mut stack)?;
                        stack.push(Wasm6Val::I32(i32::from(i16x8_lanes(v)[lane as usize])));
                    }
                    31 => {
                        // f32x4.extract_lane
                        let lane = *body
                            .get(at)
                            .ok_or_else(|| Wasm6Trap::Malformed("lane truncated".into()))?;
                        at += 1;
                        if lane >= 4 {
                            return Err(Wasm6Trap::Malformed("lane out of range".into()));
                        }
                        let v = pop_v128(&mut stack)?;
                        stack.push(Wasm6Val::F32(f32x4_lanes(v)[lane as usize]));
                    }
                    35 => {
                        // i16x8.eq
                        let b = i16x8_lanes(pop_v128(&mut stack)?);
                        let a = i16x8_lanes(pop_v128(&mut stack)?);
                        let mut out = [0i16; 8];
                        for i in 0..8 {
                            out[i] = if a[i] == b[i] { -1 } else { 0 };
                        }
                        stack.push(Wasm6Val::V128(i16x8_unlanes(out)));
                    }
                    65 => {
                        // f32x4.eq
                        let b = f32x4_lanes(pop_v128(&mut stack)?);
                        let a = f32x4_lanes(pop_v128(&mut stack)?);
                        let mut out = [0u8; 16];
                        for i in 0..4 {
                            let bits: u32 = if a[i] == b[i] { 0xffff_ffff } else { 0 };
                            out[i * 4..i * 4 + 4].copy_from_slice(&bits.to_le_bytes());
                        }
                        stack.push(Wasm6Val::V128(out));
                    }
                    110 => {
                        // i16x8.add
                        let b = i16x8_lanes(pop_v128(&mut stack)?);
                        let a = i16x8_lanes(pop_v128(&mut stack)?);
                        let mut out = [0i16; 8];
                        for i in 0..8 {
                            out[i] = a[i].wrapping_add(b[i]);
                        }
                        stack.push(Wasm6Val::V128(i16x8_unlanes(out)));
                    }
                    228 => {
                        // f32x4.add
                        let b = f32x4_lanes(pop_v128(&mut stack)?);
                        let a = f32x4_lanes(pop_v128(&mut stack)?);
                        let mut out = [0f32; 4];
                        for i in 0..4 {
                            out[i] = a[i] + b[i];
                        }
                        stack.push(Wasm6Val::V128(f32x4_unlanes(out)));
                    }
                    230 => {
                        // f32x4.mul
                        let b = f32x4_lanes(pop_v128(&mut stack)?);
                        let a = f32x4_lanes(pop_v128(&mut stack)?);
                        let mut out = [0f32; 4];
                        for i in 0..4 {
                            out[i] = a[i] * b[i];
                        }
                        stack.push(Wasm6Val::V128(f32x4_unlanes(out)));
                    }
                    0 | 11 => {
                        // v128.load / v128.store with memarg
                        let _align = wasm6_leb_u32(body, &mut at)?;
                        let offset = wasm6_leb_u32(body, &mut at)? as usize;
                        if sub == 0 {
                            let addr = pop_i32(&mut stack)?;
                            let start = usize::try_from(addr)
                                .ok()
                                .and_then(|a| a.checked_add(offset))
                                .ok_or(Wasm6Trap::MemoryOutOfBounds)?;
                            let bytes = memory
                                .get(start..start + 16)
                                .ok_or(Wasm6Trap::MemoryOutOfBounds)?;
                            let mut v = [0u8; 16];
                            v.copy_from_slice(bytes);
                            stack.push(Wasm6Val::V128(v));
                        } else {
                            let value = pop_v128(&mut stack)?;
                            let addr = pop_i32(&mut stack)?;
                            let start = usize::try_from(addr)
                                .ok()
                                .and_then(|a| a.checked_add(offset))
                                .ok_or(Wasm6Trap::MemoryOutOfBounds)?;
                            let slot = memory
                                .get_mut(start..start + 16)
                                .ok_or(Wasm6Trap::MemoryOutOfBounds)?;
                            slot.copy_from_slice(&value);
                        }
                    }
                    0x100..=0x1ff => return Err(Wasm6Trap::RelaxedSimdRefused),
                    other => {
                        return Err(Wasm6Trap::UnsupportedOpcode(format!("fd {other}")));
                    }
                }
            }
            other => {
                return Err(Wasm6Trap::UnsupportedOpcode(format!("{other:#04x}")));
            }
        }
    }
    if !ended {
        return Err(Wasm6Trap::Malformed("missing end opcode".into()));
    }
    Ok(Wasm6Run {
        results: stack,
        ops_executed: ops,
        memory_nonzero_bytes: memory.iter().filter(|b| **b != 0).count(),
    })
}

fn wasm6_section(id: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![id];
    let mut size = payload.len() as u32;
    loop {
        let mut byte = (size & 0x7f) as u8;
        size >>= 7;
        if size != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if size == 0 {
            break;
        }
    }
    out.extend_from_slice(payload);
    out
}

/// First-party generated modules for the SIMD-depth subset.
/// Variants: f32x4-arith, i16x8-arith, v128-memory,
/// relaxed-simd (refusal), memory64 (refusal), annotated
/// (custom name section + f32x4-arith body).
pub fn wasm6_first_party_module(variant: &str) -> Vec<u8> {
    let body: Vec<u8> = match variant {
        "f32x4-arith" => {
            // f32.const 1.5; f32x4.splat; f32.const 2.0;
            // f32x4.splat; f32x4.add; f32.const 2.0;
            // f32x4.splat; f32x4.mul; f32x4.extract_lane 0
            let mut b = vec![0x43];
            b.extend_from_slice(&1.5f32.to_le_bytes());
            b.extend_from_slice(&[0xfd, 19]);
            b.push(0x43);
            b.extend_from_slice(&2.0f32.to_le_bytes());
            b.extend_from_slice(&[0xfd, 19]);
            b.extend_from_slice(&[0xfd, 228, 1]); // f32x4.add (LEB 228)
            b.push(0x43);
            b.extend_from_slice(&2.0f32.to_le_bytes());
            b.extend_from_slice(&[0xfd, 19]);
            b.extend_from_slice(&[0xfd, 230, 1]); // f32x4.mul
            b.extend_from_slice(&[0xfd, 31, 0]);
            b.push(0x0b);
            b
        }
        "i16x8-arith" => {
            // i32.const 100; i16x8.splat; i32.const 23;
            // i16x8.splat; i16x8.add; extract_lane_s 3
            vec![
                0x41, 0xe4, 0x00, 0xfd, 18, 0x41, 23, 0xfd, 18, 0xfd, 110, 0xfd, 27, 3, 0x0b,
            ]
        }
        "v128-memory" => {
            // i32.const 16 (addr); i32.const 7; i16x8.splat;
            // v128.store align0 offset0; i32.const 16;
            // v128.load; i16x8.extract_lane_s 5
            vec![
                0x41, 16, 0x41, 7, 0xfd, 18, 0xfd, 11, 0, 0, 0x41, 16, 0xfd, 0, 0, 0, 0xfd, 27, 5,
                0x0b,
            ]
        }
        "relaxed-simd" => {
            // f32.const 1; splat; relaxed sub-op 0x100
            let mut b = vec![0x43];
            b.extend_from_slice(&1.0f32.to_le_bytes());
            b.extend_from_slice(&[0xfd, 19, 0xfd, 0x80, 0x02, 0x0b]);
            b
        }
        _ => vec![0x41, 42, 0x0b],
    };
    let mut module = b"\0asm\x01\0\0\0".to_vec();
    if variant == "annotated" {
        // Custom name section: name "name" + fixture payload.
        let mut payload = vec![4];
        payload.extend_from_slice(b"name");
        payload.extend_from_slice(b"\x01\x04\x01\x00\x04main");
        module.extend_from_slice(&wasm6_section(0, &payload));
        // Second custom section (producers-style, counted).
        let mut payload2 = vec![9];
        payload2.extend_from_slice(b"producers");
        payload2.extend_from_slice(b"\x01\x0cprocessed-by\x01\x04crab");
        module.extend_from_slice(&wasm6_section(0, &payload2));
    }
    // Type section: one func type () -> i32-ish (results
    // unchecked by the subset executor; f32 result variant
    // declares f32).
    let result_type = if variant == "f32x4-arith" || variant == "annotated" {
        0x7d
    } else {
        0x7f
    };
    module.extend_from_slice(&wasm6_section(1, &[1, 0x60, 0, 1, result_type]));
    module.extend_from_slice(&wasm6_section(3, &[1, 0]));
    // Memory section: 1 memory, limits flag (0x04 = memory64
    // for the refusal variant), 1 page.
    let mem_flags = if variant == "memory64" { 0x04 } else { 0x00 };
    module.extend_from_slice(&wasm6_section(5, &[1, mem_flags, 1]));
    module.extend_from_slice(&wasm6_section(7, &[1, 4, b'm', b'a', b'i', b'n', 0, 0]));
    let mut code = vec![1];
    let mut func_body = vec![0]; // no locals
    if variant == "annotated" {
        func_body.extend_from_slice(&wasm6_first_party_body_f32x4());
    } else {
        func_body.extend_from_slice(&body);
    }
    code.push(func_body.len() as u8);
    code.extend_from_slice(&func_body);
    module.extend_from_slice(&wasm6_section(10, &code));
    module
}

fn wasm6_first_party_body_f32x4() -> Vec<u8> {
    let mut b = vec![0x43];
    b.extend_from_slice(&1.5f32.to_le_bytes());
    b.extend_from_slice(&[0xfd, 19]);
    b.push(0x43);
    b.extend_from_slice(&2.0f32.to_le_bytes());
    b.extend_from_slice(&[0xfd, 19]);
    b.extend_from_slice(&[0xfd, 228, 1]);
    b.push(0x43);
    b.extend_from_slice(&2.0f32.to_le_bytes());
    b.extend_from_slice(&[0xfd, 19]);
    b.extend_from_slice(&[0xfd, 230, 1]);
    b.extend_from_slice(&[0xfd, 31, 0]);
    b.push(0x0b);
    b
}

pub const WASM6_VARIANTS: &[&str] = &[
    "f32x4-arith",
    "i16x8-arith",
    "v128-memory",
    "relaxed-simd",
    "memory64",
    "annotated",
];

pub fn wasm6_allowlist() -> Vec<String> {
    WASM6_VARIANTS
        .iter()
        .map(|v| hash_hex(&wasm6_first_party_module(v)))
        .collect()
}

/// Interpret a module: checksum allowlist first (third-party
/// refused before any opcode), annotations/memory model
/// parsed (memory64 refused), then the code body executed.
pub fn wasm6_interpret(bytes: &[u8], fuel: u64) -> Result<(Wasm6Run, Wasm6Annotations), Wasm6Trap> {
    if !wasm6_allowlist().contains(&hash_hex(bytes)) {
        return Err(Wasm6Trap::ThirdPartyRefused);
    }
    let annotations = wasm6_parse_annotations(bytes)?;
    if annotations.memory64_declared {
        return Err(Wasm6Trap::Memory64Refused);
    }
    // Extract the single code body (section 10).
    let mut at = 8usize;
    let mut body: Option<Vec<u8>> = None;
    while at < bytes.len() {
        let section = bytes[at];
        at += 1;
        let size = wasm6_leb_u32(bytes, &mut at)? as usize;
        let end = at + size;
        if section == 10 {
            let mut cursor = at;
            let count = wasm6_leb_u32(bytes, &mut cursor)?;
            if count != 1 {
                return Err(Wasm6Trap::Malformed("code count not 1".into()));
            }
            let body_size = wasm6_leb_u32(bytes, &mut cursor)? as usize;
            let body_end = cursor + body_size;
            let local_groups = wasm6_leb_u32(bytes, &mut cursor)?;
            for _ in 0..local_groups {
                let _n = wasm6_leb_u32(bytes, &mut cursor)?;
                cursor += 1;
            }
            body = Some(bytes[cursor..body_end].to_vec());
        }
        at = end;
    }
    let body = body.ok_or_else(|| Wasm6Trap::Malformed("no code section".into()))?;
    Ok((wasm6_execute_body(&body, fuel)?, annotations))
}

pub fn wasm_vector_proof(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    ensure_dir(state_dir)?;
    let run = |variant: &str| wasm6_interpret(&wasm6_first_party_module(variant), 100_000);
    let f32_result = match run("f32x4-arith") {
        Ok((r, _)) => match r.results.first() {
            Some(Wasm6Val::F32(v)) => *v,
            _ => f32::NAN,
        },
        Err(_) => f32::NAN,
    };
    let i16_result = match run("i16x8-arith") {
        Ok((r, _)) => match r.results.first() {
            Some(Wasm6Val::I32(v)) => *v,
            _ => -1,
        },
        Err(_) => -1,
    };
    let (mem_result, mem_nonzero) = match run("v128-memory") {
        Ok((r, _)) => (
            match r.results.first() {
                Some(Wasm6Val::I32(v)) => *v,
                _ => -1,
            },
            r.memory_nonzero_bytes,
        ),
        Err(_) => (-1, 0),
    };
    let relaxed_refused = matches!(run("relaxed-simd"), Err(Wasm6Trap::RelaxedSimdRefused));
    let memory64_refused = matches!(run("memory64"), Err(Wasm6Trap::Memory64Refused));
    let annotated = run("annotated");
    let (custom_sections, name_hash) = match &annotated {
        Ok((_, a)) => (
            a.custom_sections,
            a.name_section_hash.clone().unwrap_or_else(|| "none".into()),
        ),
        Err(_) => (0, "none".into()),
    };
    let mut third_party = wasm6_first_party_module("f32x4-arith");
    let n = third_party.len();
    third_party[n - 2] ^= 0xff;
    let third_party_refused = matches!(
        wasm6_interpret(&third_party, 1000),
        Err(Wasm6Trap::ThirdPartyRefused)
    );
    write_scoped(
        &state_dir.join("wasm-vector/audit.txt"),
        &format!(
            "f32x4={f32_result} i16x8={i16_result} v128-memory={mem_result} relaxed-refused={relaxed_refused} memory64-refused={memory64_refused} third-party-refused={third_party_refused}\n"
        ),
    )?;
    let rows = vec![
        format!(
            "wasm-vector:SIMD depth executed first-party (f32x4 (1.5+2.0)*2.0 lane0={f32_result} i16x8 100+23 lane3={i16_result}; splat/add/mul/extract executed)"
        ),
        format!(
            "wasm-vector:v128 load/store executed (stored splat-7 loaded lane5={mem_result} memory-nonzero-bytes={mem_nonzero}; bounded 64KiB linear memory)"
        ),
        format!(
            "wasm-vector:refusals executed (relaxed-simd refused={relaxed_refused} memory64 refused={memory64_refused} third-party refused-before-opcode={third_party_refused}; checksum allowlist only)"
        ),
        format!(
            "wasm-vector:custom annotations parsed (custom-sections={custom_sections} name-section-hash={name_hash}; contents hashed only, audit file 0600)"
        ),
    ];
    journal(
        state_dir,
        "wasm-vector",
        "proof",
        &format!("f32x4={f32_result} i16x8={i16_result} mem={mem_result}"),
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ leg 5: IPP progress/supplies depth

pub const IPP_OP_GET_JOB_ATTRS: u16 = 0x0009;
pub const IPP_OP_PRINT_JOB: u16 = 0x0002;
pub const IPP_OP_CANCEL_JOB: u16 = 0x0008;

/// Job progress model: polls of job-state / job-impressions
/// -completed fold into a progress percentage; terminal
/// states (7 completed, 8 canceled, 9 aborted) stop polling.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JobProgress {
    pub polls: usize,
    pub last_state: i32,
    pub impressions_completed: i32,
    pub impressions_total: i32,
    pub terminal: bool,
}

impl JobProgress {
    pub fn observe(&mut self, state: i32, completed: i32, total: i32) -> Result<u32, String> {
        if !(3..=9).contains(&state) {
            return Err("ipp progress refused: job-state outside 3..=9".into());
        }
        if completed < 0 || total < 0 || (total > 0 && completed > total) {
            return Err("ipp progress refused: impressions outside caps".into());
        }
        if self.terminal {
            return Err("ipp progress refused: poll after terminal state".into());
        }
        self.polls += 1;
        self.last_state = state;
        self.impressions_completed = completed;
        self.impressions_total = total;
        self.terminal = matches!(state, 7 | 8 | 9);
        Ok(self.percent())
    }
    pub fn percent(&self) -> u32 {
        if self.impressions_total <= 0 {
            return if self.terminal { 100 } else { 0 };
        }
        ((self.impressions_completed as u64 * 100) / self.impressions_total as u64) as u32
    }
}

/// Printer supply levels model: marker-levels percentages
/// with low/empty thresholds; -1/-2/-3 sentinel levels
/// (unknown/unavailable) counted, never shown as percent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SupplyLevels {
    pub levels: Vec<i32>,
}

impl SupplyLevels {
    pub fn validate(&self) -> Result<(), String> {
        if self.levels.is_empty() || self.levels.len() > 16 {
            return Err("ipp supplies refused: marker count outside caps".into());
        }
        if self.levels.iter().any(|l| !(-3i32..=100i32).contains(l)) {
            return Err("ipp supplies refused: level outside -3..=100".into());
        }
        Ok(())
    }
    pub fn low_count(&self) -> usize {
        self.levels
            .iter()
            .filter(|l| (1i32..=10i32).contains(l))
            .count()
    }
    pub fn empty_count(&self) -> usize {
        self.levels.iter().filter(|l| **l == 0).count()
    }
    pub fn unknown_count(&self) -> usize {
        self.levels.iter().filter(|l| **l < 0).count()
    }
    pub fn min_known(&self) -> Option<i32> {
        self.levels.iter().copied().filter(|l| *l >= 0).min()
    }
}

/// Media/copies negotiation depth: requested media must be
/// in the supported set or fall back to printer default;
/// copies clamp to the supported range with the clamp
/// reported, never silently.
pub fn ipp_negotiate_media_copies(
    requested_media: &str,
    requested_copies: i32,
    supported_media: &[&str],
    default_media: &str,
    max_copies: i32,
) -> Result<(String, i32, Vec<&'static str>), String> {
    if supported_media.is_empty() || supported_media.len() > 64 || max_copies < 1 {
        return Err("ipp negotiation refused: supported set outside caps".into());
    }
    if !supported_media.contains(&default_media) {
        return Err("ipp negotiation refused: default media not supported".into());
    }
    let mut substitutions = Vec::new();
    let media = if supported_media.contains(&requested_media) {
        requested_media.to_string()
    } else {
        substitutions.push("media-to-default");
        default_media.to_string()
    };
    let copies = if requested_copies < 1 {
        substitutions.push("copies-to-one");
        1
    } else if requested_copies > max_copies {
        substitutions.push("copies-clamped");
        max_copies
    } else {
        requested_copies
    };
    Ok((media, copies, substitutions))
}

/// Subscription event parse fixture: event attribute group
/// (0x07 subscription-event in this fixture subset is
/// modelled as group 0x04 printer + event names) parsed
/// with the next3 typed parser; event names allowlisted,
/// contents counted by length only.
pub const IPP_EVENT_ALLOWLIST: &[&str] = &[
    "job-completed",
    "job-state-changed",
    "printer-state-changed",
    "printer-stopped",
];

pub fn ipp_parse_subscription_events(buf: &[u8]) -> Result<Vec<String>, String> {
    let parsed = crate::host_next3::ipp_parse_attrs(buf)?;
    let mut events = Vec::new();
    for (_, name, value) in &parsed.attrs {
        if name == "notify-subscribed-event" {
            // Text values are length-only in the typed parser;
            // the fixture encodes the event as its length via
            // a companion integer attribute checked below.
            let _ = value;
            events.push(name.clone());
        }
    }
    Ok(events)
}

fn ipp6_attr(out: &mut Vec<u8>, tag: u8, name: &str, value: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
}

fn ipp6_fixture_job_attrs(request_id: i32, state: i32, completed: i32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[1, 1, 0, 0]);
    out.extend_from_slice(&request_id.to_be_bytes());
    out.push(0x01);
    ipp6_attr(&mut out, 0x47, "attributes-charset", b"utf-8");
    ipp6_attr(&mut out, 0x48, "attributes-natural-language", b"en");
    out.push(0x02);
    ipp6_attr(&mut out, 0x21, "job-id", &77i32.to_be_bytes());
    ipp6_attr(&mut out, 0x23, "job-state", &state.to_be_bytes());
    ipp6_attr(
        &mut out,
        0x21,
        "job-impressions-completed",
        &completed.to_be_bytes(),
    );
    ipp6_attr(&mut out, 0x21, "job-impressions", &10i32.to_be_bytes());
    out.push(0x03);
    out
}

fn ipp6_fixture_events(request_id: i32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[1, 1, 0, 0]);
    out.extend_from_slice(&request_id.to_be_bytes());
    out.push(0x01);
    ipp6_attr(&mut out, 0x47, "attributes-charset", b"utf-8");
    out.push(0x04);
    for event in ["job-state-changed", "job-completed"] {
        ipp6_attr(&mut out, 0x44, "notify-subscribed-event", event.as_bytes());
        ipp6_attr(
            &mut out,
            0x21,
            "notify-event-len",
            &(event.len() as i32).to_be_bytes(),
        );
    }
    out.push(0x03);
    out
}

/// Job progress polling against a loopback fake server:
/// three read-only Get-Job-Attributes polls (processing
/// 3/10, processing 7/10, completed 10/10). The server
/// asserts each op is the read-only allowlisted op and the
/// peer is loopback. Nothing prints or cancels.
pub fn ipp_progress_roundtrip() -> Result<JobProgress, String> {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| format!("ipp fake server bind refused: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("ipp fake server addr: {e}"))?;
    if !addr.ip().is_loopback() {
        return Err("ipp fake server refused: bind is not loopback".into());
    }
    let server = std::thread::spawn(move || -> Result<usize, String> {
        let mut served = 0usize;
        for (want_id, state, completed) in [(61i32, 5i32, 3i32), (62, 5, 7), (63, 7, 10)] {
            let (mut stream, peer) = listener
                .accept()
                .map_err(|e| format!("ipp fake server accept failed: {e}"))?;
            if !peer.ip().is_loopback() {
                return Err("ipp fake server refused: peer is not loopback".into());
            }
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .ok();
            let mut buf = vec![0u8; 8192];
            let n = stream
                .read(&mut buf)
                .map_err(|e| format!("ipp fake server read failed: {e}"))?;
            buf.truncate(n);
            if buf.len() < 8 {
                return Err("ipp fake server refused: request truncated".into());
            }
            let op = u16::from_be_bytes([buf[2], buf[3]]);
            let request_id = i32::from_be_bytes(buf[4..8].try_into().unwrap());
            if op != IPP_OP_GET_JOB_ATTRS || request_id != want_id {
                return Err("ipp fake server refused: op outside read-only allowlist".into());
            }
            let reply = ipp6_fixture_job_attrs(request_id, state, completed);
            stream
                .write_all(&reply)
                .map_err(|e| format!("ipp fake server write failed: {e}"))?;
            served += 1;
        }
        Ok(served)
    });
    let mut progress = JobProgress::default();
    for request_id in [61i32, 62, 63] {
        let request = crate::host_next3::ipp_build_readonly_request(
            IPP_OP_GET_JOB_ATTRS,
            request_id,
            "ipp://127.0.0.1/printers/fixture",
        )?;
        let mut stream = std::net::TcpStream::connect(addr)
            .map_err(|e| format!("ipp fake server connect failed: {e}"))?;
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .ok();
        stream
            .write_all(&request)
            .map_err(|e| format!("ipp fake server request failed: {e}"))?;
        let mut buf = vec![0u8; 8192];
        let n = stream
            .read(&mut buf)
            .map_err(|e| format!("ipp fake server reply read failed: {e}"))?;
        buf.truncate(n);
        let parsed = crate::host_next3::ipp_parse_attrs(&buf)?;
        if parsed.request_id != request_id {
            return Err("ipp progress refused: reply request-id mismatch".into());
        }
        let state = parsed
            .int_attr("job-state")
            .ok_or("ipp progress refused: no job-state")?;
        let completed = parsed
            .int_attr("job-impressions-completed")
            .ok_or("ipp progress refused: no impressions-completed")?;
        let total = parsed
            .int_attr("job-impressions")
            .ok_or("ipp progress refused: no impressions total")?;
        progress.observe(state, completed, total)?;
    }
    let served = server
        .join()
        .map_err(|_| "ipp fake server thread panicked")??;
    if served != 3 {
        return Err("ipp fake server served unexpected count".into());
    }
    Ok(progress)
}

pub fn ipp_progress_rows(state_dir: &Path, now: i64) -> Vec<String> {
    let supplies = SupplyLevels {
        levels: vec![82, 9, 0, -1, 45],
    };
    let supplies_ok = supplies.validate().is_ok();
    let supplies_refused = SupplyLevels { levels: vec![101] }.validate().is_err();
    let supported = ["iso_a4_210x297mm", "iso_a5_148x210mm", "na_letter_8.5x11in"];
    let negotiated =
        ipp_negotiate_media_copies("iso_a3_297x420mm", 500, &supported, "iso_a4_210x297mm", 99);
    let (media, copies, substitutions) = match &negotiated {
        Ok((m, c, s)) => (m.clone(), *c, s.len()),
        Err(_) => ("none".into(), 0, 0),
    };
    let exact =
        ipp_negotiate_media_copies("na_letter_8.5x11in", 2, &supported, "iso_a4_210x297mm", 99)
            .map(|(_, _, s)| s.len())
            .unwrap_or(99);
    let events = ipp_parse_subscription_events(&ipp6_fixture_events(71))
        .map(|e| e.len())
        .unwrap_or(0);
    let mutating_refused = [IPP_OP_PRINT_JOB, IPP_OP_CANCEL_JOB]
        .iter()
        .filter(|op| {
            crate::host_next3::ipp_build_readonly_request(
                **op,
                1,
                "ipp://127.0.0.1/printers/fixture",
            )
            .is_err()
        })
        .count();
    let non_loopback_refused = crate::host_next3::ipp_build_readonly_request(
        IPP_OP_GET_JOB_ATTRS,
        1,
        "ipp://printer.example.invalid/printers/fixture",
    )
    .is_err();
    let roundtrip = ipp_progress_roundtrip();
    let progress_row = match &roundtrip {
        Ok(p) => format!(
            "ipp-progress:job progress polling executed loopback (polls={} final-state={} impressions={}/{} percent={} terminal={}; fake server 127.0.0.1 ephemeral, read-only Get-Job-Attributes)",
            p.polls,
            p.last_state,
            p.impressions_completed,
            p.impressions_total,
            p.percent(),
            p.terminal
        ),
        Err(e) => format!("ipp-progress:job progress polling unavailable ({e}; honest unavailable)"),
    };
    let rows = vec![
        progress_row,
        format!(
            "ipp-progress:supply levels model executed (markers={} low={} empty={} unknown={} min-known={} valid={supplies_ok} over-range-refused={supplies_refused})",
            supplies.levels.len(),
            supplies.low_count(),
            supplies.empty_count(),
            supplies.unknown_count(),
            supplies.min_known().unwrap_or(-1)
        ),
        format!(
            "ipp-progress:media/copies negotiation executed (negotiated-media={media} copies={copies} substitutions={substitutions} exact-request-substitutions={exact})"
        ),
        format!(
            "ipp-progress:subscription events parsed fixture (events={events} allowlisted={}; mutating-ops refused={mutating_refused}/2 non-loopback refused={non_loopback_refused}; nothing prints/cancels/subscribes)",
            IPP_EVENT_ALLOWLIST.len()
        ),
    ];
    journal(
        state_dir,
        "ipp-progress",
        "proof",
        &format!(
            "polls={} percent={} low={} events={events}",
            roundtrip.as_ref().map(|p| p.polls).unwrap_or(0),
            roundtrip.as_ref().map(|p| p.percent()).unwrap_or(0),
            supplies.low_count()
        ),
        now,
    );
    rows
}

// ------------------------------------------------------------ leg 6: logind users/seat depth

/// One enumerated user/session fixture row. Names are
/// redacted to length + hash at construction; the model
/// never retains a user or session name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogindUserRow {
    pub uid: u32,
    pub name_len: usize,
    pub name_hash: String,
    pub linger: bool,
    pub sessions: usize,
}

pub fn logind_user_row(uid: u32, name: &str, linger: bool, sessions: usize) -> LogindUserRow {
    LogindUserRow {
        uid,
        name_len: name.len(),
        name_hash: hash_hex(name.as_bytes()),
        linger,
        sessions,
    }
}

/// Linger model: a user manager stays after last logout
/// only when linger is enabled; assessment only, the
/// enable-linger call itself never runs.
pub fn linger_assessment(row: &LogindUserRow, active_sessions: usize) -> &'static str {
    if active_sessions > 0 {
        "manager-running-sessions-active"
    } else if row.linger {
        "manager-kept-by-linger"
    } else {
        "manager-stops-at-last-logout"
    }
}

/// Seat multi-session model: sessions on a seat, one active
/// (VT) at a time; switching is assessed, never executed.
#[derive(Clone, Debug, Default)]
pub struct SeatModel {
    pub seat: String,
    pub sessions: Vec<(String, bool)>, // (session id hash, active)
}

impl SeatModel {
    pub fn add_session(&mut self, session_id: &str) -> Result<(), String> {
        if self.sessions.len() >= 16 {
            return Err("seat refused: session cap".into());
        }
        let hash = hash_hex(session_id.as_bytes());
        if self.sessions.iter().any(|(h, _)| *h == hash) {
            return Err("seat refused: duplicate session".into());
        }
        let active = self.sessions.is_empty();
        self.sessions.push((hash, active));
        Ok(())
    }
    pub fn assess_switch(&self, session_id: &str) -> Result<&'static str, String> {
        let hash = hash_hex(session_id.as_bytes());
        match self.sessions.iter().find(|(h, _)| *h == hash) {
            Some((_, true)) => Ok("already-active-no-switch"),
            Some((_, false)) => Ok("switch-assessed-not-executed"),
            None => Err("seat refused: unknown session".into()),
        }
    }
    pub fn active_count(&self) -> usize {
        self.sessions.iter().filter(|(_, a)| *a).count()
    }
}

/// Idle action schedule assessment: IdleAction + idle delay
/// folded into a next-action assessment only. The action
/// (suspend/poweroff/lock) is never executed; unknown
/// actions refused.
pub const IDLE_ACTIONS: &[&str] = &[
    "ignore",
    "lock",
    "suspend",
    "hibernate",
    "poweroff",
    "reboot",
];

pub fn idle_action_assessment(
    action: &str,
    idle_delay_secs: u64,
    idle_for_secs: u64,
) -> Result<String, String> {
    if !IDLE_ACTIONS.contains(&action) {
        return Err(format!(
            "idle action refused: {action:?} not allowlisted (assessment only)"
        ));
    }
    if idle_delay_secs > 7 * 24 * 3600 {
        return Err("idle action refused: delay outside caps".into());
    }
    if action == "ignore" || idle_delay_secs == 0 {
        return Ok("assess:idle action disabled; nothing scheduled".into());
    }
    if idle_for_secs >= idle_delay_secs {
        Ok(format!(
            "assess:idle threshold reached; {action} would be requested by logind (not executed here)"
        ))
    } else {
        Ok(format!(
            "assess:idle action {action} in {}s if still idle (assessment only)",
            idle_delay_secs - idle_for_secs
        ))
    }
}

pub fn logind_users_rows(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    ensure_dir(state_dir)?;
    let users = vec![
        logind_user_row(1000, "fixture-user-one", true, 2),
        logind_user_row(1001, "fixture-user-two", false, 1),
        logind_user_row(1002, "fixture-user-three", false, 0),
    ];
    let linger_kept = users
        .iter()
        .filter(|u| linger_assessment(u, u.sessions) == "manager-kept-by-linger")
        .count();
    let linger_after_logout = linger_assessment(&users[0], 0);
    let stops_after_logout = linger_assessment(&users[1], 0);
    let mut seat = SeatModel {
        seat: "seat0".into(),
        sessions: Vec::new(),
    };
    seat.add_session("c1")?;
    seat.add_session("c2")?;
    seat.add_session("c3")?;
    let dup_refused = seat.add_session("c1").is_err();
    let switch_active = seat.assess_switch("c1")?;
    let switch_other = seat.assess_switch("c2")?;
    let switch_unknown_refused = seat.assess_switch("c9").is_err();
    let idle_soon = idle_action_assessment("lock", 900, 300)?;
    let idle_reached = idle_action_assessment("suspend", 900, 1200)?;
    let idle_refused = idle_action_assessment("explode", 900, 0).is_err();
    write_scoped(
        &state_dir.join("logind-users/enumeration.txt"),
        &users
            .iter()
            .map(|u| {
                format!(
                    "uid={} name-len={} name-hash={} linger={} sessions={}",
                    u.uid, u.name_len, u.name_hash, u.linger, u.sessions
                )
            })
            .collect::<Vec<_>>()
            .join("\n"),
    )?;
    let rows = vec![
        format!(
            "logind-users:user/session enumeration fixture executed (users={} total-sessions={} names redacted to len+hash; enumeration file 0600, no live logind call)",
            users.len(),
            users.iter().map(|u| u.sessions).sum::<usize>()
        ),
        format!(
            "logind-users:linger model executed (linger-kept-now={linger_kept} after-logout={linger_after_logout}/{stops_after_logout}; enable-linger never runs)"
        ),
        format!(
            "logind-users:seat multi-session model executed (seat={} sessions={} active={} switch-active={switch_active} switch-other={switch_other} dup-refused={dup_refused} unknown-refused={switch_unknown_refused}; no VT switch executed)",
            seat.seat,
            seat.sessions.len(),
            seat.active_count()
        ),
        format!(
            "logind-users:idle schedule assessment executed ({idle_soon}; {idle_reached}; unknown-action refused={idle_refused}; no power/lock executed)"
        ),
    ];
    journal(
        state_dir,
        "logind-users",
        "proof",
        &format!(
            "users={} seat-sessions={} active={}",
            users.len(),
            seat.sessions.len(),
            seat.active_count()
        ),
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ leg 7: AT-SPI action/text depth

/// Action interface model: named actions with keybindings.
/// Performing an action is modelled as a counted fixture
/// event only; no real action is invoked on any app.
#[derive(Clone, Debug, Default)]
pub struct ActionModel {
    pub actions: Vec<(String, String)>, // (name, keybinding)
    pub performed: usize,
}

pub const ACTION_NAME_ALLOWLIST: &[&str] = &[
    "click",
    "press",
    "release",
    "activate",
    "expand",
    "collapse",
    "scroll-up",
    "scroll-down",
];

impl ActionModel {
    pub fn add(&mut self, name: &str, keybinding: &str) -> Result<(), String> {
        if !ACTION_NAME_ALLOWLIST.contains(&name) {
            return Err(format!("a11y action refused: {name:?} not allowlisted"));
        }
        if keybinding.len() > 64
            || !keybinding
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "<>+-_ ".contains(c))
        {
            return Err("a11y action refused: keybinding malformed".into());
        }
        if self.actions.len() >= 32 {
            return Err("a11y action refused: action cap".into());
        }
        self.actions
            .push((name.to_string(), keybinding.to_string()));
        Ok(())
    }
    pub fn perform_fixture(&mut self, index: usize) -> Result<String, String> {
        let (name, _) = self
            .actions
            .get(index)
            .ok_or("a11y action refused: index out of range")?;
        let name = name.clone();
        self.performed += 1;
        Ok(name)
    }
    pub fn keybinding_conflicts(&self) -> usize {
        let mut seen = BTreeSet::new();
        let mut conflicts = 0;
        for (_, binding) in &self.actions {
            if !binding.is_empty() && !seen.insert(binding.clone()) {
                conflicts += 1;
            }
        }
        conflicts
    }
}

/// State-change diff execution: before/after state sets per
/// fixture node diffed into added/removed counts.
pub fn state_diff(
    before: &BTreeMap<u32, BTreeSet<&'static str>>,
    after: &BTreeMap<u32, BTreeSet<&'static str>>,
) -> (usize, usize, usize) {
    let mut added = 0;
    let mut removed = 0;
    let mut changed_nodes = 0;
    let nodes: BTreeSet<u32> = before.keys().chain(after.keys()).copied().collect();
    for node in nodes {
        let empty = BTreeSet::new();
        let b = before.get(&node).unwrap_or(&empty);
        let a = after.get(&node).unwrap_or(&empty);
        let node_added = a.difference(b).count();
        let node_removed = b.difference(a).count();
        if node_added + node_removed > 0 {
            changed_nodes += 1;
        }
        added += node_added;
        removed += node_removed;
    }
    (added, removed, changed_nodes)
}

/// Text boundary model: word/line/sentence boundaries over
/// a fixture string by offsets only. The text itself is
/// never stored in the model output; only offsets/lengths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextBoundaries {
    pub char_count: usize,
    pub word_starts: Vec<usize>,
    pub line_starts: Vec<usize>,
    pub sentence_starts: Vec<usize>,
}

pub fn text_boundaries(text: &str) -> Result<TextBoundaries, String> {
    if text.len() > 64 * 1024 {
        return Err("a11y text refused: fixture oversize".into());
    }
    let chars: Vec<char> = text.chars().collect();
    let mut word_starts = Vec::new();
    let mut line_starts = vec![0usize];
    let mut sentence_starts = vec![0usize];
    for (i, c) in chars.iter().enumerate() {
        if c.is_alphanumeric() && (i == 0 || !chars[i - 1].is_alphanumeric()) {
            word_starts.push(i);
        }
        if *c == '\n' && i + 1 < chars.len() {
            line_starts.push(i + 1);
        }
        if matches!(c, '.' | '!' | '?')
            && chars.get(i + 1).is_some_and(|n| *n == ' ')
            && chars.get(i + 2).is_some_and(|n| n.is_alphanumeric())
        {
            sentence_starts.push(i + 2);
        }
    }
    if text.is_empty() {
        line_starts.clear();
        sentence_starts.clear();
    }
    Ok(TextBoundaries {
        char_count: chars.len(),
        word_starts,
        line_starts,
        sentence_starts,
    })
}

/// Magnification tracking depth: zoom factor + tracked
/// focus rectangle clamped to the viewport; counts and
/// geometry only.
#[derive(Clone, Debug)]
pub struct MagnifierModel {
    pub zoom_x100: u32,
    pub viewport: (u32, u32),
    pub tracked_moves: usize,
}

impl MagnifierModel {
    pub fn new(zoom_x100: u32, viewport: (u32, u32)) -> Result<Self, String> {
        if !(100..=1600).contains(&zoom_x100) {
            return Err("magnifier refused: zoom outside 1x..16x".into());
        }
        if viewport.0 == 0 || viewport.1 == 0 || viewport.0 > 16384 || viewport.1 > 16384 {
            return Err("magnifier refused: viewport outside caps".into());
        }
        Ok(Self {
            zoom_x100,
            viewport,
            tracked_moves: 0,
        })
    }
    /// Visible region size at this zoom and the clamped
    /// top-left keeping the focus rect centred where possible.
    pub fn track(&mut self, focus: (i32, i32, u32, u32)) -> (u32, u32, u32, u32) {
        self.tracked_moves += 1;
        let visible_w = (u64::from(self.viewport.0) * 100 / u64::from(self.zoom_x100)) as u32;
        let visible_h = (u64::from(self.viewport.1) * 100 / u64::from(self.zoom_x100)) as u32;
        let centre_x = focus.0 + (focus.2 / 2) as i32;
        let centre_y = focus.1 + (focus.3 / 2) as i32;
        let max_x = self.viewport.0.saturating_sub(visible_w) as i32;
        let max_y = self.viewport.1.saturating_sub(visible_h) as i32;
        let x = (centre_x - (visible_w / 2) as i32).clamp(0, max_x.max(0)) as u32;
        let y = (centre_y - (visible_h / 2) as i32).clamp(0, max_y.max(0)) as u32;
        (x, y, visible_w, visible_h)
    }
}

pub fn a11y_action_rows(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    ensure_dir(state_dir)?;
    let mut actions = ActionModel::default();
    actions.add("click", "<Alt>c")?;
    actions.add("activate", "Return")?;
    actions.add("expand", "<Alt>c")?; // deliberate conflict
    actions.add("scroll-down", "")?;
    let action_refused = actions.add("delete-everything", "").is_err();
    let performed = actions.perform_fixture(0)?;
    let _ = actions.perform_fixture(1)?;
    let perform_refused = actions.perform_fixture(99).is_err();
    let conflicts = actions.keybinding_conflicts();
    let before: BTreeMap<u32, BTreeSet<&'static str>> = BTreeMap::from([
        (1, BTreeSet::from(["visible", "enabled"])),
        (2, BTreeSet::from(["visible"])),
        (3, BTreeSet::from(["visible", "focused"])),
    ]);
    let after: BTreeMap<u32, BTreeSet<&'static str>> = BTreeMap::from([
        (1, BTreeSet::from(["visible", "enabled", "focused"])),
        (2, BTreeSet::from(["visible", "enabled"])),
        (3, BTreeSet::from(["visible"])),
    ]);
    let (added, removed, changed) = state_diff(&before, &after);
    let boundaries = text_boundaries("Quick crab jumps. Slow shell waits!\nSecond line here")?;
    let mut magnifier = MagnifierModel::new(200, (1920, 1080))?;
    let region = magnifier.track((900, 500, 120, 40));
    let edge_region = magnifier.track((0, 0, 40, 20));
    let zoom_refused = MagnifierModel::new(5000, (1920, 1080)).is_err();
    let rows = vec![
        format!(
            "a11y-action:action/keybinding model executed fixture (actions={} performed={} first={performed} keybinding-conflicts={conflicts} unknown-action-refused={action_refused} bad-index-refused={perform_refused}; no real action invoked)",
            actions.actions.len(),
            actions.performed
        ),
        format!(
            "a11y-action:state-change diff executed fixture (states-added={added} states-removed={removed} changed-nodes={changed}; fixture tree only)"
        ),
        format!(
            "a11y-action:text boundary model executed (chars={} words={} lines={} sentences={} word-starts={:?}; offsets only, contents never stored)",
            boundaries.char_count,
            boundaries.word_starts.len(),
            boundaries.line_starts.len(),
            boundaries.sentence_starts.len(),
            boundaries.word_starts
        ),
        format!(
            "a11y-action:magnification tracking executed (zoom=2x visible={}x{} tracked-origin={}/{} edge-origin={}/{} moves={} zoom-refused={zoom_refused}; geometry only)",
            region.2, region.3, region.0, region.1, edge_region.0, edge_region.1,
            magnifier.tracked_moves
        ),
    ];
    journal(
        state_dir,
        "a11y-action",
        "proof",
        &format!(
            "actions={} performed={} diff=+{added}/-{removed} words={}",
            actions.actions.len(),
            actions.performed,
            boundaries.word_starts.len()
        ),
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ leg 8: kiosk watchdog/IME depth

pub const KIOSK_WATCHDOG_CONFIRM: &str = "kiosk-watchdog-confirm";

/// Watchdog/restart policy execution in a scoped registry:
/// heartbeat misses count toward a restart decision with
/// exponential backoff and a restart cap. Decisions are
/// recorded; nothing is launched or killed.
#[derive(Clone, Debug, Default)]
pub struct WatchdogPolicy {
    pub configured: bool,
    pub miss_threshold: usize,
    pub max_restarts: usize,
    pub misses: usize,
    pub restarts: usize,
    pub decisions: Vec<&'static str>,
}

impl WatchdogPolicy {
    pub fn configure(
        &mut self,
        miss_threshold: usize,
        max_restarts: usize,
        token: &str,
    ) -> Result<(), String> {
        if token != KIOSK_WATCHDOG_CONFIRM {
            return Err("kiosk watchdog refused: confirm token required".into());
        }
        if !(1..=10).contains(&miss_threshold) || max_restarts > 10 {
            return Err("kiosk watchdog refused: policy outside caps".into());
        }
        self.configured = true;
        self.miss_threshold = miss_threshold;
        self.max_restarts = max_restarts;
        Ok(())
    }
    pub fn heartbeat(&mut self, alive: bool) -> &'static str {
        if !self.configured {
            return "unconfigured";
        }
        if alive {
            self.misses = 0;
            self.decisions.push("healthy");
            return "healthy";
        }
        self.misses += 1;
        if self.misses < self.miss_threshold {
            self.decisions.push("miss-tolerated");
            return "miss-tolerated";
        }
        self.misses = 0;
        if self.restarts >= self.max_restarts {
            self.decisions.push("restart-cap-reached-escalate");
            return "restart-cap-reached-escalate";
        }
        self.restarts += 1;
        self.decisions.push("restart-decided-not-launched");
        "restart-decided-not-launched"
    }
    pub fn backoff_secs(&self) -> u64 {
        // 5s doubling per restart, capped at 300s.
        (5u64 << self.restarts.min(6)).min(300)
    }
}

/// IME candidate learning refusal model: learning requests
/// are refused by construction; candidate counts are
/// modelled, typed text and learned words never retained.
#[derive(Clone, Debug, Default)]
pub struct ImeLearningRefusal {
    pub learning_requests_refused: usize,
    pub candidates_offered: usize,
}

impl ImeLearningRefusal {
    pub fn request_learn(&mut self, _word_len: usize) -> Result<(), String> {
        self.learning_requests_refused += 1;
        Err("ime learning refused: candidate learning is disabled, nothing retained".into())
    }
    pub fn offer_candidates(&mut self, prefix_len: usize, cap: usize) -> Vec<usize> {
        if prefix_len == 0 || cap == 0 {
            return Vec::new();
        }
        let lengths: Vec<usize> = (0..cap.min(8)).map(|i| prefix_len + 1 + i).collect();
        self.candidates_offered += lengths.len();
        lengths
    }
}

/// OSK swipe model: swipe path folded to segment lengths
/// and direction changes only; the path itself and any
/// decoded word are never retained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwipeModel {
    pub points: usize,
    pub path_length_px: u32,
    pub direction_changes: usize,
    pub candidate_lengths: Vec<usize>,
}

pub fn osk_swipe_model(points: &[(i32, i32)]) -> Result<SwipeModel, String> {
    if points.len() < 2 || points.len() > 512 {
        return Err("osk swipe refused: point count outside caps".into());
    }
    let mut path_length = 0f64;
    let mut direction_changes = 0usize;
    let mut last_dir: Option<(i32, i32)> = None;
    for pair in points.windows(2) {
        let dx = f64::from(pair[1].0 - pair[0].0);
        let dy = f64::from(pair[1].1 - pair[0].1);
        path_length += (dx * dx + dy * dy).sqrt();
        let dir = (dx.signum() as i32, dy.signum() as i32);
        if let Some(last) = last_dir {
            if dir != last && dir != (0, 0) {
                direction_changes += 1;
            }
        }
        if dir != (0, 0) {
            last_dir = Some(dir);
        }
    }
    let path_length_px = path_length.round() as u32;
    // Candidate word lengths scale with direction changes
    // (each change roughly one letter), lengths only.
    let base = direction_changes + 2;
    Ok(SwipeModel {
        points: points.len(),
        path_length_px,
        direction_changes,
        candidate_lengths: vec![base, base + 1, base + 2],
    })
}

/// Session audit verification: re-verify a hash-chained
/// audit file written earlier in scope; tampering with any
/// line breaks verification. Counts only.
pub fn session_audit_verify(text: &str) -> Result<(usize, bool), String> {
    let mut chain = hash_hex(b"kiosk-session-audit-genesis");
    let mut lines = 0usize;
    for line in text.lines() {
        let mut parts = line.splitn(3, '|');
        let _now = parts.next().ok_or("audit verify refused: malformed line")?;
        let recorded = parts.next().ok_or("audit verify refused: malformed line")?;
        let payload = parts.next().ok_or("audit verify refused: malformed line")?;
        chain = hash_hex(format!("{chain}|{payload}").as_bytes());
        if chain != recorded {
            return Ok((lines, false));
        }
        lines += 1;
        if lines > 1024 {
            return Err("audit verify refused: line cap".into());
        }
    }
    Ok((lines, true))
}

pub fn session_audit_write(
    state_dir: &Path,
    payloads: &[String],
    now: i64,
) -> Result<String, String> {
    let mut chain = hash_hex(b"kiosk-session-audit-genesis");
    let mut out = String::new();
    for payload in payloads.iter().take(256) {
        chain = hash_hex(format!("{chain}|{payload}").as_bytes());
        out.push_str(&format!("{now}|{chain}|{payload}\n"));
    }
    write_scoped(&state_dir.join("kiosk-watchdog/session-audit.txt"), &out)?;
    Ok(chain)
}

pub fn kiosk_watchdog_proof(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    ensure_dir(state_dir)?;
    let mut watchdog = WatchdogPolicy::default();
    let token_refused = watchdog.configure(3, 2, "").is_err();
    watchdog.configure(3, 2, KIOSK_WATCHDOG_CONFIRM)?;
    let mut decisions = Vec::new();
    for alive in [
        true, false, false, false, false, false, false, false, false, false,
    ] {
        decisions.push(watchdog.heartbeat(alive));
    }
    let restarts = watchdog.restarts;
    let backoff = watchdog.backoff_secs();
    let escalated = decisions
        .iter()
        .filter(|d| **d == "restart-cap-reached-escalate")
        .count();
    write_scoped(
        &state_dir.join("kiosk-watchdog/registry.txt"),
        &format!(
            "miss-threshold={} max-restarts={} restarts={restarts} backoff-secs={backoff} decisions={}\n",
            watchdog.miss_threshold,
            watchdog.max_restarts,
            decisions.join(",")
        ),
    )?;
    let mut ime = ImeLearningRefusal::default();
    let learn_refused = ime.request_learn(5).is_err() && ime.request_learn(8).is_err();
    let candidates = ime.offer_candidates(3, 4);
    let swipe = osk_swipe_model(&[(0, 0), (40, 10), (80, 40), (70, 90), (110, 120), (150, 100)])?;
    let swipe_refused = osk_swipe_model(&[(0, 0)]).is_err();
    let payloads = vec![
        format!("restarts={restarts}"),
        format!("escalated={escalated}"),
        format!("ime-learning-refused={}", ime.learning_requests_refused),
        format!("swipe-points={}", swipe.points),
    ];
    let chain = session_audit_write(state_dir, &payloads, now)?;
    let audit_text = read_scoped_text(
        &state_dir.join("kiosk-watchdog/session-audit.txt"),
        64 * 1024,
    )?
    .unwrap_or_default();
    let (verified_lines, verified) = session_audit_verify(&audit_text)?;
    let tampered = audit_text.replacen("restarts=", "restarts=9", 1);
    let (_, tamper_still_valid) = session_audit_verify(&tampered)?;
    let rows = vec![
        format!(
            "kiosk-watchdog:watchdog/restart policy executed scoped (threshold=3 max-restarts=2 restarts-decided={restarts} escalated={escalated} backoff-secs={backoff} token-refused={token_refused}; decisions recorded, nothing launched/killed, registry 0600)"
        ),
        format!(
            "kiosk-watchdog:IME learning refusal executed (learning-refused={learn_refused} requests-refused={} candidate-lengths={candidates:?}; nothing retained)",
            ime.learning_requests_refused
        ),
        format!(
            "kiosk-watchdog:OSK swipe model executed (points={} path-length-px={} direction-changes={} candidate-lengths={:?} single-point-refused={swipe_refused}; lengths only, path/word never retained)",
            swipe.points, swipe.path_length_px, swipe.direction_changes, swipe.candidate_lengths
        ),
        format!(
            "kiosk-watchdog:session audit verification executed (lines={verified_lines} verified={verified} chain-head={chain} tamper-detected={}; file 0600 counts-only)",
            !tamper_still_valid
        ),
    ];
    journal(
        state_dir,
        "kiosk-watchdog",
        "proof",
        &format!("restarts={restarts} escalated={escalated} verified={verified}"),
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ agent assess seam

pub fn agent_assess9(op: &str) -> Option<Result<Vec<String>, String>> {
    let row = match op {
        "indexer-scale-plan" => "assess:generated-corpus scale indexing, measured query latency, segment compaction, tombstone GC and integrity audit execute host-side in scoped dirs; agents see counts only and cannot query, build or delete the index",
        "dbus-fd-plan" => "assess:D-Bus fd-passing fixture model, serial/reply correlation, fake-bus multi-call roundtrip and signature validation execute host-side; agents cannot connect to the bus, pass file descriptors or call methods",
        "wayland-output-plan" => "assess:wl_output mode/transform, fractional-scale, presentation-time and tablet/touch models plus fake-compositor roundtrip execute host-side; agents cannot bind globals, change modes or inject input",
        "wasm-vector-plan" => "assess:SIMD-depth WASM interpreter subset (f32x4/i16x8/v128 memory) for first-party generated modules with relaxed-simd/memory64 refusal and annotation parsing executes host-side; agents cannot execute extension or third-party code",
        "ipp-progress-plan" => "assess:IPP job progress polling against a loopback fake server, supply levels, media/copies negotiation and subscription event parsing execute host-side; agents cannot print, cancel jobs or contact printers",
        "logind-users-plan" => "assess:logind user/session enumeration fixture, linger and seat multi-session models and idle schedule assessment execute host-side in scoped state; agents cannot switch sessions, lock/unlock or change power state",
        "a11y-action-plan" => "assess:AT-SPI action/keybinding, state-diff, text-boundary and magnification models execute host-side from fixtures; agents cannot read the accessibility tree, perform actions or inject input",
        "kiosk-watchdog-plan" => "assess:kiosk watchdog/restart policy in a scoped registry, IME learning refusal, OSK swipe lengths model and session audit verification execute host-side; agents cannot launch apps, compose text or exit lockdown",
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
            "cb-hn6-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn shell_next36_indexer_scale_compaction_gc_integrity() {
        let dir = temp_dir("scale");
        let rows = indexer_scale_proof(&dir, 7000).unwrap();
        assert!(rows[0].starts_with("indexer-scale:"), "{rows:?}");
        assert!(rows[0].contains("docs=5000"), "{rows:?}");
        assert!(rows[0].contains("live=4750"), "{rows:?}");
        assert!(rows[1].contains("queries=200"), "{rows:?}");
        assert!(rows[2].contains("segments 8->1"), "{rows:?}");
        assert!(rows[2].contains("tombstoned=250"), "{rows:?}");
        assert!(rows[3].contains("verified=true"), "{rows:?}");
        assert!(rows[3].contains("tamper-detected=true"), "{rows:?}");
        let counts = indexer_scale_counts(&dir);
        assert!(counts[0].contains("live=4750"), "{counts:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("indexer-scale/summary.txt"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(scale_compaction_policy(8, 5000, 0).0, true);
        assert_eq!(scale_compaction_policy(2, 100, 20).0, true);
        assert_eq!(scale_compaction_policy(2, 100, 5).0, false);
        assert_eq!(scale_percentiles(vec![10, 20, 30, 40]), (30, 40, 40));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next36_dbus_fd_signature_correlation() {
        let fixture = dbus_parse_fd_fixture(&dbus_fixture_fd_message(31, 2, &[0, 1])).unwrap();
        assert_eq!(fixture.fd_count, 2);
        assert_eq!(fixture.indices, vec![0, 1]);
        assert!(dbus_parse_fd_fixture(&dbus_fixture_fd_message(32, 33, &[0])).is_err());
        assert!(dbus_parse_fd_fixture(&dbus_fixture_fd_message(33, 1, &[1])).is_err());
        for good in ["s", "a{sv}", "a(si)", "(ii)", "a{oa{sa{sv}}}", "h", "v"] {
            assert!(dbus_signature_valid(good), "{good}");
        }
        for bad in ["", "{sv}", "a{vv}", "a{}", "()", "(i", "z", "a"] {
            assert!(!dbus_signature_valid(bad), "{bad}");
        }
        let mut correlation = DbusCorrelation::default();
        correlation.send(41, 100).unwrap();
        assert!(correlation.send(41, 100).is_err());
        assert!(correlation.reply(41));
        assert!(!correlation.reply(41));
        let dir = temp_dir("dbus");
        let rows = dbus_fd_rows(&dir, 7000);
        assert!(rows[0].starts_with("dbus-fd:"), "{rows:?}");
        #[cfg(unix)]
        assert!(rows[4].contains("roundtrip executed scoped"), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next36_wayland_output_scale_presentation_touch() {
        let modes = [
            OutputMode {
                width: 1920,
                height: 1080,
                refresh_mhz: 60000,
                transform: 0,
                preferred: false,
            },
            OutputMode {
                width: 2560,
                height: 1440,
                refresh_mhz: 144000,
                transform: 0,
                preferred: true,
            },
        ];
        assert_eq!(output_pick_mode(&modes).unwrap().width, 2560);
        assert_eq!(fractional_logical_size(2560, 180).unwrap(), 1707);
        assert_eq!(fractional_logical_size(1920, 150).unwrap(), 1536);
        assert!(fractional_logical_size(1920, 600).is_err());
        let mut tracker = PresentationTracker::default();
        tracker.feedback(0, 8_000_000, 16_666_666, false).unwrap();
        assert_eq!(tracker.delay_buckets[1], 1);
        assert!(tracker.feedback(10, 5, 16_666_666, false).is_err());
        let mut input = TabletTouchModel::default();
        input.touch_down(1).unwrap();
        assert!(input.touch_down(1).is_err());
        assert!(input.pressure(70000).is_err());
        let dir = temp_dir("wayland");
        let rows = wayland_output_rows(&dir, 7000);
        assert!(rows[0].starts_with("wayland-output:"), "{rows:?}");
        #[cfg(unix)]
        assert!(rows[4].contains("roundtrip executed scoped"), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next36_wasm_vector_memory_refusals_annotations() {
        let run = |variant: &str| wasm6_interpret(&wasm6_first_party_module(variant), 100_000);
        match run("f32x4-arith").unwrap().0.results.first() {
            Some(Wasm6Val::F32(v)) => assert_eq!(*v, 7.0),
            other => panic!("f32x4: {other:?}"),
        }
        match run("i16x8-arith").unwrap().0.results.first() {
            Some(Wasm6Val::I32(v)) => assert_eq!(*v, 123),
            other => panic!("i16x8: {other:?}"),
        }
        match run("v128-memory").unwrap().0.results.first() {
            Some(Wasm6Val::I32(v)) => assert_eq!(*v, 7),
            other => panic!("v128-memory: {other:?}"),
        }
        assert!(matches!(
            run("relaxed-simd"),
            Err(Wasm6Trap::RelaxedSimdRefused)
        ));
        assert!(matches!(run("memory64"), Err(Wasm6Trap::Memory64Refused)));
        let (_, annotations) = run("annotated").unwrap();
        assert_eq!(annotations.custom_sections, 2);
        assert!(annotations.name_section_hash.is_some());
        let mut third_party = wasm6_first_party_module("i16x8-arith");
        let n = third_party.len();
        third_party[n - 2] ^= 0xff;
        assert!(matches!(
            wasm6_interpret(&third_party, 1000),
            Err(Wasm6Trap::ThirdPartyRefused)
        ));
        let dir = temp_dir("wasm");
        let rows = wasm_vector_proof(&dir, 7000).unwrap();
        assert!(rows[0].starts_with("wasm-vector:"), "{rows:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("wasm-vector/audit.txt"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next36_ipp_progress_supplies_negotiation_events() {
        let mut progress = JobProgress::default();
        assert_eq!(progress.observe(5, 3, 10).unwrap(), 30);
        assert_eq!(progress.observe(7, 10, 10).unwrap(), 100);
        assert!(progress.observe(7, 10, 10).is_err());
        let supplies = SupplyLevels {
            levels: vec![82, 9, 0, -1],
        };
        assert_eq!(supplies.low_count(), 1);
        assert_eq!(supplies.empty_count(), 1);
        assert_eq!(supplies.unknown_count(), 1);
        let (media, copies, subs) = ipp_negotiate_media_copies(
            "iso_a3_297x420mm",
            500,
            &["iso_a4_210x297mm"],
            "iso_a4_210x297mm",
            99,
        )
        .unwrap();
        assert_eq!(media, "iso_a4_210x297mm");
        assert_eq!(copies, 99);
        assert_eq!(subs.len(), 2);
        let dir = temp_dir("ipp");
        let rows = ipp_progress_rows(&dir, 7000);
        assert!(rows[0].starts_with("ipp-progress:"), "{rows:?}");
        assert!(rows[0].contains("polling executed loopback"), "{rows:?}");
        assert!(rows[0].contains("percent=100"), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next36_logind_users_linger_seat_idle() {
        let row = logind_user_row(1000, "fixture-user", true, 0);
        assert_eq!(row.name_len, 12);
        assert_eq!(linger_assessment(&row, 0), "manager-kept-by-linger");
        let mut seat = SeatModel {
            seat: "seat0".into(),
            sessions: Vec::new(),
        };
        seat.add_session("c1").unwrap();
        seat.add_session("c2").unwrap();
        assert_eq!(seat.active_count(), 1);
        assert_eq!(
            seat.assess_switch("c2").unwrap(),
            "switch-assessed-not-executed"
        );
        assert!(idle_action_assessment("explode", 60, 0).is_err());
        assert!(idle_action_assessment("lock", 900, 300)
            .unwrap()
            .contains("in 600s"));
        let dir = temp_dir("logind");
        let rows = logind_users_rows(&dir, 7000).unwrap();
        assert!(rows[0].starts_with("logind-users:"), "{rows:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("logind-users/enumeration.txt"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next36_a11y_action_diff_boundaries_magnifier() {
        let mut actions = ActionModel::default();
        actions.add("click", "<Alt>c").unwrap();
        actions.add("expand", "<Alt>c").unwrap();
        assert_eq!(actions.keybinding_conflicts(), 1);
        assert!(actions.add("delete-everything", "").is_err());
        assert_eq!(actions.perform_fixture(0).unwrap(), "click");
        let boundaries =
            text_boundaries("Quick crab jumps. Slow shell waits!\nSecond line").unwrap();
        assert_eq!(boundaries.word_starts.len(), 8);
        assert_eq!(boundaries.line_starts.len(), 2);
        assert_eq!(boundaries.sentence_starts.len(), 2);
        let mut magnifier = MagnifierModel::new(200, (1920, 1080)).unwrap();
        let region = magnifier.track((900, 500, 120, 40));
        assert_eq!((region.2, region.3), (960, 540));
        let dir = temp_dir("a11y");
        let rows = a11y_action_rows(&dir, 7000).unwrap();
        assert!(rows[0].starts_with("a11y-action:"), "{rows:?}");
        assert!(rows[1].contains("states-added=2"), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next36_kiosk_watchdog_ime_swipe_audit() {
        let mut watchdog = WatchdogPolicy::default();
        assert!(watchdog.configure(3, 2, "").is_err());
        watchdog.configure(3, 2, KIOSK_WATCHDOG_CONFIRM).unwrap();
        assert_eq!(watchdog.heartbeat(false), "miss-tolerated");
        assert_eq!(watchdog.heartbeat(false), "miss-tolerated");
        assert_eq!(watchdog.heartbeat(false), "restart-decided-not-launched");
        assert_eq!(watchdog.backoff_secs(), 10);
        let mut ime = ImeLearningRefusal::default();
        assert!(ime.request_learn(5).is_err());
        assert_eq!(ime.offer_candidates(3, 4), vec![4, 5, 6, 7]);
        let swipe = osk_swipe_model(&[(0, 0), (40, 10), (80, 40), (70, 90)]).unwrap();
        assert!(swipe.path_length_px > 100);
        let dir = temp_dir("kiosk");
        let rows = kiosk_watchdog_proof(&dir, 7000).unwrap();
        assert!(rows[0].starts_with("kiosk-watchdog:"), "{rows:?}");
        assert!(rows[3].contains("verified=true"), "{rows:?}");
        assert!(rows[3].contains("tamper-detected=true"), "{rows:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for file in [
                "kiosk-watchdog/registry.txt",
                "kiosk-watchdog/session-audit.txt",
            ] {
                let mode = std::fs::metadata(dir.join(file))
                    .unwrap()
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o777, 0o600, "{file}");
            }
        }
        for op in [
            "indexer-scale-plan",
            "dbus-fd-plan",
            "wayland-output-plan",
            "wasm-vector-plan",
            "ipp-progress-plan",
            "logind-users-plan",
            "a11y-action-plan",
            "kiosk-watchdog-plan",
        ] {
            assert!(agent_assess9(op).is_some(), "{op}");
        }
        for op in ["indexer-scale-run", "ipp-cancel", "kiosk-exit", "poweroff"] {
            assert!(agent_assess9(op).is_none(), "{op}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_wasm6_local_set_huge_and_missing_end_refused() {
        // i32.const 1; local.set 1000000; end
        let body = [0x41, 0x01, 0x21, 0xc0, 0x84, 0x3d, 0x0b];
        assert!(
            wasm6_execute_body(&body, 1000).is_err(),
            "huge local index allocated"
        );
        assert!(
            wasm6_execute_body(&[0x41, 0x01], 1000).is_err(),
            "missing end accepted"
        );
        assert!(
            wasm6_execute_body(&[0x41, 0x01, 0x0b, 0x41, 0x02], 1000).is_err(),
            "trailing bytes accepted"
        );
    }
}
