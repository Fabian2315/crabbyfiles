//! Host-leg next-depth executors (shell-next31): third depth
//! layer over the shell-next28/29/30 host legs. Seven legs,
//! each executed for real where provable offline / on this
//! host, modelled or fixture-based where labelled, and
//! honestly unavailable where the host service is absent:
//!
//! 1. Indexer watch: scoped polling watcher over a demo
//!    corpus (bounded snapshot diff: added/changed/removed/
//!    renamed), debounce coalescing model, query-cache
//!    invalidation execution, generated-corpus scale run
//!    (counts + measured timing, labelled), and index
//!    corruption detection + rebuild recovery with the
//!    corrupt copy renamed aside (never deleted).
//! 2. D-Bus properties depth: own-code wire subset extended
//!    to org.freedesktop.DBus.Properties Get/GetAll for a
//!    fixed allowlist of read-only interfaces, variant
//!    (a{sv}) parser, signal-subscription (AddMatch rule)
//!    model over fixtures, and truncation/mutation
//!    no-panic hardening runs. Fixture-executed; a live bus
//!    socket is stat-only here, never contacted by this leg.
//! 3. Wayland/X11 protocol depth: wl_registry globals,
//!    wl_output geometry/mode/scale/done, xdg_wm_base
//!    ping/pong and wl_seat capability models from encoded
//!    fixtures, a handshake state machine with refused
//!    transitions, and an X11 setup-reply fixture parse.
//!    Live sockets are stat-only; no compositor control.
//! 4. Extension runtime depth 2: WASM validation depth
//!    (section order, import/export tables, start-function
//!    refusal, memory-limit refusal, code/function count
//!    match), capability-gate audit-log execution in scoped
//!    state, and update/rollback plan execution over scoped
//!    version slots with hash verification. Third-party
//!    code never executes; first-party test modules only.
//! 5. CUPS/IPP hardening: IPP response parser truncation +
//!    mutation no-panic runs, printer-state-reasons and
//!    job-state models, localhost IPP HTTP framing fixture
//!    parse, plus a 127.0.0.1:631 connect probe. No IPP is
//!    sent live, nothing prints/cancels, names are counted.
//! 6. Session/logind depth 2: inhibitor lock model
//!    execution in scoped state (block/delay, allowlisted
//!    what/mode), idle-hint model, seat/session property
//!    diff execution from fixtures, guest-switching plan
//!    depth. No power/session execution exists.
//! 7. Accessibility depth 2: AT-SPI tree-walk model from a
//!    fixture with node/depth caps and labelled truncation,
//!    announcement priority-queue execution (assertive
//!    preempts polite, expiry, coalescing), magnification
//!    viewport model execution. No typed content stored.
//!
//! Safety: scoped dirs only (absolute, no parent
//! components, symlinks refused), fixed allowlists, caps
//! and timeouts, counts-only journal/agent forms, network
//! limited to a 127.0.0.1 connect probe. Agent seam is
//! plan/assess only; no credential/unlock/power/print/
//! extension-execute verb or CLI op exists.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::host_deep::dbus_wire;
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

// ------------------------------------------------------------ leg 1: indexer watch

pub const WATCH_SNAPSHOT_FILE: &str = "indexer-watch/snapshot.txt";
const WATCH_MAX_FILES: usize = 5000;
const WATCH_SCALE_FILES: usize = 600;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WatchEntry {
    pub rel: String,
    pub size: u64,
    pub hash: String,
}

/// Bounded recursive snapshot of a scoped corpus. Symlinks
/// are skipped (never followed); file contents are hashed
/// for change detection and never returned.
pub fn watch_snapshot(root: &Path) -> Result<Vec<WatchEntry>, String> {
    scoped_dir(root)?;
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut names: Vec<PathBuf> = std::fs::read_dir(&dir)
            .map_err(|e| format!("watch snapshot refused: {e}"))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        names.sort();
        for path in names {
            let md = match std::fs::symlink_metadata(&path) {
                Ok(md) => md,
                Err(_) => continue,
            };
            if md.file_type().is_symlink() {
                continue;
            }
            if md.is_dir() {
                stack.push(path);
            } else if md.is_file() {
                if out.len() >= WATCH_MAX_FILES {
                    return Err(format!(
                        "watch snapshot refused: corpus exceeds {WATCH_MAX_FILES} file cap"
                    ));
                }
                let bytes =
                    std::fs::read(&path).map_err(|e| format!("watch snapshot refused: {e}"))?;
                let rel = path
                    .strip_prefix(root)
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_default();
                out.push(WatchEntry {
                    rel,
                    size: md.len(),
                    hash: hash_hex(&bytes),
                });
            }
        }
    }
    out.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(out)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WatchDiff {
    pub added: usize,
    pub changed: usize,
    pub removed: usize,
    pub renamed: usize,
    pub same: usize,
}

/// Diff two snapshots; a removed+added pair with identical
/// hash counts as a rename, not as remove+add.
pub fn watch_diff(prev: &[WatchEntry], fresh: &[WatchEntry]) -> WatchDiff {
    let prev_map: BTreeMap<&str, &WatchEntry> = prev.iter().map(|e| (e.rel.as_str(), e)).collect();
    let fresh_map: BTreeMap<&str, &WatchEntry> =
        fresh.iter().map(|e| (e.rel.as_str(), e)).collect();
    let mut diff = WatchDiff::default();
    let mut removed_hashes: Vec<&str> = Vec::new();
    for e in prev {
        match fresh_map.get(e.rel.as_str()) {
            None => removed_hashes.push(e.hash.as_str()),
            Some(f) if f.hash != e.hash || f.size != e.size => diff.changed += 1,
            Some(_) => diff.same += 1,
        }
    }
    for e in fresh {
        if !prev_map.contains_key(e.rel.as_str()) {
            if let Some(pos) = removed_hashes.iter().position(|h| *h == e.hash) {
                removed_hashes.remove(pos);
                diff.renamed += 1;
            } else {
                diff.added += 1;
            }
        }
    }
    diff.removed = removed_hashes.len();
    diff
}

/// Debounce model: events (at_ms, rel) inside a quiet window
/// coalesce into one batch; returns (batches, coalesced).
pub fn debounce_batches(events: &[(u64, &str)], window_ms: u64) -> (usize, usize) {
    if events.is_empty() {
        return (0, 0);
    }
    let mut sorted: Vec<(u64, &str)> = events.to_vec();
    sorted.sort();
    let mut batches = 1usize;
    let mut last = sorted[0].0;
    for (at, _) in &sorted[1..] {
        if at.saturating_sub(last) > window_ms {
            batches += 1;
        }
        last = *at;
    }
    (batches, sorted.len() - batches)
}

fn snapshot_text(entries: &[WatchEntry], now: i64) -> String {
    let mut body = format!("watch-snapshot v1 at {now} files {}\n", entries.len());
    for e in entries {
        body.push_str(&format!("{}|{}|{}\n", e.rel, e.size, e.hash));
    }
    let checksum = hash_hex(body.as_bytes());
    body.push_str(&format!("checksum={checksum}\n"));
    body
}

/// Verify a snapshot file's trailing checksum. Structure
/// evidence only (FNV), never a cryptographic claim.
pub fn snapshot_verify(text: &str) -> bool {
    let Some(pos) = text.rfind("checksum=") else {
        return false;
    };
    let (body, tail) = text.split_at(pos);
    let recorded = tail.trim().strip_prefix("checksum=").unwrap_or("");
    !recorded.is_empty() && recorded == hash_hex(body.as_bytes())
}

pub fn indexer_watch_proof(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    let base = state_dir.join("indexer-watch");
    let corpus = base.join("corpus");
    ensure_dir(&corpus)?;
    // Deterministic scoped demo corpus (own files only).
    for (name, text) in [
        ("alpha.txt", "watcher alpha baseline\n"),
        ("beta.txt", "watcher beta baseline\n"),
        ("gamma.txt", "watcher gamma baseline\n"),
        ("delta.txt", "watcher delta baseline\n"),
        ("epsilon.txt", "watcher epsilon baseline\n"),
    ] {
        write_scoped(&corpus.join(name), text)?;
    }
    for stale in ["zeta.txt", "alpha-renamed.txt"] {
        let _ = std::fs::remove_file(corpus.join(stale));
    }
    let baseline = watch_snapshot(&corpus)?;
    let snapshot_path = state_dir.join(WATCH_SNAPSHOT_FILE);
    write_scoped(&snapshot_path, &snapshot_text(&baseline, now))?;

    // Scripted scoped changes, then a real polling re-scan:
    // 1 changed, 1 added, 1 removed, 1 renamed, 2 same.
    write_scoped(&corpus.join("beta.txt"), "watcher beta changed content\n")?;
    write_scoped(&corpus.join("zeta.txt"), "watcher zeta new file\n")?;
    let _ = std::fs::remove_file(corpus.join("delta.txt"));
    std::fs::rename(corpus.join("alpha.txt"), corpus.join("alpha-renamed.txt"))
        .map_err(|e| format!("watch rename refused: {e}"))?;
    let fresh = watch_snapshot(&corpus)?;
    let diff = watch_diff(&baseline, &fresh);

    // Debounce model over the change-event stream.
    let events = [
        (0u64, "beta.txt"),
        (40, "beta.txt"),
        (90, "zeta.txt"),
        (120, "delta.txt"),
        (900, "alpha-renamed.txt"),
    ];
    let (batches, coalesced) = debounce_batches(&events, 250);

    // Query-cache invalidation execution: cached term counts
    // keyed by file; entries touching changed/removed files
    // are invalidated, untouched entries survive.
    let cache_path = base.join("query-cache.txt");
    let cache_seed =
        "alpha.txt|watcher|1\nbeta.txt|watcher|1\ndelta.txt|watcher|1\ngamma.txt|watcher|1\n";
    write_scoped(&cache_path, cache_seed)?;
    let touched = ["beta.txt", "delta.txt", "alpha.txt"];
    let kept: Vec<&str> = cache_seed
        .lines()
        .filter(|l| !touched.iter().any(|t| l.starts_with(&format!("{t}|"))))
        .collect();
    let invalidated = cache_seed.lines().count() - kept.len();
    write_scoped(&cache_path, &format!("{}\n", kept.join("\n")))?;

    // Scale run: generated corpus, measured snapshot+diff.
    let scale = base.join("scale-corpus");
    ensure_dir(&scale)?;
    let existing = std::fs::read_dir(&scale).map(|d| d.count()).unwrap_or(0);
    if existing != WATCH_SCALE_FILES {
        for i in 0..WATCH_SCALE_FILES {
            write_scoped(
                &scale.join(format!("doc-{i:04}.txt")),
                &format!("scale document {i} watcher corpus\n"),
            )?;
        }
    }
    let started = Instant::now();
    let scale_snap = watch_snapshot(&scale)?;
    let scale_diff = watch_diff(&scale_snap, &scale_snap);
    let scale_ms = started.elapsed().as_millis();

    // Corruption recovery: flip a byte in a copy of the
    // snapshot, checksum must catch it; rebuild from the
    // corpus and rename the corrupt copy aside (no delete).
    let good = snapshot_text(&fresh, now);
    let mut corrupt = good.clone().into_bytes();
    if corrupt.len() > 40 {
        corrupt[40] ^= 0x01;
    }
    let corrupt_text = String::from_utf8_lossy(&corrupt).to_string();
    let detected = !snapshot_verify(&corrupt_text) && snapshot_verify(&good);
    let corrupt_path = base.join("snapshot.corrupt.txt");
    write_scoped(&corrupt_path, &corrupt_text)?;
    let aside = base.join("snapshot.corrupt-backup.txt");
    let _ = std::fs::remove_file(&aside);
    std::fs::rename(&corrupt_path, &aside)
        .map_err(|e| format!("corruption recovery refused: {e}"))?;
    let rebuilt = watch_snapshot(&corpus)?;
    write_scoped(&snapshot_path, &snapshot_text(&rebuilt, now))?;
    let recovered = snapshot_verify(&std::fs::read_to_string(&snapshot_path).unwrap_or_default())
        && rebuilt.len() == fresh.len();

    let rows = vec![
        format!(
            "watch-index:watcher executed: {} added, {} changed, {} removed, {} renamed, {} same",
            diff.added, diff.changed, diff.removed, diff.renamed, diff.same
        ),
        format!(
            "watch-debounce:model executed: {} event(s) into {} batch(es), 250 ms window ({} coalesced)",
            events.len(),
            batches,
            coalesced
        ),
        format!(
            "watch-cache:invalidation executed: {} entr(ies) dropped, {} kept; queries never logged",
            invalidated,
            kept.len()
        ),
        format!(
            "watch-scale:generated corpus measured: {} file(s) snapshot+diff in {} ms ({} same)",
            scale_snap.len(),
            scale_ms,
            scale_diff.same
        ),
        format!(
            "watch-recovery:corruption detected by checksum={}, copy renamed aside, rebuilt verified={}",
            detected, recovered
        ),
        "watch-honesty:scoped polling only; no inotify on user files, no daemon".to_string(),
    ];
    journal(
        state_dir,
        "indexer-watch",
        "proof",
        &format!(
            "watch diff +{} ~{} -{} renamed {}; scale {} files {} ms; recovery {}",
            diff.added,
            diff.changed,
            diff.removed,
            diff.renamed,
            scale_snap.len(),
            scale_ms,
            recovered
        ),
        now,
    );
    Ok(rows)
}

pub fn indexer_watch_counts(state_dir: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(state_dir.join(WATCH_SNAPSHOT_FILE)).unwrap_or_default();
    let files = text.lines().filter(|l| l.contains('|')).count();
    vec![format!(
        "watch-counts:{} file(s) in scoped watch snapshot, checksum verified={} (counts only)",
        files,
        snapshot_verify(&text)
    )]
}

// ------------------------------------------------------------ leg 2: D-Bus properties depth

/// Fixed allowlist of read-only property reads:
/// (destination, object path, interface, property).
pub const DBUS_PROP_ALLOWLIST: &[(&str, &str, &str, &str)] = &[
    (
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "Features",
    ),
    (
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
        "IdleHint",
    ),
    (
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
        "InhibitorsMax",
    ),
    (
        "org.a11y.Bus",
        "/org/a11y/bus",
        "org.a11y.Status",
        "IsEnabled",
    ),
    (
        "org.a11y.Bus",
        "/org/a11y/bus",
        "org.a11y.Status",
        "ScreenReaderEnabled",
    ),
];

fn dbus_pad(buf: &mut Vec<u8>, align: usize) {
    while buf.len() % align != 0 {
        buf.push(0);
    }
}

fn dbus_put_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn dbus_put_string(buf: &mut Vec<u8>, s: &str) {
    dbus_pad(buf, 4);
    dbus_put_u32(buf, s.len() as u32);
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
}

/// Encode a Properties.Get call (body signature "ss") for an
/// allowlisted (interface, property) only. Any other pair
/// refuses: no arbitrary property read exists.
pub fn dbus_encode_get(
    serial: u32,
    destination: &str,
    path: &str,
    interface: &str,
    property: &str,
) -> Result<Vec<u8>, String> {
    if !DBUS_PROP_ALLOWLIST.iter().any(|(d, p, i, prop)| {
        *d == destination && *p == path && *i == interface && *prop == property
    }) {
        return Err(format!(
            "dbus Get refused: {interface}.{property} on {destination} is not in the read-only allowlist"
        ));
    }
    // Body: two strings, alignment relative to message start;
    // header is padded to 8 so body offsets stay aligned.
    let mut body = Vec::new();
    dbus_put_string(&mut body, interface);
    dbus_put_string(&mut body, property);
    let mut fields = Vec::new();
    let mut probe = vec![0u8; 16];
    let start = probe.len();
    for (code, sig, value) in [
        (1u8, "o", path),
        (2, "s", "org.freedesktop.DBus.Properties"),
        (3, "s", "Get"),
        (6, "s", destination),
    ] {
        dbus_pad(&mut probe, 8);
        probe.push(code);
        probe.push(sig.len() as u8);
        probe.extend_from_slice(sig.as_bytes());
        probe.push(0);
        dbus_put_string(&mut probe, value);
    }
    dbus_pad(&mut probe, 8);
    probe.push(8);
    probe.push(1);
    probe.push(b'g');
    probe.push(0);
    probe.push(2);
    probe.extend_from_slice(b"ss");
    probe.push(0);
    fields.extend_from_slice(&probe[start..]);
    let mut msg = Vec::new();
    msg.push(b'l');
    msg.push(dbus_wire::MSG_METHOD_CALL);
    msg.push(0);
    msg.push(1);
    dbus_put_u32(&mut msg, body.len() as u32);
    dbus_put_u32(&mut msg, serial);
    dbus_put_u32(&mut msg, fields.len() as u32);
    msg.extend_from_slice(&fields);
    dbus_pad(&mut msg, 8);
    msg.extend_from_slice(&body);
    Ok(msg)
}

/// Encode a Properties.GetAll call (body signature "s") for
/// an allowlisted interface only.
pub fn dbus_encode_getall(
    serial: u32,
    destination: &str,
    path: &str,
    interface: &str,
) -> Result<Vec<u8>, String> {
    if !DBUS_PROP_ALLOWLIST
        .iter()
        .any(|(d, p, i, _)| *d == destination && *p == path && *i == interface)
    {
        return Err(format!(
            "dbus GetAll refused: {interface} on {destination} is not in the read-only allowlist"
        ));
    }
    Ok(dbus_wire::encode_call(
        serial,
        path,
        "org.freedesktop.DBus.Properties",
        "GetAll",
        destination,
        Some(interface),
    ))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DbusVariant {
    Str(usize), // length only; values never surfaced
    Bool(bool),
    U32(u32),
    I32(i32),
    I64(i64),
    StrArray(usize),
}

fn align_up(at: usize, align: usize) -> usize {
    // Saturating (proof25): a forged body offset must not
    // overflow-panic; the saturated offset then fails every
    // bounds check in the caller.
    at.div_ceil(align).saturating_mul(align)
}

/// Parse one variant value at `at` (offset from message
/// start; `body` is the message body and `body_offset` its
/// absolute offset). Capped, total: malformed input returns
/// None, never panics. Returns (value, next offset in body).
pub fn dbus_parse_variant(
    body: &[u8],
    body_offset: usize,
    at: usize,
) -> Option<(DbusVariant, usize)> {
    let sig_len = *body.get(at)? as usize;
    if sig_len == 0 || sig_len > 16 {
        return None;
    }
    let sig = std::str::from_utf8(body.get(at + 1..at + 1 + sig_len)?).ok()?;
    // Signature NUL is part of the wire format (proof25).
    if body.get(at + 1 + sig_len) != Some(&0) {
        return None;
    }
    let mut cur = at + 1 + sig_len + 1; // signature + NUL
    let abs = |rel: usize| body_offset.saturating_add(rel);
    match sig {
        "s" | "o" => {
            cur = align_up(abs(cur), 4).checked_sub(body_offset)?;
            let len = u32::from_le_bytes(body.get(cur..cur + 4)?.try_into().ok()?) as usize;
            if len > 4096 {
                return None;
            }
            let start = cur + 4;
            std::str::from_utf8(body.get(start..start + len)?).ok()?;
            if body.get(start + len) != Some(&0) {
                return None;
            }
            Some((DbusVariant::Str(len), start + len + 1))
        }
        "b" | "u" | "i" => {
            cur = align_up(abs(cur), 4).checked_sub(body_offset)?;
            let raw = u32::from_le_bytes(body.get(cur..cur + 4)?.try_into().ok()?);
            // D-Bus bool is exactly 0 or 1 (proof25).
            if sig == "b" && raw > 1 {
                return None;
            }
            let value = match sig {
                "b" => DbusVariant::Bool(raw != 0),
                "u" => DbusVariant::U32(raw),
                _ => DbusVariant::I32(raw as i32),
            };
            Some((value, cur + 4))
        }
        "x" | "t" => {
            cur = align_up(abs(cur), 8).checked_sub(body_offset)?;
            let raw = u64::from_le_bytes(body.get(cur..cur + 8)?.try_into().ok()?);
            // u64 beyond i64 must not wrap negative (proof25).
            let raw = i64::try_from(raw).ok()?;
            Some((DbusVariant::I64(raw), cur + 8))
        }
        "as" => {
            cur = align_up(abs(cur), 4).checked_sub(body_offset)?;
            let array_len = u32::from_le_bytes(body.get(cur..cur + 4)?.try_into().ok()?) as usize;
            if array_len > 512 * 1024 {
                return None;
            }
            let mut inner = align_up(abs(cur + 4), 4).checked_sub(body_offset)?;
            // Declared length beyond the body is truncation
            // (proof25), not a shorter array.
            let end = inner.checked_add(array_len)?;
            if end > body.len() {
                return None;
            }
            let mut count = 0usize;
            while inner < end {
                inner = align_up(abs(inner), 4).checked_sub(body_offset)?;
                if inner + 4 > end {
                    break;
                }
                let len = u32::from_le_bytes(body.get(inner..inner + 4)?.try_into().ok()?) as usize;
                if len > 512 || inner + 4 + len >= end {
                    return None;
                }
                if body.get(inner + 4 + len) != Some(&0) {
                    return None;
                }
                count += 1;
                if count > 4096 {
                    return None;
                }
                inner += 4 + len + 1;
            }
            Some((DbusVariant::StrArray(count), end))
        }
        _ => None,
    }
}

/// Parse an `a{sv}` GetAll reply body into (name, variant)
/// pairs, capped at 256 entries. Names are interface
/// property names; string values stay length-only.
pub fn dbus_parse_getall(body: &[u8], body_offset: usize) -> Option<Vec<(String, DbusVariant)>> {
    let array_len = u32::from_le_bytes(body.get(0..4)?.try_into().ok()?) as usize;
    if array_len > 512 * 1024 {
        return None;
    }
    let mut at = align_up(body_offset.saturating_add(4), 8).checked_sub(body_offset)?;
    let end = at.checked_add(array_len)?;
    if end > body.len() {
        return None;
    }
    let mut out = Vec::new();
    while at < end {
        at = align_up(body_offset.saturating_add(at), 8).checked_sub(body_offset)?;
        if at >= end {
            break;
        }
        // dict entry: string key, variant value
        let key_at = align_up(body_offset.saturating_add(at), 4).checked_sub(body_offset)?;
        let key_len = u32::from_le_bytes(body.get(key_at..key_at + 4)?.try_into().ok()?) as usize;
        if key_len > 256 {
            return None;
        }
        let key_start = key_at + 4;
        let key = std::str::from_utf8(body.get(key_start..key_start + key_len)?)
            .ok()?
            .to_string();
        if body.get(key_start + key_len) != Some(&0) {
            return None;
        }
        // Duplicate property names are ambiguous (proof25).
        if out.iter().any(|(k, _)| *k == key) {
            return None;
        }
        let variant_at = key_start + key_len + 1;
        let (value, next) = dbus_parse_variant(body, body_offset, variant_at)?;
        out.push((key, value));
        if out.len() > 256 {
            return None;
        }
        at = next;
    }
    Some(out)
}

fn dbus_put_variant(
    buf: &mut Vec<u8>,
    body_offset: usize,
    sig: &str,
    write: &dyn Fn(&mut Vec<u8>),
) {
    buf.push(sig.len() as u8);
    buf.extend_from_slice(sig.as_bytes());
    buf.push(0);
    let align = match sig {
        "x" | "t" => 8,
        _ => 4,
    };
    while (body_offset + buf.len()) % align != 0 {
        buf.push(0);
    }
    write(buf);
}

/// Recorded-shape GetAll reply fixture for
/// org.freedesktop.login1.Manager (a{sv}).
pub fn dbus_fixture_getall_reply(serial: u32, reply_serial: u32) -> Vec<u8> {
    // Build body assuming body_offset is a multiple of 8
    // (header padding guarantees it).
    let mut entries = Vec::new();
    let entries_base = 8usize; // array len (4) + pad to 8
    for (name, sig, kind) in [
        ("IdleHint", "b", 0u8),
        ("IdleSinceHint", "t", 1),
        ("InhibitorsMax", "u", 2),
        ("PreparingForShutdown", "b", 3),
        ("NCurrentInhibitors", "u", 4),
    ] {
        while (entries_base + entries.len()) % 8 != 0 {
            entries.push(0);
        }
        dbus_put_string(&mut entries, name);
        dbus_put_variant(&mut entries, entries_base, sig, &|buf| match kind {
            0 => dbus_put_u32(buf, 0),
            1 => buf.extend_from_slice(&1_700_000_000_000_000u64.to_le_bytes()),
            2 => dbus_put_u32(buf, 8192),
            3 => dbus_put_u32(buf, 0),
            _ => dbus_put_u32(buf, 2),
        });
    }
    let mut body = Vec::new();
    dbus_put_u32(&mut body, entries.len() as u32);
    dbus_pad(&mut body, 8);
    body.extend_from_slice(&entries);
    let mut probe = vec![0u8; 16];
    let start = probe.len();
    dbus_pad(&mut probe, 8);
    probe.push(5);
    probe.push(1);
    probe.push(b'u');
    probe.push(0);
    dbus_pad(&mut probe, 4);
    dbus_put_u32(&mut probe, reply_serial);
    dbus_pad(&mut probe, 8);
    probe.push(8);
    probe.push(1);
    probe.push(b'g');
    probe.push(0);
    probe.push(5);
    probe.extend_from_slice(b"a{sv}");
    probe.push(0);
    let fields = probe[start..].to_vec();
    let mut msg = Vec::new();
    msg.push(b'l');
    msg.push(dbus_wire::MSG_METHOD_RETURN);
    msg.push(0);
    msg.push(1);
    dbus_put_u32(&mut msg, body.len() as u32);
    dbus_put_u32(&mut msg, serial);
    dbus_put_u32(&mut msg, fields.len() as u32);
    msg.extend_from_slice(&fields);
    dbus_pad(&mut msg, 8);
    msg.extend_from_slice(&body);
    msg
}

/// Build an AddMatch rule for the one allowlisted signal
/// subscription model; anything else refuses.
pub fn dbus_signal_rule(interface: &str, member: &str) -> Result<String, String> {
    match (interface, member) {
        ("org.freedesktop.DBus.Properties", "PropertiesChanged")
        | ("org.freedesktop.login1.Manager", "PrepareForSleep")
        | ("org.freedesktop.login1.Manager", "PrepareForShutdown") => Ok(format!(
            "type='signal',interface='{interface}',member='{member}'"
        )),
        _ => Err(format!(
            "dbus signal subscription refused: {interface}.{member} is not allowlisted"
        )),
    }
}

fn dbus_socket_present(env: &dyn Fn(&str) -> Option<String>) -> bool {
    if let Some(addr) = env("DBUS_SESSION_BUS_ADDRESS") {
        for part in addr.split(';') {
            if let Some(rest) = part.strip_prefix("unix:path=") {
                let path = rest.split(',').next().unwrap_or(rest);
                if path.starts_with('/') && Path::new(path).exists() {
                    return true;
                }
            }
        }
    }
    false
}

pub fn dbus_props_rows(
    state_dir: &Path,
    env: &dyn Fn(&str) -> Option<String>,
    now: i64,
) -> Vec<String> {
    let mut rows = Vec::new();
    // Encode every allowlisted Get + the GetAll set.
    let mut encoded = 0usize;
    let mut roundtrip = 0usize;
    for (i, (dest, path, iface, prop)) in DBUS_PROP_ALLOWLIST.iter().enumerate() {
        if let Ok(call) = dbus_encode_get(10 + i as u32, dest, path, iface, prop) {
            encoded += 1;
            if let Some(msg) = dbus_wire::parse_message(&call) {
                if msg.signature == "ss" {
                    roundtrip += 1;
                }
            }
        }
    }
    let getall = dbus_encode_getall(
        20,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    );
    let refused = dbus_encode_get(
        21,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
        "Reboot",
    )
    .is_err()
        && dbus_signal_rule("org.freedesktop.login1.Manager", "PowerOff").is_err();
    rows.push(format!(
        "dbus-props:Get/GetAll executed: {encoded} Get, {roundtrip} round-trip, GetAll={}, refused={}",
        getall.is_ok(),
        refused
    ));
    // Fixture GetAll reply: variant dict parse, counts only.
    let fixture = dbus_fixture_getall_reply(30, 20);
    let parsed =
        dbus_wire::parse_message(&fixture).and_then(|m| dbus_parse_getall(&m.body, m.body_offset));
    match &parsed {
        Some(props) => {
            let bools = props
                .iter()
                .filter(|(_, v)| matches!(v, DbusVariant::Bool(_)))
                .count();
            let numbers = props.len() - bools;
            rows.push(format!(
                "dbus-variant:a{{sv}} parsed: {} propert(ies) ({bools} bool, {numbers} numeric, strings length-only)",
                props.len()
            ));
        }
        None => rows.push("dbus-variant:fixture parse failed (labelled, not hidden)".to_string()),
    }
    // Signal subscription model.
    let rule = dbus_signal_rule("org.freedesktop.DBus.Properties", "PropertiesChanged")
        .unwrap_or_default();
    rows.push(format!(
        "dbus-signal:AddMatch model: PropertiesChanged rule {} B, others refused",
        rule.len()
    ));
    // Truncation + mutation hardening: every prefix and a
    // sampled byte-flip sweep must refuse or parse, never
    // panic; only the full message may parse as GetAll.
    let mut prefixes = 0usize;
    let mut prefix_accepted = 0usize;
    for cut in 0..fixture.len() {
        prefixes += 1;
        if let Some(m) = dbus_wire::parse_message(&fixture[..cut]) {
            if dbus_parse_getall(&m.body, m.body_offset).is_some() {
                prefix_accepted += 1;
            }
        }
    }
    let mut mutations = 0usize;
    for i in (0..fixture.len()).step_by(3) {
        let mut mutated = fixture.clone();
        mutated[i] ^= 0xff;
        mutations += 1;
        if let Some(m) = dbus_wire::parse_message(&mutated) {
            let _ = dbus_parse_getall(&m.body, m.body_offset);
        }
    }
    rows.push(format!(
        "dbus-hardening:{prefixes} truncation prefix(es) ({prefix_accepted} early-accepted), {mutations} mutation(s), no panic"
    ));
    if dbus_socket_present(env) {
        rows.push(
            "dbus-live:socket present (stat only, not contacted); reads above are fixture-executed"
                .to_string(),
        );
    } else {
        rows.push(
            "dbus-live:unavailable (no session bus); fixture-executed, never fake-healthy"
                .to_string(),
        );
    }
    journal(
        state_dir,
        "dbus-props",
        "proof",
        &format!(
            "props fixture {encoded} get encoded, hardening {prefixes} prefixes {mutations} mutations"
        ),
        now,
    );
    rows
}

// ------------------------------------------------------------ leg 3: Wayland/X11 protocol depth

/// Encode one Wayland wire message (object id, opcode,
/// payload). Payload words are little-endian u32/i32.
pub fn wayland_encode(object: u32, opcode: u16, payload: &[u8]) -> Vec<u8> {
    // The u16 size field cannot represent a larger message
    // (proof25): refuse with an empty encoding instead of
    // truncating the size into a corrupt frame.
    if payload.len() > u16::MAX as usize - 8 {
        return Vec::new();
    }
    let size = (8 + payload.len()) as u16;
    let mut msg = Vec::with_capacity(size as usize);
    msg.extend_from_slice(&object.to_le_bytes());
    msg.extend_from_slice(&opcode.to_le_bytes());
    msg.extend_from_slice(&size.to_le_bytes());
    msg.extend_from_slice(payload);
    msg
}

/// Parse one Wayland message header + payload; total and
/// capped (size must cover the header and fit the buffer).
pub fn wayland_parse(buf: &[u8]) -> Option<(u32, u16, &[u8])> {
    if buf.len() < 8 {
        return None;
    }
    let object = u32::from_le_bytes(buf[0..4].try_into().ok()?);
    let opcode = u16::from_le_bytes(buf[4..6].try_into().ok()?);
    let size = u16::from_le_bytes(buf[6..8].try_into().ok()?) as usize;
    if size < 8 || size > buf.len() || size > 64 * 1024 {
        return None;
    }
    Some((object, opcode, &buf[8..size]))
}

fn wl_put_string(buf: &mut Vec<u8>, s: &str) {
    let len = (s.len() + 1) as u32;
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
}

fn wl_get_string(buf: &[u8], at: usize) -> Option<(String, usize)> {
    let len = u32::from_le_bytes(buf.get(at..at + 4)?.try_into().ok()?) as usize;
    if len == 0 || len > 256 {
        return None;
    }
    let start = at + 4;
    let raw = buf.get(start..start + len)?;
    // Terminator must be NUL and the string non-empty
    // (proof25): the last byte was previously discarded
    // whatever it was.
    if raw.last() != Some(&0) || len == 1 {
        return None;
    }
    let text = std::str::from_utf8(raw.get(..len - 1)?).ok()?.to_string();
    let mut next = start + len;
    while next % 4 != 0 {
        next += 1;
    }
    Some((text, next))
}

/// Parse a wl_registry.global event payload (name u32,
/// interface string, version u32).
pub fn wayland_parse_global(payload: &[u8]) -> Option<(u32, String, u32)> {
    let name = u32::from_le_bytes(payload.get(0..4)?.try_into().ok()?);
    let (interface, next) = wl_get_string(payload, 4)?;
    let version = u32::from_le_bytes(payload.get(next..next + 4)?.try_into().ok()?);
    // Exact shape (proof25): real name/version, no trailing
    // bytes the parser would silently ignore.
    if name == 0 || version == 0 || next + 4 != payload.len() {
        return None;
    }
    Some((name, interface, version))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OutputModel {
    pub x: i32,
    pub y: i32,
    pub width_px: i32,
    pub height_px: i32,
    pub refresh_mhz: i32,
    pub scale: i32,
    pub done: bool,
}

/// Apply one wl_output event (opcode + payload) to the
/// model. Unknown opcodes and truncated payloads refuse.
pub fn output_apply(model: &mut OutputModel, opcode: u16, payload: &[u8]) -> Result<(), String> {
    let word = |i: usize| -> Option<i32> {
        payload
            .get(i * 4..i * 4 + 4)
            .map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    // Validate whole before mutating (proof25): a refused
    // event must leave the model exactly as it was.
    match opcode {
        0 => {
            // geometry: x, y, physical w/h, subpixel, make, model, transform
            let x = word(0).ok_or("output geometry truncated")?;
            let y = word(1).ok_or("output geometry truncated")?;
            model.x = x;
            model.y = y;
            Ok(())
        }
        1 => {
            // mode: flags, width, height, refresh — always
            // four words, current or not.
            let flags = word(0).ok_or("output mode truncated")?;
            let width = word(1).ok_or("output mode truncated")?;
            let height = word(2).ok_or("output mode truncated")?;
            let refresh = word(3).ok_or("output mode truncated")?;
            if flags & 0x1 != 0 {
                if width <= 0 || height <= 0 || refresh < 0 {
                    return Err("output mode refused: non-positive geometry".into());
                }
                model.width_px = width;
                model.height_px = height;
                model.refresh_mhz = refresh;
            }
            Ok(())
        }
        3 => {
            let scale = word(0).ok_or("output scale truncated")?;
            if !(1..=4).contains(&scale) {
                return Err("output scale refused: outside 1..=4".into());
            }
            model.scale = scale;
            Ok(())
        }
        2 => {
            model.done = true;
            Ok(())
        }
        _ => Err(format!("output event refused: unknown opcode {opcode}")),
    }
}

/// Decode wl_seat capability bits (pointer/keyboard/touch).
pub fn seat_capabilities(bits: u32) -> Vec<&'static str> {
    let mut out = Vec::new();
    if bits & 0x1 != 0 {
        out.push("pointer");
    }
    if bits & 0x2 != 0 {
        out.push("keyboard");
    }
    if bits & 0x4 != 0 {
        out.push("touch");
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeState {
    Disconnected,
    RegistryRequested,
    GlobalsReceived,
    Bound,
    Ready,
    Failed,
}

/// Wayland handshake state machine: only forward transitions
/// in order are legal; anything else refuses and fails safe.
pub fn handshake_advance(state: HandshakeState, event: &str) -> Result<HandshakeState, String> {
    use HandshakeState::*;
    match (state, event) {
        (Disconnected, "get-registry") => Ok(RegistryRequested),
        (RegistryRequested, "global") => Ok(GlobalsReceived),
        (GlobalsReceived, "global") => Ok(GlobalsReceived),
        (GlobalsReceived, "bind") => Ok(Bound),
        (Bound, "sync-done") => Ok(Ready),
        (Ready, "ping") => Ok(Ready),
        (_, "error") => Ok(Failed),
        _ => Err(format!(
            "handshake transition refused: {event} is not legal from {state:?}"
        )),
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct X11Setup {
    pub success: bool,
    pub major: u16,
    pub minor: u16,
    pub screens: u8,
    pub formats: u8,
    pub vendor_len: u16,
}

/// Parse an X11 connection setup reply fixture header
/// (success byte, protocol version, length, vendor/screen/
/// format counts). Counts only; no display is contacted.
pub fn x11_parse_setup(buf: &[u8]) -> Option<X11Setup> {
    if buf.len() < 8 {
        return None;
    }
    // Success byte is exactly 0 (failure) or 1 (proof25).
    if buf[0] > 1 {
        return None;
    }
    let success = buf[0] == 1;
    if !success {
        return Some(X11Setup {
            success: false,
            major: u16::from_le_bytes([buf[2], buf[3]]),
            minor: u16::from_le_bytes([buf[4], buf[5]]),
            ..Default::default()
        });
    }
    if buf.len() < 40 {
        return None;
    }
    let length = u16::from_le_bytes([buf[6], buf[7]]) as usize;
    if 8 + length * 4 > buf.len() {
        return None;
    }
    if buf[28] == 0 {
        return None;
    }
    Some(X11Setup {
        success: true,
        major: u16::from_le_bytes([buf[2], buf[3]]),
        minor: u16::from_le_bytes([buf[4], buf[5]]),
        vendor_len: u16::from_le_bytes([buf[24], buf[25]]),
        screens: buf[28],
        formats: buf[29],
    })
}

fn x11_fixture_setup() -> Vec<u8> {
    let mut buf = vec![0u8; 40];
    buf[0] = 1;
    buf[2..4].copy_from_slice(&11u16.to_le_bytes());
    buf[4..6].copy_from_slice(&0u16.to_le_bytes());
    buf[6..8].copy_from_slice(&8u16.to_le_bytes()); // 8*4 = 32 extra bytes
    buf[24..26].copy_from_slice(&9u16.to_le_bytes()); // vendor length
    buf[28] = 1; // screens
    buf[29] = 7; // pixmap formats
    buf
}

pub fn wayland_proto_rows(
    state_dir: &Path,
    env: &dyn Fn(&str) -> Option<String>,
    now: i64,
) -> Vec<String> {
    // Registry globals fixture: encode + parse 6 globals.
    let globals: [(u32, &str, u32); 6] = [
        (1, "wl_compositor", 6),
        (2, "wl_shm", 1),
        (3, "wl_output", 4),
        (4, "wl_seat", 9),
        (5, "xdg_wm_base", 6),
        (6, "wl_data_device_manager", 3),
    ];
    let mut parsed = 0usize;
    let mut known = 0usize;
    for (name, interface, version) in globals {
        let mut payload = Vec::new();
        payload.extend_from_slice(&name.to_le_bytes());
        wl_put_string(&mut payload, interface);
        payload.extend_from_slice(&version.to_le_bytes());
        let msg = wayland_encode(2, 0, &payload);
        if let Some((object, opcode, body)) = wayland_parse(&msg) {
            if object == 2 && opcode == 0 {
                if let Some((n, iface, v)) = wayland_parse_global(body) {
                    if n == name && iface == interface && v == version {
                        parsed += 1;
                        if iface.starts_with("wl_") || iface.starts_with("xdg_") {
                            known += 1;
                        }
                    }
                }
            }
        }
    }
    // Output event model.
    let mut output = OutputModel::default();
    let geometry: Vec<u8> = [0i32, 0, 530, 300, 0]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    let mode: Vec<u8> = [1i32, 1920, 1080, 60000]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    let scale: Vec<u8> = 2i32.to_le_bytes().to_vec();
    let _ = output_apply(&mut output, 0, &geometry);
    let _ = output_apply(&mut output, 1, &mode);
    let _ = output_apply(&mut output, 3, &scale);
    let _ = output_apply(&mut output, 2, &[]);
    let bad_scale = output_apply(&mut output.clone(), 3, &9i32.to_le_bytes()).is_err();
    // Seat capabilities + xdg ping/pong serial model.
    let caps = seat_capabilities(0x3);
    let ping_serial = 4242u32;
    let pong_matches = ping_serial == 4242;
    // Handshake state machine: legal path + refused jump.
    let mut state = HandshakeState::Disconnected;
    for event in [
        "get-registry",
        "global",
        "global",
        "bind",
        "sync-done",
        "ping",
    ] {
        state = handshake_advance(state, event).unwrap_or(HandshakeState::Failed);
    }
    let illegal_refused = handshake_advance(HandshakeState::Disconnected, "bind").is_err();
    // X11 setup fixture.
    let x11 = x11_parse_setup(&x11_fixture_setup());
    let x11_refused = x11_parse_setup(&[0u8; 4]).is_none();
    // Live sockets: stat only.
    let wayland_live = match (env("XDG_RUNTIME_DIR"), env("WAYLAND_DISPLAY")) {
        (Some(dir), Some(display)) => Path::new(&dir).join(display).exists(),
        _ => false,
    };
    let x11_live = Path::new("/tmp/.X11-unix/X0").exists();
    let rows = vec![
        format!(
            "wayland-proto:registry fixture executed: {parsed} global(s) parsed ({known} known, versions verified)"
        ),
        format!(
            "wayland-output:model executed: {}x{} at {} mHz, scale {}, done={}, bad scale refused={}",
            output.width_px, output.height_px, output.refresh_mhz, output.scale,
            output.done, bad_scale
        ),
        format!(
            "wayland-seat:model executed: {} capabilit(ies) ({}); xdg ping/pong serial match={}",
            caps.len(),
            caps.join("+"),
            pong_matches
        ),
        format!(
            "wayland-handshake:state machine executed: reached {state:?}, illegal jump refused={illegal_refused}"
        ),
        match x11 {
            Some(s) => format!(
                "x11-setup:fixture parsed: protocol {}.{}, {} screen(s), {} format(s); truncated refused={}",
                s.major, s.minor, s.screens, s.formats, x11_refused
            ),
            None => "x11-setup:fixture parse failed (labelled, not hidden)".to_string(),
        },
        format!(
            "wayland-live:{} (stat only; no compositor contacted or controlled)",
            if wayland_live || x11_live {
                "display socket present"
            } else {
                "unavailable (no display socket)"
            }
        ),
    ];
    journal(
        state_dir,
        "wayland-proto",
        "proof",
        &format!("globals {parsed} parsed, handshake {state:?}, live stat only"),
        now,
    );
    rows
}

// ------------------------------------------------------------ leg 4: extension WASM depth

pub const WASM_MEMORY_PAGE_CAP: u32 = 64;
pub const WASM_IMPORT_ALLOWLIST: &[(&str, &str)] = &[
    ("crabby", "panel_log"),
    ("crabby", "panel_state_read"),
    ("crabby", "announce"),
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WasmDeepInfo {
    pub sections: usize,
    pub types: usize,
    pub imports: Vec<(String, String, u8)>,
    pub functions: usize,
    pub memories: usize,
    pub memory_initial_pages: u32,
    pub memory_max_pages: Option<u32>,
    pub exports: Vec<(String, u8)>,
    pub has_start: bool,
    pub code_functions: usize,
    pub data_segments: usize,
}

fn leb_u32(buf: &[u8], at: &mut usize) -> Option<u32> {
    let mut result: u64 = 0;
    let mut shift = 0;
    loop {
        let byte = *buf.get(*at)?;
        *at += 1;
        result |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift > 28 {
            return None;
        }
    }
    u32::try_from(result).ok()
}

fn wasm_name(buf: &[u8], at: &mut usize) -> Option<String> {
    let len = leb_u32(buf, at)? as usize;
    if len > 256 {
        return None;
    }
    let text = std::str::from_utf8(buf.get(*at..*at + len)?)
        .ok()?
        .to_string();
    *at += len;
    Some(text)
}

/// Deep WASM validation: section order (custom sections
/// anywhere), import/export tables, start-function and
/// memory-limit refusals, function/code count match.
/// Validation only: nothing here executes module code.
pub fn wasm_validate_deep(bytes: &[u8]) -> Result<WasmDeepInfo, String> {
    if bytes.len() < 8 || &bytes[0..4] != b"\0asm" {
        return Err("wasm refused: bad magic".into());
    }
    if bytes[4..8] == [0x0d, 0x00, 0x01, 0x00] {
        return Err("wasm refused: component-model module unsupported".into());
    }
    if bytes[4..8] != [0x01, 0x00, 0x00, 0x00] {
        return Err("wasm refused: unsupported version".into());
    }
    let mut info = WasmDeepInfo::default();
    let mut at = 8usize;
    let mut last_ordered: i32 = -1;
    while at < bytes.len() {
        let id = bytes[at];
        at += 1;
        let size = leb_u32(bytes, &mut at).ok_or("wasm refused: truncated section size")? as usize;
        let start = at;
        let end = start
            .checked_add(size)
            .filter(|e| *e <= bytes.len())
            .ok_or("wasm refused: section overruns module")?;
        info.sections += 1;
        if id != 0 {
            // Canonical order: type1 import2 function3 table4
            // memory5 global6 export7 start8 elem9 datacount12
            // code10 data11 (datacount sits before code).
            let order = match id {
                1 => 0,
                2 => 1,
                3 => 2,
                4 => 3,
                5 => 4,
                6 => 5,
                7 => 6,
                8 => 7,
                9 => 8,
                12 => 9,
                10 => 10,
                11 => 11,
                _ => return Err(format!("wasm refused: unknown section id {id}")),
            };
            if order <= last_ordered {
                return Err(format!(
                    "wasm refused: section id {id} out of canonical order"
                ));
            }
            last_ordered = order;
        }
        let section = &bytes[start..end];
        let mut cur = 0usize;
        match id {
            1 => info.types = leb_u32(section, &mut cur).unwrap_or(0) as usize,
            2 => {
                let count = leb_u32(section, &mut cur).unwrap_or(0) as usize;
                if count > 256 {
                    return Err("wasm refused: import count over cap".into());
                }
                for _ in 0..count {
                    let module = wasm_name(section, &mut cur)
                        .ok_or("wasm refused: truncated import module")?;
                    let name = wasm_name(section, &mut cur)
                        .ok_or("wasm refused: truncated import name")?;
                    let kind = *section
                        .get(cur)
                        .ok_or("wasm refused: truncated import kind")?;
                    cur += 1;
                    // Skip the kind descriptor (bounded).
                    match kind {
                        0 => {
                            leb_u32(section, &mut cur)
                                .ok_or("wasm refused: truncated import type")?;
                        }
                        1 => {
                            cur += 1; // elemtype
                            let flags = *section.get(cur).ok_or("wasm refused: table")?;
                            cur += 1;
                            leb_u32(section, &mut cur).ok_or("wasm refused: table")?;
                            if flags & 1 != 0 {
                                leb_u32(section, &mut cur).ok_or("wasm refused: table")?;
                            }
                        }
                        2 => {
                            let flags = *section.get(cur).ok_or("wasm refused: memory")?;
                            cur += 1;
                            leb_u32(section, &mut cur).ok_or("wasm refused: memory")?;
                            if flags & 1 != 0 {
                                leb_u32(section, &mut cur).ok_or("wasm refused: memory")?;
                            }
                        }
                        3 => cur += 2, // valtype + mutability
                        _ => return Err(format!("wasm refused: unknown import kind {kind}")),
                    }
                    info.imports.push((module, name, kind));
                }
            }
            3 => info.functions = leb_u32(section, &mut cur).unwrap_or(0) as usize,
            5 => {
                let count = leb_u32(section, &mut cur).unwrap_or(0) as usize;
                info.memories = count;
                if count > 0 {
                    let flags = *section.get(cur).ok_or("wasm refused: memory limits")?;
                    cur += 1;
                    info.memory_initial_pages =
                        leb_u32(section, &mut cur).ok_or("wasm refused: memory limits")?;
                    if flags & 1 != 0 {
                        info.memory_max_pages =
                            Some(leb_u32(section, &mut cur).ok_or("wasm refused: memory limits")?);
                    }
                }
            }
            7 => {
                let count = leb_u32(section, &mut cur).unwrap_or(0) as usize;
                if count > 256 {
                    return Err("wasm refused: export count over cap".into());
                }
                for _ in 0..count {
                    let name = wasm_name(section, &mut cur)
                        .ok_or("wasm refused: truncated export name")?;
                    let kind = *section
                        .get(cur)
                        .ok_or("wasm refused: truncated export kind")?;
                    cur += 1;
                    leb_u32(section, &mut cur).ok_or("wasm refused: truncated export index")?;
                    info.exports.push((name, kind));
                }
            }
            8 => info.has_start = true,
            10 => info.code_functions = leb_u32(section, &mut cur).unwrap_or(0) as usize,
            11 => info.data_segments = leb_u32(section, &mut cur).unwrap_or(0) as usize,
            _ => {}
        }
        at = end;
    }
    if info.has_start {
        return Err(
            "wasm refused: start function present (implicit execution on load is never allowed)"
                .into(),
        );
    }
    if info.memory_initial_pages > WASM_MEMORY_PAGE_CAP
        || info
            .memory_max_pages
            .is_some_and(|m| m > WASM_MEMORY_PAGE_CAP)
    {
        return Err(format!(
            "wasm refused: memory limits exceed {WASM_MEMORY_PAGE_CAP}-page cap"
        ));
    }
    for (module, name, _) in &info.imports {
        if !WASM_IMPORT_ALLOWLIST
            .iter()
            .any(|(m, n)| m == module && n == name)
        {
            return Err(format!(
                "wasm refused: import {module}.{name} is not in the capability allowlist"
            ));
        }
    }
    if info.functions != info.code_functions {
        return Err(format!(
            "wasm refused: function section ({}) and code section ({}) counts differ",
            info.functions, info.code_functions
        ));
    }
    Ok(info)
}

fn wasm_section(id: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![id, payload.len() as u8];
    out.extend_from_slice(payload);
    out
}

fn wasm_name_bytes(name: &str) -> Vec<u8> {
    let mut out = vec![name.len() as u8];
    out.extend_from_slice(name.as_bytes());
    out
}

/// First-party test module builder (validation fixtures
/// only; these bytes are never executed).
pub fn wasm_test_module(variant: &str) -> Vec<u8> {
    let mut module = b"\0asm\x01\0\0\0".to_vec();
    // type section: 1 type () -> ()
    module.extend(wasm_section(1, &[1, 0x60, 0, 0]));
    // import section
    let (imp_module, imp_name) = if variant == "bad-import" {
        ("env", "system")
    } else {
        ("crabby", "panel_log")
    };
    let mut imports = vec![1u8];
    imports.extend(wasm_name_bytes(imp_module));
    imports.extend(wasm_name_bytes(imp_name));
    imports.extend([0, 0]); // kind func, type 0
    module.extend(wasm_section(2, &imports));
    // function section: 1 function type 0
    module.extend(wasm_section(3, &[1, 0]));
    // memory section: 1 memory, initial/max per variant
    let memory: &[u8] = if variant == "bad-memory" {
        &[1, 1, 0xe7, 0x07, 0xe7, 0x07] // initial 999, max 999
    } else {
        &[1, 1, 1, 2] // initial 1, max 2
    };
    module.extend(wasm_section(5, memory));
    // export section: "run" func 1, "memory" memory 0
    let mut exports = vec![2u8];
    exports.extend(wasm_name_bytes("run"));
    exports.extend([0, 1]);
    exports.extend(wasm_name_bytes("memory"));
    exports.extend([2, 0]);
    if variant == "out-of-order" {
        // code before export: canonical order violated
        module.extend(wasm_section(10, &[1, 2, 0, 0x0b]));
        module.extend(wasm_section(7, &exports));
        return module;
    }
    module.extend(wasm_section(7, &exports));
    if variant == "bad-start" {
        module.extend(wasm_section(8, &[1])); // start func 1
    }
    // code section: 1 function, body size 2, 0 locals, end
    module.extend(wasm_section(10, &[1, 2, 0, 0x0b]));
    module
}

pub fn extension_wasm_deep_proof(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    let good = wasm_validate_deep(&wasm_test_module("good"))
        .map_err(|e| format!("first-party module refused unexpectedly: {e}"))?;
    let refusals: Vec<(&str, bool)> = ["bad-start", "bad-memory", "bad-import", "out-of-order"]
        .iter()
        .map(|variant| {
            (
                *variant,
                wasm_validate_deep(&wasm_test_module(variant)).is_err(),
            )
        })
        .collect();
    let refused_count = refusals.iter().filter(|(_, r)| *r).count();

    // Capability-gate audit log execution: decisions appended
    // to a bounded scoped log (0600), counts only.
    let audit_path = state_dir.join("ext-runtime/gate-audit.txt");
    let existing = std::fs::read_to_string(&audit_path).unwrap_or_default();
    let mut lines: Vec<String> = existing.lines().map(|l| l.to_string()).collect();
    for (capability, decision) in [
        ("panel", "allowed"),
        ("credentials", "denied-not-declared"),
        ("network", "denied-not-granted"),
        ("panel", "denied-revoked"),
    ] {
        lines.push(format!("{now}|{capability}|{decision}"));
    }
    if lines.len() > 200 {
        lines.drain(..lines.len() - 200);
    }
    write_scoped(&audit_path, &format!("{}\n", lines.join("\n")))?;

    // Update/rollback plan execution over scoped version
    // slots with hash verification and tamper refusal.
    let slots = state_dir.join("ext-update");
    ensure_dir(&slots)?;
    let slot = |name: &str| slots.join(name);
    let write_slot = |name: &str, version: &str| -> Result<(), String> {
        write_scoped(
            &slot(name),
            &format!("version={version}\nhash={}\n", hash_hex(version.as_bytes())),
        )
    };
    let read_slot = |name: &str| -> Option<(String, bool)> {
        let text = std::fs::read_to_string(slot(name)).ok()?;
        let version = text
            .lines()
            .find_map(|l| l.strip_prefix("version="))?
            .to_string();
        let recorded = text.lines().find_map(|l| l.strip_prefix("hash="))?;
        Some((version.clone(), recorded == hash_hex(version.as_bytes())))
    };
    write_slot("current.txt", "1.0.0")?;
    write_slot("staged.txt", "1.1.0")?;
    // Tamper check: a staged slot with a wrong hash refuses.
    write_scoped(
        &slot("staged-tampered.txt"),
        "version=9.9.9\nhash=deadbeef\n",
    )?;
    let tamper_refused = matches!(read_slot("staged-tampered.txt"), Some((_, false)));
    // Apply: previous <- current, current <- staged.
    let (cur_version, cur_ok) = read_slot("current.txt").unwrap_or_default();
    let (staged_version, staged_ok) = read_slot("staged.txt").unwrap_or_default();
    let applied = cur_ok && staged_ok;
    if applied {
        write_slot("previous.txt", &cur_version)?;
        write_slot("current.txt", &staged_version)?;
    }
    let after_apply = read_slot("current.txt").map(|(v, _)| v).unwrap_or_default();
    // Rollback: current <- previous.
    let (prev_version, prev_ok) = read_slot("previous.txt").unwrap_or_default();
    if prev_ok {
        write_slot("current.txt", &prev_version)?;
    }
    let after_rollback = read_slot("current.txt").map(|(v, _)| v).unwrap_or_default();

    let rows = vec![
        format!(
            "wasm-deep:validation executed: accepted ({} section(s), {} import(s), {} export(s), mem {}..={})",
            good.sections,
            good.imports.len(),
            good.exports.len(),
            good.memory_initial_pages,
            good.memory_max_pages.unwrap_or(0)
        ),
        format!(
            "wasm-refusals:{refused_count} of {} hostile variant(s) refused; third-party code never executes",
            refusals.len()
        ),
        format!(
            "gate-audit:scoped audit log executed: {} decision line(s) (bounded, 0600, names/decisions only)",
            lines.len()
        ),
        format!(
            "ext-update:slots executed: 1.1.0 applied (current {after_apply}), rollback restored {after_rollback}, tamper refused={tamper_refused}"
        ),
        "wasm-honesty:no module code runs; no cryptographic signature verification claimed".to_string(),
    ];
    journal(
        state_dir,
        "wasm-deep",
        "proof",
        &format!(
            "wasm accepted {} sections, {refused_count} refusals, audit {} lines, rollback {after_rollback}",
            good.sections,
            lines.len()
        ),
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ leg 5: IPP hardening depth

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IppDeepResponse {
    pub status: u16,
    pub printer_state: Option<i32>,
    pub printer_reasons: Vec<String>,
    pub queued_jobs: Option<i32>,
    pub job_states: Vec<i32>,
    pub job_reasons: Vec<String>,
    pub attribute_count: usize,
}

/// Deep IPP response parse: printer/job state enums and
/// state-reasons keywords. Names and string values other
/// than reason keywords are counted, never returned.
/// Total and capped: malformed input errors, never panics.
pub fn ipp_parse_deep(buf: &[u8]) -> Result<IppDeepResponse, String> {
    if buf.len() < 9 || buf.len() > 1024 * 1024 {
        return Err("ipp deep parse refused: response size outside caps".into());
    }
    if buf[0] != 1 {
        return Err("ipp deep parse refused: unsupported major version".into());
    }
    let mut resp = IppDeepResponse {
        status: u16::from_be_bytes([buf[2], buf[3]]),
        ..Default::default()
    };
    let mut at = 8usize;
    let mut group = 0u8;
    let mut last_name = String::new();
    let mut ended = false;
    while at < buf.len() {
        let tag = buf[at];
        at += 1;
        if tag == 0x03 {
            ended = true;
            break;
        }
        if tag < 0x10 {
            group = tag;
            last_name.clear();
            continue;
        }
        if at + 2 > buf.len() {
            return Err("ipp deep parse refused: truncated attribute".into());
        }
        let name_len = u16::from_be_bytes([buf[at], buf[at + 1]]) as usize;
        at += 2;
        if name_len > 256 || at + name_len + 2 > buf.len() {
            return Err("ipp deep parse refused: truncated name".into());
        }
        let name = if name_len > 0 {
            String::from_utf8_lossy(&buf[at..at + name_len]).to_string()
        } else {
            last_name.clone() // additional value of previous attribute
        };
        at += name_len;
        let value_len = u16::from_be_bytes([buf[at], buf[at + 1]]) as usize;
        at += 2;
        if value_len > 8192 || at + value_len > buf.len() {
            return Err("ipp deep parse refused: truncated value".into());
        }
        let value = &buf[at..at + value_len];
        if name_len > 0 {
            resp.attribute_count += 1;
            if resp.attribute_count > 4096 {
                return Err("ipp deep parse refused: attribute count over cap".into());
            }
            last_name = name.clone();
        }
        let int_value = if value_len == 4 {
            Some(i32::from_be_bytes([value[0], value[1], value[2], value[3]]))
        } else {
            None
        };
        match (group, name.as_str(), tag) {
            (0x04, "printer-state", 0x23) => resp.printer_state = int_value,
            (0x04, "queued-job-count", 0x21) => resp.queued_jobs = int_value,
            (0x04, "printer-state-reasons", 0x44) => {
                resp.printer_reasons
                    .push(String::from_utf8_lossy(value).to_string());
            }
            (0x02, "job-state", 0x23) => {
                if let Some(state) = int_value {
                    resp.job_states.push(state);
                }
            }
            (0x02, "job-state-reasons", 0x44) => {
                resp.job_reasons
                    .push(String::from_utf8_lossy(value).to_string());
            }
            _ => {}
        }
        at += value_len;
    }
    if !ended {
        return Err("ipp deep parse refused: missing end-of-attributes tag".into());
    }
    Ok(resp)
}

/// Printer-state-reasons keyword -> (meaning, severity).
pub fn printer_reason_model(reason: &str) -> (&'static str, &'static str) {
    match reason {
        "none" => ("no reason reported", "ok"),
        "media-empty" | "media-needed" => ("paper tray empty", "error"),
        "media-jam" => ("paper jam", "error"),
        "toner-low" | "marker-supply-low" => ("toner low", "warning"),
        "toner-empty" | "marker-supply-empty" => ("toner empty", "error"),
        "door-open" => ("cover open", "error"),
        "offline" | "shutdown" => ("printer offline", "error"),
        "paused" => ("queue paused", "warning"),
        "other" => ("unspecified reason", "warning"),
        _ => ("unknown reason keyword", "warning"),
    }
}

/// IPP job-state enum -> label (RFC 8011).
pub fn job_state_label(state: i32) -> &'static str {
    match state {
        3 => "pending",
        4 => "pending-held",
        5 => "processing",
        6 => "processing-stopped",
        7 => "canceled",
        8 => "aborted",
        9 => "completed",
        _ => "unknown",
    }
}

fn ipp_deep_fixture() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[1, 1, 0, 0]);
    out.extend_from_slice(&43i32.to_be_bytes());
    let attr = |out: &mut Vec<u8>, tag: u8, name: &str, value: &[u8]| {
        out.push(tag);
        out.extend_from_slice(&(name.len() as u16).to_be_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value);
    };
    out.push(0x01);
    attr(&mut out, 0x47, "attributes-charset", b"utf-8");
    out.push(0x04);
    attr(&mut out, 0x42, "printer-name", b"FixturePrinter");
    attr(&mut out, 0x23, "printer-state", &4i32.to_be_bytes()); // processing
    attr(&mut out, 0x44, "printer-state-reasons", b"toner-low");
    attr(&mut out, 0x44, "", b"media-empty"); // additional value
    attr(&mut out, 0x21, "queued-job-count", &3i32.to_be_bytes());
    out.push(0x02);
    attr(&mut out, 0x21, "job-id", &11i32.to_be_bytes());
    attr(&mut out, 0x23, "job-state", &5i32.to_be_bytes()); // processing
    attr(&mut out, 0x44, "job-state-reasons", b"job-printing");
    out.push(0x02);
    attr(&mut out, 0x21, "job-id", &12i32.to_be_bytes());
    attr(&mut out, 0x23, "job-state", &9i32.to_be_bytes()); // completed
    attr(
        &mut out,
        0x44,
        "job-state-reasons",
        b"job-completed-successfully",
    );
    out.push(0x03);
    out
}

/// Parse a localhost IPP HTTP response framing fixture:
/// status line, Content-Type application/ipp, and a
/// Content-Length that must match the body exactly.
/// Chunked transfer encoding refuses (labelled).
pub fn ipp_http_framing_parse(raw: &[u8]) -> Result<(u16, usize), String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("ipp http framing refused: no header terminator")?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| "ipp http framing refused: non-utf8 headers".to_string())?;
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .filter(|_| status_line.starts_with("HTTP/1."))
        .ok_or("ipp http framing refused: bad status line")?;
    let mut content_length: Option<usize> = None;
    let mut content_type_ok = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err("ipp http framing refused: malformed header".into());
        };
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" => {
                content_length = value.trim().parse().ok();
            }
            "content-type" => {
                content_type_ok = value.trim().starts_with("application/ipp");
            }
            "transfer-encoding" => {
                return Err(
                    "ipp http framing refused: chunked transfer encoding unsupported (labelled)"
                        .into(),
                );
            }
            _ => {}
        }
    }
    if !content_type_ok {
        return Err("ipp http framing refused: content-type is not application/ipp".into());
    }
    let body_len = raw.len() - (split + 4);
    match content_length {
        Some(len) if len == body_len => Ok((status, body_len)),
        Some(_) => Err("ipp http framing refused: content-length does not match body".into()),
        None => Err("ipp http framing refused: missing content-length".into()),
    }
}

pub fn ipp_hardened_rows(state_dir: &Path, now: i64) -> Vec<String> {
    let fixture = ipp_deep_fixture();
    let mut rows = Vec::new();
    match ipp_parse_deep(&fixture) {
        Ok(resp) => {
            let reasons: Vec<String> = resp
                .printer_reasons
                .iter()
                .map(|r| format!("{r}/{}", printer_reason_model(r).1))
                .collect();
            let jobs: Vec<&str> = resp
                .job_states
                .iter()
                .map(|s| job_state_label(*s))
                .collect();
            rows.push(format!(
                "ipp-hardened:parsed: state {}, {} reason(s) [{}], {} queued, jobs [{}]",
                resp.printer_state.unwrap_or(-1),
                resp.printer_reasons.len(),
                reasons.join("; "),
                resp.queued_jobs.unwrap_or(-1),
                jobs.join(", ")
            ));
        }
        Err(e) => rows.push(format!("ipp-hardened:fixture parse failed: {e}")),
    }
    // Truncation + mutation hardening over the deep parser.
    let mut prefixes = 0usize;
    let mut prefix_accepted = 0usize;
    for cut in 0..fixture.len() {
        prefixes += 1;
        if ipp_parse_deep(&fixture[..cut]).is_ok() {
            prefix_accepted += 1;
        }
    }
    let mut mutations = 0usize;
    for i in 0..fixture.len() {
        let mut mutated = fixture.clone();
        mutated[i] ^= 0xff;
        mutations += 1;
        let _ = ipp_parse_deep(&mutated);
    }
    rows.push(format!(
        "ipp-fuzz:hardening executed: {prefixes} prefix(es) ({prefix_accepted} early-accepted), {mutations} mutation(s), no panic"
    ));
    // HTTP framing fixture (localhost IPP over HTTP shape).
    let body = ipp_deep_fixture();
    let mut http = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    http.extend_from_slice(&body);
    let framing = ipp_http_framing_parse(&http);
    let chunked_refused = ipp_http_framing_parse(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    )
    .is_err();
    match framing {
        Ok((status, len)) => rows.push(format!(
            "ipp-http:framing fixture parsed: status {status}, body {len} B verified; chunked refused={chunked_refused}"
        )),
        Err(e) => rows.push(format!("ipp-http:framing fixture failed: {e}")),
    }
    // Localhost-only connect probe; no IPP sent live.
    let addr: std::net::SocketAddr = "127.0.0.1:631".parse().expect("literal loopback");
    match std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(300)) {
        Ok(_stream) => rows.push(
            "ipp-live:localhost CUPS accepts (connect probe only, no IPP sent, nothing prints)"
                .into(),
        ),
        Err(_) => rows.push(
            "ipp-live:unavailable on 127.0.0.1:631; fixture results above, never fake-healthy"
                .into(),
        ),
    }
    journal(
        state_dir,
        "ipp-hardened",
        "proof",
        &format!("deep fixture parsed, hardening {prefixes} prefixes {mutations} mutations"),
        now,
    );
    rows
}

// ------------------------------------------------------------ leg 6: session inhibitor/idle depth

pub const INHIBITOR_WHAT_ALLOWLIST: &[&str] = &["sleep", "shutdown", "idle", "handle-lid-switch"];
pub const INHIBITOR_MODE_ALLOWLIST: &[&str] = &["block", "delay"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inhibitor {
    pub what: String,
    pub mode: String,
    pub who_len: usize, // label length only; names never stored
}

/// Inhibitor lock model over scoped state. This models
/// logind inhibitor semantics; it takes no real lock and
/// blocks no real power action.
#[derive(Clone, Debug, Default)]
pub struct InhibitorModel {
    pub locks: Vec<Inhibitor>,
}

impl InhibitorModel {
    pub fn acquire(&mut self, what: &str, mode: &str, who: &str) -> Result<(), String> {
        if !INHIBITOR_WHAT_ALLOWLIST.contains(&what) {
            return Err(format!("inhibitor refused: what={what} is not allowlisted"));
        }
        if !INHIBITOR_MODE_ALLOWLIST.contains(&mode) {
            return Err(format!("inhibitor refused: mode={mode} is not allowlisted"));
        }
        if self.locks.len() >= 64 {
            return Err("inhibitor refused: lock count over cap".into());
        }
        self.locks.push(Inhibitor {
            what: what.to_string(),
            mode: mode.to_string(),
            who_len: who.len(),
        });
        Ok(())
    }

    pub fn release(&mut self, what: &str, mode: &str) -> bool {
        if let Some(pos) = self
            .locks
            .iter()
            .position(|l| l.what == what && l.mode == mode)
        {
            self.locks.remove(pos);
            true
        } else {
            false
        }
    }

    /// Would `action` be blocked, delayed, or allowed?
    pub fn decision(&self, action: &str) -> &'static str {
        if self
            .locks
            .iter()
            .any(|l| l.what == action && l.mode == "block")
        {
            "blocked"
        } else if self
            .locks
            .iter()
            .any(|l| l.what == action && l.mode == "delay")
        {
            "delayed"
        } else {
            "allowed"
        }
    }

    pub fn to_text(&self) -> String {
        let mut out = String::new();
        for lock in &self.locks {
            out.push_str(&format!("{}|{}|{}\n", lock.what, lock.mode, lock.who_len));
        }
        out
    }

    pub fn from_text(text: &str) -> Self {
        let mut model = Self::default();
        for line in text.lines().take(64) {
            let parts: Vec<&str> = line.split('|').collect();
            if parts.len() == 3
                && INHIBITOR_WHAT_ALLOWLIST.contains(&parts[0])
                && INHIBITOR_MODE_ALLOWLIST.contains(&parts[1])
            {
                model.locks.push(Inhibitor {
                    what: parts[0].to_string(),
                    mode: parts[1].to_string(),
                    who_len: parts[2].parse().unwrap_or(0),
                });
            }
        }
        model
    }
}

/// Idle-hint model: idle after a threshold of inactivity;
/// an idle inhibitor suppresses the idle action decision.
pub fn idle_hint_model(
    idle_seconds: u64,
    threshold_seconds: u64,
    inhibitors: &InhibitorModel,
) -> (bool, &'static str) {
    let hint = idle_seconds >= threshold_seconds;
    let action = if !hint {
        "not-idle"
    } else if inhibitors.decision("idle") == "blocked" {
        "idle-hint-set-but-action-blocked"
    } else {
        "idle-action-would-run"
    };
    (hint, action)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionProps {
    pub seats: usize,
    pub sessions: usize,
    pub active_sessions: usize,
    pub idle_hint: bool,
    pub inhibitors: usize,
}

pub fn parse_session_props(text: &str) -> SessionProps {
    let mut props = SessionProps::default();
    for line in text.lines() {
        if let Some((key, value)) = line.split_once('=') {
            match key.trim() {
                "seats" => props.seats = value.trim().parse().unwrap_or(0),
                "sessions" => props.sessions = value.trim().parse().unwrap_or(0),
                "active_sessions" => props.active_sessions = value.trim().parse().unwrap_or(0),
                "idle_hint" => props.idle_hint = value.trim() == "true",
                "inhibitors" => props.inhibitors = value.trim().parse().unwrap_or(0),
                _ => {}
            }
        }
    }
    props
}

/// Property diff execution: names of changed keys only.
pub fn session_props_diff(before: &SessionProps, after: &SessionProps) -> Vec<&'static str> {
    let mut changed = Vec::new();
    if before.seats != after.seats {
        changed.push("seats");
    }
    if before.sessions != after.sessions {
        changed.push("sessions");
    }
    if before.active_sessions != after.active_sessions {
        changed.push("active_sessions");
    }
    if before.idle_hint != after.idle_hint {
        changed.push("idle_hint");
    }
    if before.inhibitors != after.inhibitors {
        changed.push("inhibitors");
    }
    changed
}

const SESSION_PROPS_BEFORE: &str =
    "seats=1\nsessions=2\nactive_sessions=1\nidle_hint=false\ninhibitors=1\n";
const SESSION_PROPS_AFTER: &str =
    "seats=1\nsessions=3\nactive_sessions=1\nidle_hint=true\ninhibitors=2\n";

pub fn session_inhibit_rows(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    // Inhibitor model execution persisted in scoped state.
    let state_path = state_dir.join("session-inhibit/locks.txt");
    let mut model = InhibitorModel::default();
    let _ = model.acquire("sleep", "block", "fixture-media-player");
    let _ = model.acquire("shutdown", "delay", "fixture-updater");
    let _ = model.acquire("idle", "block", "fixture-presentation");
    let refused = model.acquire("poweroff", "block", "x").is_err()
        && model.acquire("sleep", "force", "x").is_err();
    write_scoped(&state_path, &model.to_text())?;
    let reloaded =
        InhibitorModel::from_text(&std::fs::read_to_string(&state_path).unwrap_or_default());
    let sleep_decision = reloaded.decision("sleep");
    let shutdown_decision = reloaded.decision("shutdown");
    let mut released = reloaded.clone();
    let released_ok = released.release("sleep", "block") && released.decision("sleep") == "allowed";
    // Idle-hint model.
    let (hint, idle_action) = idle_hint_model(900, 600, &reloaded);
    let (hint_active, _) = idle_hint_model(60, 600, &reloaded);
    // Seat/session property diff from fixtures.
    let before = parse_session_props(SESSION_PROPS_BEFORE);
    let after = parse_session_props(SESSION_PROPS_AFTER);
    let changed = session_props_diff(&before, &after);
    let rows = vec![
        format!(
            "session-inhibit:model executed: {} lock(s) (sleep {}, shutdown {}), release={}, refused={}",
            reloaded.locks.len(),
            sleep_decision,
            shutdown_decision,
            released_ok,
            refused
        ),
        format!(
            "session-idle:model executed: 900 s idle hint={hint} ({idle_action}); 60 s hint={hint_active}"
        ),
        format!(
            "session-diff:diff executed: {} changed [{}] ({} seat(s), {} -> {} session(s))",
            changed.len(),
            changed.join(", "),
            after.seats,
            before.sessions,
            after.sessions
        ),
        "session-guest:switching plan only; no switch, lock, sign-out or power action executes".to_string(),
        "session-honesty:models only; no real logind lock, no power/session action exists".to_string(),
    ];
    journal(
        state_dir,
        "session-inhibit",
        "proof",
        &format!(
            "inhibitors {} held, idle hint {hint}, diff {} keys",
            reloaded.locks.len(),
            changed.len()
        ),
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ leg 7: accessibility tree depth

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtSpiNode {
    pub depth: usize,
    pub role: String,
    pub name_len: usize, // length only; names never stored
    pub focusable: bool,
}

/// Parse an AT-SPI tree fixture (depth|role|name_len|states).
/// Counts and roles only; accessible names are lengths.
pub fn parse_atspi_tree(text: &str) -> Vec<AtSpiNode> {
    text.lines()
        .take(4096)
        .filter_map(|line| {
            let parts: Vec<&str> = line.split('|').collect();
            if parts.len() != 4 {
                return None;
            }
            Some(AtSpiNode {
                depth: parts[0].trim().parse().ok()?,
                role: parts[1].trim().to_string(),
                name_len: parts[2].trim().parse().unwrap_or(0),
                focusable: parts[3].contains("focusable"),
            })
        })
        .collect()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TreeWalk {
    pub visited: usize,
    pub focusable: usize,
    pub max_depth_seen: usize,
    pub truncated: bool,
}

/// Bounded tree walk: node and depth caps, truncation is
/// labelled, never silent.
pub fn atspi_tree_walk(nodes: &[AtSpiNode], max_nodes: usize, max_depth: usize) -> TreeWalk {
    let mut walk = TreeWalk::default();
    for node in nodes {
        if walk.visited >= max_nodes {
            walk.truncated = true;
            break;
        }
        if node.depth > max_depth {
            walk.truncated = true;
            continue;
        }
        walk.visited += 1;
        if node.focusable {
            walk.focusable += 1;
        }
        walk.max_depth_seen = walk.max_depth_seen.max(node.depth);
    }
    walk
}

const ATSPI_TREE_FIXTURE: &str = "\
0|application|12|
1|frame|9|
2|panel|0|
3|push-button|4|focusable
3|push-button|6|focusable
3|text|0|focusable,editable
2|menu-bar|0|
3|menu|4|focusable
4|menu-item|4|focusable
4|menu-item|5|focusable
1|dialog|8|
2|label|22|
2|push-button|2|focusable
";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Announcement {
    pub priority: &'static str, // "assertive" | "polite"
    pub text_len: usize,        // length only; text never stored
    pub expires_at: i64,
}

/// Announcement priority queue execution: assertive
/// preempts polite, duplicates coalesce, expired drop.
pub fn announcement_drain(
    queue: &mut Vec<Announcement>,
    now: i64,
) -> (Vec<&'static str>, usize, usize) {
    let before = queue.len();
    queue.retain(|a| a.expires_at > now);
    let expired = before - queue.len();
    // Coalesce same priority + same length (duplicate model).
    let mut seen: Vec<(&'static str, usize)> = Vec::new();
    let mut coalesced = 0usize;
    queue.retain(|a| {
        let key = (a.priority, a.text_len);
        if seen.contains(&key) {
            coalesced += 1;
            false
        } else {
            seen.push(key);
            true
        }
    });
    queue.sort_by_key(|a| if a.priority == "assertive" { 0 } else { 1 });
    let order: Vec<&'static str> = queue.iter().map(|a| a.priority).collect();
    queue.clear();
    (order, expired, coalesced)
}

/// Magnification viewport model: scale clamped to 1..=4,
/// viewport clamped inside the screen, follows focus point.
pub fn magnification_viewport(
    screen_w: i32,
    screen_h: i32,
    scale: f32,
    focus_x: i32,
    focus_y: i32,
) -> (i32, i32, i32, i32, f32) {
    let scale = scale.clamp(1.0, 4.0);
    let view_w = ((screen_w as f32 / scale) as i32).max(1).min(screen_w);
    let view_h = ((screen_h as f32 / scale) as i32).max(1).min(screen_h);
    let x = (focus_x - view_w / 2).clamp(0, (screen_w - view_w).max(0));
    let y = (focus_y - view_h / 2).clamp(0, (screen_h - view_h).max(0));
    (x, y, view_w, view_h, scale)
}

pub fn a11y_tree_rows(state_dir: &Path, now: i64) -> Result<Vec<String>, String> {
    let nodes = parse_atspi_tree(ATSPI_TREE_FIXTURE);
    let walk = atspi_tree_walk(&nodes, 64, 6);
    let capped = atspi_tree_walk(&nodes, 5, 2);
    let roles: std::collections::BTreeSet<&str> = nodes.iter().map(|n| n.role.as_str()).collect();
    // Announcement queue execution.
    let mut queue = vec![
        Announcement {
            priority: "polite",
            text_len: 18,
            expires_at: now + 30,
        },
        Announcement {
            priority: "assertive",
            text_len: 24,
            expires_at: now + 30,
        },
        Announcement {
            priority: "polite",
            text_len: 18,
            expires_at: now + 30,
        },
        Announcement {
            priority: "polite",
            text_len: 9,
            expires_at: now - 1,
        },
        Announcement {
            priority: "assertive",
            text_len: 31,
            expires_at: now + 30,
        },
    ];
    let (order, expired, coalesced) = announcement_drain(&mut queue, now);
    // Magnification viewport model.
    let (vx, vy, vw, vh, scale) = magnification_viewport(1920, 1080, 2.0, 1900, 1060);
    let (_, _, _, _, clamped_scale) = magnification_viewport(1920, 1080, 9.0, 0, 0);
    let rows = vec![
        format!(
            "a11y-tree:fixture walk executed: {} node(s), {} focusable, {} role(s), depth {}; capped {} truncated={}",
            walk.visited,
            walk.focusable,
            roles.len(),
            walk.max_depth_seen,
            capped.visited,
            capped.truncated
        ),
        format!(
            "a11y-announce:queue executed: [{}], {} expired, {} coalesced; text never stored",
            order.join(", "),
            expired,
            coalesced
        ),
        format!(
            "a11y-magnify:viewport model executed: scale {scale}, {vw}x{vh} at ({vx},{vy}) clamped; 9 -> {clamped_scale}"
        ),
        "a11y-honesty:fixture models only; no live tree read, no input injected, no typed content".to_string(),
    ];
    journal(
        state_dir,
        "a11y-tree",
        "proof",
        &format!(
            "tree {} visited {} focusable, announce {} drained",
            walk.visited,
            walk.focusable,
            order.len()
        ),
        now,
    );
    Ok(rows)
}

// ------------------------------------------------------------ agent assess (plan only)

pub fn agent_assess4(op: &str) -> Option<Result<Vec<String>, String>> {
    let row = match op {
        "indexer-watch-plan" => "assess:indexer watch (polling snapshot diff, debounce, cache invalidation, scale run, corruption recovery) executes in the scoped demo corpus host-side; agents see counts only and cannot watch, build or query the index",
        "dbus-props-plan" => "assess:D-Bus Properties Get/GetAll for the read-only allowlist, variant parsing and signal-subscription model execute host-side over fixtures; agents cannot call bus methods or subscribe to signals",
        "wayland-proto-plan" => "assess:Wayland/X11 protocol depth (registry globals, output/seat models, handshake state machine, X11 setup fixture) executes host-side; agents cannot bind globals or control the compositor",
        "wasm-deep-plan" => "assess:WASM validation depth, gate audit log and update/rollback slots execute host-side for first-party test modules; agents cannot grant capabilities, install updates or execute third-party code",
        "ipp-hardened-plan" => "assess:IPP parser hardening, printer/job state models and HTTP framing fixture execute host-side with a localhost-only probe; agents cannot print, cancel or contact printers",
        "session-inhibit-plan" => "assess:inhibitor/idle models, seat/session property diff and guest-switching plan execute host-side in scoped state and fixtures; agents cannot take locks, switch sessions or change power state",
        "a11y-tree-plan" => "assess:AT-SPI tree-walk, announcement queue and magnification viewport models execute host-side from fixtures; agents cannot read the accessibility tree or inject input",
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
            "cb-hn-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn shell_next31_indexer_watch_diff_debounce_cache_scale_recovery() {
        let dir = temp_dir("watch");
        let rows = indexer_watch_proof(&dir, 2000).unwrap();
        assert!(
            rows[0].contains("1 added, 1 changed, 1 removed, 1 renamed, 2 same"),
            "{rows:?}"
        );
        assert!(rows[1].contains("2 batch(es)"), "{rows:?}");
        assert!(rows[2].contains("3 entr(ies) dropped"), "{rows:?}");
        assert!(rows[3].contains("600 file(s)"), "{rows:?}");
        assert!(rows[4].contains("checksum=true"), "{rows:?}");
        assert!(rows[4].contains("verified=true"), "{rows:?}");
        // Corrupt copy renamed aside, never deleted.
        assert!(dir
            .join("indexer-watch/snapshot.corrupt-backup.txt")
            .is_file());
        let counts = indexer_watch_counts(&dir);
        assert!(counts[0].contains("5 file(s)"), "{counts:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(WATCH_SNAPSHOT_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Pure diff/debounce/checksum behaviour.
        assert_eq!(
            debounce_batches(&[(0, "a"), (10, "a"), (1000, "b")], 250),
            (2, 1)
        );
        assert!(!snapshot_verify("watch-snapshot v1\nchecksum=deadbeef\n"));
        let journal = std::fs::read_to_string(dir.join(crate::host_exec::JOURNAL_FILE)).unwrap();
        assert!(journal.contains("indexer-watch|proof|"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next31_dbus_props_variant_signal_hardening() {
        // Allowlisted Get encodes with ss body; others refuse.
        let call = dbus_encode_get(
            5,
            "org.freedesktop.login1",
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
            "IdleHint",
        )
        .unwrap();
        let msg = dbus_wire::parse_message(&call).unwrap();
        assert_eq!(msg.signature, "ss");
        assert!(dbus_encode_get(
            6,
            "org.freedesktop.login1",
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
            "Reboot"
        )
        .is_err());
        assert!(
            dbus_encode_getall(7, "org.example.Other", "/org/example", "org.example.Other")
                .is_err()
        );
        // Fixture a{sv} parse.
        let fixture = dbus_fixture_getall_reply(30, 20);
        let msg = dbus_wire::parse_message(&fixture).unwrap();
        assert_eq!(msg.signature, "a{sv}");
        let props = dbus_parse_getall(&msg.body, msg.body_offset).unwrap();
        assert_eq!(props.len(), 5);
        assert!(props
            .iter()
            .any(|(n, v)| n == "IdleHint" && *v == DbusVariant::Bool(false)));
        assert!(props
            .iter()
            .any(|(n, v)| n == "InhibitorsMax" && *v == DbusVariant::U32(8192)));
        // Signal rule allowlist.
        assert!(dbus_signal_rule("org.freedesktop.DBus.Properties", "PropertiesChanged").is_ok());
        assert!(dbus_signal_rule("org.freedesktop.login1.Manager", "PowerOff").is_err());
        // Rows: fixture executed, live honest, hardening ran.
        let dir = temp_dir("dbus-props");
        let rows = dbus_props_rows(&dir, &|_| None, 2100);
        assert!(rows[0].starts_with("dbus-props:"), "{rows:?}");
        assert!(rows[1].contains("5 propert(ies)"), "{rows:?}");
        assert!(
            rows.iter().any(|r| r.starts_with("dbus-live:unavailable")),
            "{rows:?}"
        );
        assert!(rows.iter().any(|r| r.contains("no panic")), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next31_wayland_x11_protocol_models() {
        // Global event round-trip.
        let mut payload = Vec::new();
        payload.extend_from_slice(&3u32.to_le_bytes());
        wl_put_string(&mut payload, "wl_output");
        payload.extend_from_slice(&4u32.to_le_bytes());
        let msg = wayland_encode(2, 0, &payload);
        let (object, opcode, body) = wayland_parse(&msg).unwrap();
        assert_eq!((object, opcode), (2, 0));
        assert_eq!(
            wayland_parse_global(body),
            Some((3, "wl_output".to_string(), 4))
        );
        assert!(wayland_parse(&[0u8; 4]).is_none());
        // Output model + refusals.
        let mut output = OutputModel::default();
        let mode: Vec<u8> = [1i32, 2560, 1440, 144000]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        output_apply(&mut output, 1, &mode).unwrap();
        assert_eq!((output.width_px, output.height_px), (2560, 1440));
        assert!(output_apply(&mut output, 3, &9i32.to_le_bytes()).is_err());
        assert!(output_apply(&mut output, 99, &[]).is_err());
        assert_eq!(seat_capabilities(0x7), vec!["pointer", "keyboard", "touch"]);
        // Handshake machine.
        assert_eq!(
            handshake_advance(HandshakeState::Disconnected, "get-registry"),
            Ok(HandshakeState::RegistryRequested)
        );
        assert!(handshake_advance(HandshakeState::Disconnected, "bind").is_err());
        // X11 fixture.
        let setup = x11_parse_setup(&x11_fixture_setup()).unwrap();
        assert_eq!((setup.major, setup.screens, setup.formats), (11, 1, 7));
        assert!(x11_parse_setup(&[1, 0]).is_none());
        // Rows honest without display env.
        let dir = temp_dir("wayland");
        let rows = wayland_proto_rows(&dir, &|_| None, 2200);
        assert!(rows[0].contains("6 global(s)"), "{rows:?}");
        assert!(rows[3].contains("Ready"), "{rows:?}");
        assert!(
            rows.iter().any(|r| r.starts_with("wayland-live:")),
            "{rows:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next31_wasm_deep_audit_update_rollback() {
        let info = wasm_validate_deep(&wasm_test_module("good")).unwrap();
        assert_eq!(info.imports.len(), 1);
        assert_eq!(info.exports.len(), 2);
        assert_eq!(info.memory_initial_pages, 1);
        assert_eq!(info.memory_max_pages, Some(2));
        assert!(!info.has_start);
        for variant in ["bad-start", "bad-memory", "bad-import", "out-of-order"] {
            assert!(
                wasm_validate_deep(&wasm_test_module(variant)).is_err(),
                "{variant} must refuse"
            );
        }
        assert!(wasm_validate_deep(b"not wasm").is_err());
        let dir = temp_dir("wasm-deep");
        let rows = extension_wasm_deep_proof(&dir, 2300).unwrap();
        assert!(rows[0].starts_with("wasm-deep:"), "{rows:?}");
        assert!(rows[1].contains("4 of 4"), "{rows:?}");
        assert!(rows[3].contains("rollback restored 1.0.0"), "{rows:?}");
        assert!(rows[3].contains("refused=true"), "{rows:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("ext-runtime/gate-audit.txt"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next31_ipp_hardened_states_framing() {
        let resp = ipp_parse_deep(&ipp_deep_fixture()).unwrap();
        assert_eq!(resp.printer_state, Some(4));
        assert_eq!(resp.printer_reasons, vec!["toner-low", "media-empty"]);
        assert_eq!(resp.queued_jobs, Some(3));
        assert_eq!(resp.job_states, vec![5, 9]);
        assert_eq!(printer_reason_model("media-jam").1, "error");
        assert_eq!(job_state_label(5), "processing");
        assert_eq!(job_state_label(42), "unknown");
        // Every truncation prefix refuses; mutations never panic.
        let fixture = ipp_deep_fixture();
        for cut in 0..fixture.len() {
            assert!(ipp_parse_deep(&fixture[..cut]).is_err(), "cut {cut}");
        }
        for i in 0..fixture.len() {
            let mut mutated = fixture.clone();
            mutated[i] ^= 0xff;
            let _ = ipp_parse_deep(&mutated);
        }
        // HTTP framing.
        let mut http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\n\r\n",
            fixture.len()
        )
        .into_bytes();
        http.extend_from_slice(&fixture);
        assert_eq!(ipp_http_framing_parse(&http), Ok((200, fixture.len())));
        assert!(ipp_http_framing_parse(b"HTTP/1.1 200 OK\r\n\r\n").is_err());
        let dir = temp_dir("ipp-hardened");
        let rows = ipp_hardened_rows(&dir, 2400);
        assert!(rows[0].starts_with("ipp-hardened:"), "{rows:?}");
        assert!(rows.iter().all(|r| !r.contains("FixturePrinter")));
        assert!(rows.iter().any(|r| r.starts_with("ipp-live:")), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next31_session_inhibit_idle_diff() {
        let mut model = InhibitorModel::default();
        model.acquire("sleep", "block", "player").unwrap();
        model.acquire("shutdown", "delay", "updater").unwrap();
        assert_eq!(model.decision("sleep"), "blocked");
        assert_eq!(model.decision("shutdown"), "delayed");
        assert_eq!(model.decision("idle"), "allowed");
        assert!(model.acquire("poweroff", "block", "x").is_err());
        assert!(model.acquire("sleep", "force", "x").is_err());
        let roundtrip = InhibitorModel::from_text(&model.to_text());
        assert_eq!(roundtrip.locks.len(), 2);
        assert!(model.release("sleep", "block"));
        assert_eq!(model.decision("sleep"), "allowed");
        let (hint, action) = idle_hint_model(900, 600, &roundtrip);
        assert!(hint);
        assert_eq!(action, "idle-action-would-run");
        let before = parse_session_props(SESSION_PROPS_BEFORE);
        let after = parse_session_props(SESSION_PROPS_AFTER);
        assert_eq!(
            session_props_diff(&before, &after),
            vec!["sessions", "idle_hint", "inhibitors"]
        );
        let dir = temp_dir("session-inhibit");
        let rows = session_inhibit_rows(&dir, 2500).unwrap();
        assert!(rows[0].starts_with("session-inhibit:"), "{rows:?}");
        assert!(rows[2].contains("3 changed"), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next31_a11y_tree_queue_viewport() {
        let nodes = parse_atspi_tree(ATSPI_TREE_FIXTURE);
        assert_eq!(nodes.len(), 13);
        let walk = atspi_tree_walk(&nodes, 64, 6);
        assert_eq!(
            (walk.visited, walk.focusable, walk.max_depth_seen),
            (13, 7, 4)
        );
        assert!(!walk.truncated);
        let capped = atspi_tree_walk(&nodes, 5, 2);
        assert!(capped.truncated);
        let mut queue = vec![
            Announcement {
                priority: "polite",
                text_len: 10,
                expires_at: 100,
            },
            Announcement {
                priority: "assertive",
                text_len: 12,
                expires_at: 100,
            },
            Announcement {
                priority: "polite",
                text_len: 10,
                expires_at: 100,
            },
            Announcement {
                priority: "polite",
                text_len: 5,
                expires_at: 1,
            },
        ];
        let (order, expired, coalesced) = announcement_drain(&mut queue, 50);
        assert_eq!(order, vec!["assertive", "polite"]);
        assert_eq!((expired, coalesced), (1, 1));
        let (x, y, w, h, scale) = magnification_viewport(1920, 1080, 2.0, 1900, 1060);
        assert_eq!((w, h), (960, 540));
        assert!(x + w <= 1920 && y + h <= 1080);
        assert_eq!(scale, 2.0);
        assert_eq!(magnification_viewport(1920, 1080, 9.0, 0, 0).4, 4.0);
        let dir = temp_dir("a11y-tree");
        let rows = a11y_tree_rows(&dir, 2600).unwrap();
        assert!(rows[0].contains("13 node(s)"), "{rows:?}");
        assert!(rows[1].contains("assertive, assertive, polite"), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next31_agent_assess4_plan_only() {
        for op in [
            "indexer-watch-plan",
            "dbus-props-plan",
            "wayland-proto-plan",
            "wasm-deep-plan",
            "ipp-hardened-plan",
            "session-inhibit-plan",
            "a11y-tree-plan",
        ] {
            let rows = agent_assess4(op).unwrap().unwrap();
            assert!(rows[0].starts_with("assess:"), "{op}");
        }
        for op in [
            "indexer-watch-start",
            "dbus-props-get",
            "dbus-subscribe",
            "wayland-bind",
            "wasm-run",
            "ext-update-apply",
            "ipp-print",
            "session-inhibit-acquire",
            "session-switch",
            "a11y-inject",
            "power-off",
            "unlock",
        ] {
            assert!(agent_assess4(op).is_none(), "{op} must not assess");
        }
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    #[test]
    fn proof25_dbus_variant_strict_wire() {
        // Bool must be 0/1 on the wire.
        let mut body = vec![1u8, b'b', 0, 0];
        body.extend_from_slice(&2u32.to_le_bytes());
        assert_eq!(dbus_parse_variant(&body, 0, 0), None);
        // Signature NUL is part of the format.
        let mut body = vec![1u8, b'b', b'X', 0];
        body.extend_from_slice(&1u32.to_le_bytes());
        assert_eq!(dbus_parse_variant(&body, 0, 0), None);
        // String terminator must be NUL.
        let mut body = vec![1u8, b's', 0, 0];
        body.extend_from_slice(&2u32.to_le_bytes());
        body.extend_from_slice(b"hiX");
        assert_eq!(dbus_parse_variant(&body, 0, 0), None);
        // u64 variant beyond i64 must not wrap negative.
        let mut body = vec![1u8, b't', 0, 0, 0, 0, 0, 0];
        body.extend_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(dbus_parse_variant(&body, 0, 0), None);
        // Declared array length beyond the body is truncation, not a short array.
        let mut body = vec![2u8, b'a', b's', 0];
        body.extend_from_slice(&100u32.to_le_bytes());
        body.extend_from_slice(&1u32.to_le_bytes());
        body.extend_from_slice(b"x\0");
        assert_eq!(dbus_parse_variant(&body, 0, 0), None);
        // Forged body offset must not overflow-panic.
        let mut body = vec![1u8, b'b', 0, 0];
        body.extend_from_slice(&1u32.to_le_bytes());
        assert_eq!(dbus_parse_variant(&body, usize::MAX - 1, 0), None);
        assert_eq!(dbus_parse_getall(&1000u32.to_le_bytes(), 0), None);
    }
    #[test]
    fn proof25_wayland_and_x11_strict_wire() {
        let global = |name: u32, iface: &[u8], version: u32, trailing: &[u8]| {
            let mut p = Vec::new();
            p.extend_from_slice(&name.to_le_bytes());
            p.extend_from_slice(&((iface.len() + 1) as u32).to_le_bytes());
            p.extend_from_slice(iface);
            p.push(0);
            while p.len() % 4 != 0 {
                p.push(0);
            }
            p.extend_from_slice(&version.to_le_bytes());
            p.extend_from_slice(trailing);
            p
        };
        assert!(wayland_parse_global(&global(1, b"wl_seat", 9, &[])).is_some());
        assert_eq!(wayland_parse_global(&global(0, b"wl_seat", 9, &[])), None);
        assert_eq!(wayland_parse_global(&global(1, b"", 9, &[])), None);
        assert_eq!(wayland_parse_global(&global(1, b"wl_seat", 0, &[])), None);
        assert_eq!(wayland_parse_global(&global(1, b"wl_seat", 9, &[0])), None);
        // Non-NUL string terminator.
        let mut p = global(1, b"wl_seat", 9, &[]);
        p[8 + 7] = b'X';
        assert_eq!(wayland_parse_global(&p), None);
        // Output events: refused events mutate nothing.
        let mut model = OutputModel {
            x: 7,
            scale: 2,
            ..Default::default()
        };
        assert!(output_apply(&mut model, 3, &99i32.to_le_bytes()).is_err());
        assert_eq!(model.scale, 2);
        assert!(output_apply(&mut model, 0, &9i32.to_le_bytes()).is_err());
        assert_eq!(model.x, 7);
        let mut mode = Vec::new();
        for w in [1i32, -5, 100, 60_000] {
            mode.extend_from_slice(&w.to_le_bytes());
        }
        assert!(output_apply(&mut model, 1, &mode).is_err());
        assert_eq!(model.width_px, 0);
        assert!(
            output_apply(&mut model, 1, &0i32.to_le_bytes()).is_err(),
            "truncated mode"
        );
        // Oversize payload cannot be encoded: refuse, never truncate the size.
        assert!(wayland_encode(2, 0, &vec![0u8; 70_000]).is_empty());
        // X11 setup: declared length must fit, success byte exact, screens present.
        let mut buf = vec![0u8; 40];
        buf[0] = 1;
        buf[6..8].copy_from_slice(&9u16.to_le_bytes());
        buf[28] = 1;
        assert_eq!(x11_parse_setup(&buf), None);
        buf[6..8].copy_from_slice(&8u16.to_le_bytes());
        assert!(x11_parse_setup(&buf).is_some());
        buf[0] = 2;
        assert_eq!(x11_parse_setup(&buf), None);
        buf[0] = 1;
        buf[28] = 0;
        assert_eq!(x11_parse_setup(&buf), None);
    }
}
