//! Notes sync design, embodied as testable core logic.
//! Full rationale: `crates/crabby-notes/SYNC_DESIGN.md`.
//!
//! Summary of the design:
//! - **Identity**: local `u64` ids are device-local and collide
//!   across devices, so sync identity is a stable `sync_id`
//!   (`<device-id>-<local-id>` at first sync, then carried with the
//!   note forever, including through export/import front matter).
//! - **Manifest, not database replication**: each device publishes
//!   a manifest of records {sync_id, content hash, updated_at,
//!   tombstone, vector clock}. Note bodies travel as content-
//!   addressed blobs (SHA-256), attachments already carry SHA-256
//!   in the model, so unchanged content never re-uploads and a
//!   transport can be a dumb folder / WebDAV / S3 bucket.
//! - **Merge**: three-way against the last-synced base manifest.
//!   One side changed -> take it. Both changed identically ->
//!   converged. Both changed differently -> conflict, resolved by
//!   keeping both (deterministic conflict-copy name), never by
//!   last-writer-wins on timestamps (clocks lie). One exception,
//!   still causal, not temporal: when one side's vector clock
//!   strictly dominates the other's, the dominated side is an
//!   ancestor of the dominating edit (propagated via a third
//!   device), so the dominating side wins outright instead of
//!   manufacturing a conflict copy of already-seen content.
//!   Concurrent or equal clocks always conflict.
//! - **Deletes** are tombstone records retained for
//!   [`TOMBSTONE_RETENTION_DAYS`]; delete-vs-edit is a conflict.
//! - **Encryption** is a transport-layer option (seal blobs +
//!   manifest with the backup crate's `.crabenc` format); the merge
//!   logic here works on hashes and is encryption-agnostic, at the
//!   cost of the server seeing sizes/timing. That trade-off is
//!   documented, not hidden.
//!
//! This module implements manifest construction from a [`Store`],
//! strict manifest serialize/parse, the merge planner, and
//! [`apply_merge_plan`] for the local half of a plan. It does no
//! network I/O: the host fetches remote note blobs, confirms
//! conflicts with the user, then hands both to the applier.

use std::collections::BTreeMap;
use std::fmt;

use foundation::crypto::sha256;

use crate::model::{Note, Store};

pub const TOMBSTONE_RETENTION_DAYS: i64 = 90;
const MANIFEST_HEADER: &str = "crabby-notes-sync-manifest\tv1";

// Hostile-manifest / hostile-remote caps (generous for real
// vaults). A remote manifest or note past a cap is a named
// error / skipped action, never a partial silent apply.
const MAX_MANIFEST_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_MANIFEST_RECORDS: usize = 200_000;
const MAX_CLOCK_ENTRIES: usize = 1_024;
const MAX_ATTACHMENT_HASHES: usize = 1_000;
const MAX_SYNC_ID_BYTES: usize = 256;
const MAX_DEVICE_ID_BYTES: usize = 256;
const MAX_REMOTE_TITLE_BYTES: usize = 4_096; // = persist short-field cap, so an applied note always reloads
const MAX_REMOTE_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_REMOTE_TAGS: usize = 256;
const MAX_REMOTE_TAG_BYTES: usize = 4_096;
const MAX_REMOTE_NOTEBOOK_BYTES: usize = 4_096;
const MAX_REMOTE_ATTACHMENTS: usize = 1_000;
const MAX_REMOTE_ATTACHMENT_SIZE: u64 = 4 * 1024 * 1024 * 1024;

/// Sync ids are used as map keys today and as file/object names
/// by folder transports, so the grammar is the sanitised form
/// `mint_sync_id` produces (plus `-conflict-<id>` copies):
/// ASCII alphanumerics, `-`, `_`, starting alphanumeric. This
/// rejects `../` traversal ids outright.
pub(crate) fn valid_sync_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_SYNC_ID_BYTES
        && id.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Device ids inside clocks/manifests may contain structural
/// characters (escaped on the wire), but not controls, and are
/// length-capped.
pub(crate) fn valid_device_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_DEVICE_ID_BYTES
        && !id
            .chars()
            .any(|c| ((c as u32) < 0x20 && c != '\t') || c as u32 == 0x7f)
}

fn valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncError(pub String);
impl fmt::Display for SyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "notes sync: {}", self.0)
    }
}
impl std::error::Error for SyncError {}
type Result<T> = std::result::Result<T, SyncError>;

/// Vector clock: device id -> edit counter. Orders causality only.
pub type VectorClock = BTreeMap<String, u64>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockOrder {
    Equal,
    /// `a` happened-before `b` (b dominates).
    Before,
    After,
    /// Neither dominates: concurrent edits.
    Concurrent,
}

pub fn compare_clocks(a: &VectorClock, b: &VectorClock) -> ClockOrder {
    let mut a_less = false;
    let mut b_less = false;
    for key in a.keys().chain(b.keys()) {
        let (x, y) = (
            a.get(key).copied().unwrap_or(0),
            b.get(key).copied().unwrap_or(0),
        );
        a_less |= x < y;
        b_less |= y < x;
    }
    match (a_less, b_less) {
        (false, false) => ClockOrder::Equal,
        (true, false) => ClockOrder::Before,
        (false, true) => ClockOrder::After,
        (true, true) => ClockOrder::Concurrent,
    }
}

pub fn merge_clocks(a: &VectorClock, b: &VectorClock) -> VectorClock {
    let mut out = a.clone();
    for (k, v) in b {
        let e = out.entry(k.clone()).or_insert(0);
        *e = (*e).max(*v);
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncRecord {
    pub sync_id: String,
    /// Lowercase hex SHA-256 of the canonical content (below).
    pub content_hash: String,
    pub updated_at: i64,
    pub deleted: bool,
    pub clock: VectorClock,
    /// Attachment SHA-256s the note references (blob dedupe).
    pub attachment_hashes: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncManifest {
    pub device_id: String,
    pub generated_at: i64,
    pub records: BTreeMap<String, SyncRecord>,
}

/// Canonical content bytes for hashing: length-prefixed fields so
/// `("ab","c")` and `("a","bc")` cannot collide. Lifecycle flags
/// (pinned/archived/trashed) are content for sync purposes — a pin
/// on the phone should appear on the desktop — notebook is by
/// *name* (ids are device-local), tags sorted (model guarantees).
pub fn note_content_hash(note: &Note, notebook_name: Option<&str>) -> String {
    let mut buf = Vec::new();
    let mut field = |bytes: &[u8]| {
        buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        buf.extend_from_slice(bytes);
    };
    field(note.title.as_bytes());
    field(note.body.as_bytes());
    field(notebook_name.unwrap_or("").as_bytes());
    field(note.tags.join("\u{1f}").as_bytes());
    field(&[note.pinned as u8, note.archived as u8, note.trashed as u8]);
    // Reminder is sync content, but only hashed when present:
    // notes without one keep their pre-reminder hash, so old
    // manifests/blobs still verify instead of all conflicting.
    if let Some(r) = note.reminder {
        // Repeat only enters the hash when present, so plain
        // reminders keep their pre-recurrence hash.
        match r.repeat {
            Some(rep) => {
                field(format!("reminder:{}:{}:{}", r.at, r.done as u8, rep.encode()).as_bytes())
            }
            None => field(format!("reminder:{}:{}", r.at, r.done as u8).as_bytes()),
        }
    }
    let mut atts: Vec<&str> = note
        .attachments
        .iter()
        .filter_map(|a| a.sha256_hex.as_deref())
        .collect();
    atts.sort_unstable();
    field(atts.join("\u{1f}").as_bytes());
    sha256(&buf).iter().map(|b| format!("{b:02x}")).collect()
}

/// Stable sync id for a note first seen on `device_id`. Device ids
/// are host-generated (random, stored in settings), sanitised here
/// so the id is safe as a file/object name on any transport.
pub fn mint_sync_id(device_id: &str, local_id: u64) -> String {
    let clean: String = device_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let clean = clean.trim_matches('-');
    let clean = if clean.is_empty() { "device" } else { clean };
    // Keep the minted id inside valid_sync_id's grammar/length
    // even for a hostile/overlong device id.
    let budget = MAX_SYNC_ID_BYTES.saturating_sub(1 + local_id.to_string().len());
    let clean: String = clean.chars().take(budget).collect();
    format!("{}-{local_id}", clean.trim_end_matches('-'))
}

/// Build a manifest from the store. `known_ids` maps local note id
/// -> established sync_id (from the previous manifest); unknown
/// notes get a freshly minted id. `previous` supplies clocks and
/// tombstones: a note that vanished from the store since the
/// previous manifest becomes a tombstone (unless already one),
/// and a changed note bumps this device's clock counter.
pub fn build_manifest(
    store: &Store,
    device_id: &str,
    known_ids: &BTreeMap<u64, String>,
    previous: Option<&SyncManifest>,
    now: i64,
) -> SyncManifest {
    let mut records: BTreeMap<String, SyncRecord> = BTreeMap::new();
    for note in &store.notes {
        let sync_id = known_ids
            .get(&note.id)
            .cloned()
            .unwrap_or_else(|| mint_sync_id(device_id, note.id));
        let notebook_name = note
            .notebook_id
            .and_then(|id| store.notebooks.iter().find(|n| n.id == id))
            .map(|n| n.name.as_str());
        let hash = note_content_hash(note, notebook_name);
        let prev = previous.and_then(|p| p.records.get(&sync_id));
        let mut clock = prev.map(|r| r.clock.clone()).unwrap_or_default();
        let changed = prev
            .map(|r| r.content_hash != hash || r.deleted)
            .unwrap_or(true);
        if changed {
            let counter = clock.entry(device_id.to_string()).or_insert(0);
            *counter = counter.saturating_add(1);
        }
        records.insert(
            sync_id.clone(),
            SyncRecord {
                sync_id,
                content_hash: hash,
                updated_at: note.updated_at,
                deleted: false,
                clock,
                attachment_hashes: {
                    // A note may legitimately carry two copies of
                    // the same file; the manifest lists each blob
                    // hash once (parse rejects duplicates).
                    let mut hashes: Vec<String> = note
                        .attachments
                        .iter()
                        .filter_map(|a| a.sha256_hex.clone())
                        .collect();
                    hashes.sort();
                    hashes.dedup();
                    hashes
                },
            },
        );
    }
    // Tombstones for notes present before, absent now.
    if let Some(prev) = previous {
        for (id, rec) in &prev.records {
            if records.contains_key(id) {
                continue;
            }
            if rec.deleted {
                // Retain until the retention window passes.
                if now.saturating_sub(rec.updated_at) <= TOMBSTONE_RETENTION_DAYS * 86_400 {
                    records.insert(id.clone(), rec.clone());
                }
            } else {
                let mut clock = rec.clock.clone();
                let counter = clock.entry(device_id.to_string()).or_insert(0);
                *counter = counter.saturating_add(1);
                records.insert(
                    id.clone(),
                    SyncRecord {
                        deleted: true,
                        updated_at: now,
                        clock,
                        attachment_hashes: Vec::new(),
                        ..rec.clone()
                    },
                );
            }
        }
    }
    SyncManifest {
        device_id: device_id.to_string(),
        generated_at: now,
        records,
    }
}

// ---------------------------------------------------------- serialize

fn escape(s: &str) -> String {
    // `,` and `=` are structural inside the vector-clock and
    // attachment-hash fields, so they are escaped too: a device id
    // containing either must round-trip, not corrupt the clock.
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace(',', "\\,")
        .replace('=', "\\=")
}
fn unescape(s: &str) -> Result<String> {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some(',') => out.push(','),
                Some('=') => out.push('='),
                other => return Err(SyncError(format!("bad escape \\{other:?}"))),
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

/// Split on unescaped commas (the clock / hash list separator).
fn split_unescaped_commas(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b',' => {
                parts.push(&s[start..i]);
                start = i + 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    parts.push(&s[start..]);
    parts
}

pub fn serialize_manifest(m: &SyncManifest) -> String {
    let mut out = format!(
        "{MANIFEST_HEADER}\ndevice\t{}\t{}\n",
        escape(&m.device_id),
        m.generated_at
    );
    for r in m.records.values() {
        let clock: Vec<String> = r
            .clock
            .iter()
            .map(|(d, n)| format!("{}={n}", escape(d)))
            .collect();
        out.push_str(&format!(
            "record\t{}\t{}\t{}\t{}\t{}\t{}\n",
            escape(&r.sync_id),
            r.content_hash,
            r.updated_at,
            r.deleted as u8,
            clock.join(","),
            r.attachment_hashes.join(","),
        ));
    }
    out
}

pub fn parse_manifest(text: &str) -> Result<SyncManifest> {
    if text.len() > MAX_MANIFEST_BYTES {
        return Err(SyncError(format!(
            "manifest exceeds {MAX_MANIFEST_BYTES} bytes"
        )));
    }
    let mut lines = text.lines();
    if lines.next() != Some(MANIFEST_HEADER) {
        return Err(SyncError("unknown manifest header/version".into()));
    }
    let mut manifest = SyncManifest::default();
    let mut seen_device = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        match fields.first().copied() {
            Some("device") if fields.len() == 3 => {
                if seen_device {
                    return Err(SyncError("duplicate device record".into()));
                }
                seen_device = true;
                let device_id = unescape(fields[1])?;
                if !valid_device_id(&device_id) {
                    return Err(SyncError("bad device id".into()));
                }
                manifest.device_id = device_id;
                manifest.generated_at = fields[2]
                    .parse()
                    .map_err(|_| SyncError("bad generated_at".into()))?;
            }
            Some("record") if fields.len() == 7 => {
                if !seen_device {
                    return Err(SyncError("record before device record".into()));
                }
                if manifest.records.len() >= MAX_MANIFEST_RECORDS {
                    return Err(SyncError(format!(
                        "more than {MAX_MANIFEST_RECORDS} manifest records"
                    )));
                }
                let sync_id = unescape(fields[1])?;
                if !valid_sync_id(&sync_id) {
                    return Err(SyncError(format!("bad sync_id {sync_id:?}")));
                }
                if !valid_sha256_hex(fields[2]) {
                    return Err(SyncError(format!("bad content hash for {sync_id}")));
                }
                let mut clock = VectorClock::new();
                if !fields[5].is_empty() {
                    for part in split_unescaped_commas(fields[5]) {
                        if clock.len() >= MAX_CLOCK_ENTRIES {
                            return Err(SyncError(format!(
                                "more than {MAX_CLOCK_ENTRIES} clock entries for {sync_id}"
                            )));
                        }
                        // Last unescaped '=' separates device from count.
                        let bytes = part.as_bytes();
                        let mut eq = None;
                        let mut i = 0;
                        while i < bytes.len() {
                            match bytes[i] {
                                b'\\' => i += 2,
                                b'=' => {
                                    eq = Some(i);
                                    i += 1;
                                }
                                _ => i += 1,
                            }
                        }
                        let eq = eq.ok_or_else(|| SyncError("bad vector clock".into()))?;
                        let (d, n) = (&part[..eq], &part[eq + 1..]);
                        let device = unescape(d)?;
                        if !valid_device_id(&device) {
                            return Err(SyncError(format!("bad clock device for {sync_id}")));
                        }
                        if clock
                            .insert(
                                device,
                                n.parse()
                                    .map_err(|_| SyncError("bad vector clock".into()))?,
                            )
                            .is_some()
                        {
                            return Err(SyncError(format!("duplicate clock device for {sync_id}")));
                        }
                    }
                }
                let attachment_hashes: Vec<String> = if fields[6].is_empty() {
                    Vec::new()
                } else {
                    fields[6].split(',').map(str::to_string).collect()
                };
                if attachment_hashes.len() > MAX_ATTACHMENT_HASHES {
                    return Err(SyncError(format!(
                        "more than {MAX_ATTACHMENT_HASHES} attachment hashes for {sync_id}"
                    )));
                }
                if attachment_hashes.iter().any(|h| !valid_sha256_hex(h)) {
                    return Err(SyncError(format!("bad attachment hash for {sync_id}")));
                }
                let mut deduped = attachment_hashes.clone();
                deduped.sort();
                deduped.dedup();
                if deduped.len() != attachment_hashes.len() {
                    return Err(SyncError(format!(
                        "duplicate attachment hash for {sync_id}"
                    )));
                }
                let record = SyncRecord {
                    sync_id: sync_id.clone(),
                    content_hash: fields[2].to_string(),
                    updated_at: fields[3]
                        .parse()
                        .map_err(|_| SyncError("bad updated_at".into()))?,
                    deleted: match fields[4] {
                        "0" => false,
                        "1" => true,
                        _ => return Err(SyncError("bad deleted flag".into())),
                    },
                    clock,
                    attachment_hashes,
                };
                if manifest.records.insert(sync_id.clone(), record).is_some() {
                    return Err(SyncError(format!("duplicate sync_id {sync_id}")));
                }
            }
            _ => return Err(SyncError(format!("malformed manifest line: {line:?}"))),
        }
    }
    if !seen_device {
        return Err(SyncError("missing device record".into()));
    }
    Ok(manifest)
}

// -------------------------------------------------------------- merge

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MergeAction {
    /// Upload local blob + record.
    Push(String),
    /// Download remote blob + record.
    Pull(String),
    /// Propagate local tombstone.
    PushDelete(String),
    /// Apply remote tombstone locally.
    PullDelete(String),
    /// Both changed differently (incl. delete-vs-edit): keep both,
    /// remote copy lands under `conflict_copy_name`.
    Conflict {
        sync_id: String,
        conflict_copy_name: String,
    },
    /// Same content both sides (maybe clocks differ): merge clocks.
    Converged(String),
    Unchanged(String),
}

/// Deterministic conflict-copy title, e.g.
/// `Trip plan (conflict from laptop 2026-12-16)`. Date is supplied
/// by the caller (civil date string) to keep this pure.
pub fn conflict_copy_name(title: &str, device_id: &str, date: &str) -> String {
    let base = if title.trim().is_empty() {
        "Untitled note"
    } else {
        title.trim()
    };
    let suffix = format!(" (conflict from {device_id} {date})");
    // The copy's title must fit the store's short-field cap or
    // the whole post-sync save is refused; a max-length remote
    // title plus the suffix would overflow it. Truncate the
    // base (char-boundary safe), always keeping the suffix.
    let budget = MAX_REMOTE_TITLE_BYTES.saturating_sub(suffix.len());
    if base.len() <= budget {
        return format!("{base}{suffix}");
    }
    let mut end = budget;
    while end > 0 && !base.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{suffix}", base[..end].trim_end())
}

/// Three-way merge plan. `base` is the manifest as of the last
/// successful sync (empty on first sync). Titles are only used for
/// conflict-copy naming; pass what the UI shows.
pub fn plan_merge(
    base: &SyncManifest,
    local: &SyncManifest,
    remote: &SyncManifest,
    titles: &BTreeMap<String, String>,
    conflict_date: &str,
) -> Vec<MergeAction> {
    let mut ids: Vec<&String> = local.records.keys().chain(remote.records.keys()).collect();
    ids.sort();
    ids.dedup();
    let mut actions = Vec::new();
    for id in ids {
        let b = base.records.get(id);
        let l = local.records.get(id);
        let r = remote.records.get(id);
        let changed = |side: Option<&SyncRecord>| -> bool {
            match (b, side) {
                (None, None) => false,
                (None, Some(_)) => true,
                (Some(_), None) => true,
                (Some(b), Some(s)) => b.content_hash != s.content_hash || b.deleted != s.deleted,
            }
        };
        let (lc, rc) = (changed(l), changed(r));
        let action = match (l, r) {
            (Some(l), Some(r)) if l.content_hash == r.content_hash && l.deleted == r.deleted => {
                if lc || rc {
                    MergeAction::Converged(id.clone())
                } else {
                    MergeAction::Unchanged(id.clone())
                }
            }
            // Delete-vs-delete converges even when the tombstones
            // carry different last-content hashes (each side deleted
            // a different version): deletion is the agreed outcome,
            // never a conflict copy of a note both sides removed.
            (Some(l), Some(r)) if l.deleted && r.deleted => {
                if lc || rc {
                    MergeAction::Converged(id.clone())
                } else {
                    MergeAction::Unchanged(id.clone())
                }
            }
            (Some(l), _) if lc && !rc => {
                if l.deleted {
                    MergeAction::PushDelete(id.clone())
                } else {
                    MergeAction::Push(id.clone())
                }
            }
            (_, Some(r)) if rc && !lc => {
                if r.deleted {
                    MergeAction::PullDelete(id.clone())
                } else {
                    MergeAction::Pull(id.clone())
                }
            }
            (Some(_), None) if !rc => MergeAction::Push(id.clone()),
            (None, Some(_)) if !lc => MergeAction::Pull(id.clone()),
            // Causal dominance: both changed vs base, but one
            // clock strictly dominates, so the dominated record
            // is an ancestor the winner already incorporated.
            // Both clocks must be present: an empty clock is a
            // pre-clock/corrupt manifest, and dominance over it
            // is unverifiable, so it conflicts instead.
            (Some(l), Some(r))
                if !l.clock.is_empty()
                    && !r.clock.is_empty()
                    && compare_clocks(&l.clock, &r.clock) == ClockOrder::After =>
            {
                if l.deleted {
                    MergeAction::PushDelete(id.clone())
                } else {
                    MergeAction::Push(id.clone())
                }
            }
            (Some(l), Some(r))
                if !l.clock.is_empty()
                    && !r.clock.is_empty()
                    && compare_clocks(&l.clock, &r.clock) == ClockOrder::Before =>
            {
                if r.deleted {
                    MergeAction::PullDelete(id.clone())
                } else {
                    MergeAction::Pull(id.clone())
                }
            }
            _ => MergeAction::Conflict {
                sync_id: id.clone(),
                conflict_copy_name: conflict_copy_name(
                    titles.get(id).map(String::as_str).unwrap_or(""),
                    &remote.device_id,
                    conflict_date,
                ),
            },
        };
        actions.push(action);
    }
    actions
}

/// Blob hashes a push must upload that the remote manifest does not
/// already reference (content-addressed dedupe across notes).
pub fn blobs_to_upload(
    local: &SyncManifest,
    remote: &SyncManifest,
    push_ids: &[String],
) -> Vec<String> {
    let remote_blobs: std::collections::BTreeSet<&str> = remote
        .records
        .values()
        .flat_map(|r| r.attachment_hashes.iter().map(String::as_str))
        .collect();
    let mut out: Vec<String> = Vec::new();
    for id in push_ids {
        if let Some(rec) = local.records.get(id) {
            if !remote
                .records
                .values()
                .any(|r| r.content_hash == rec.content_hash)
            {
                out.push(rec.content_hash.clone());
            }
            for h in &rec.attachment_hashes {
                if !remote_blobs.contains(h.as_str()) && !out.contains(h) {
                    out.push(h.clone());
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// What [`apply_merge_plan`] did locally.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApplyReport {
    pub pulled: Vec<String>,
    pub pull_deleted: Vec<String>,
    /// `(sync_id, new local note id of the conflict copy)`.
    pub conflicts: Vec<(String, u64)>,
    /// `(sync_id, reason)` — e.g. a Pull whose blob the host did
    /// not supply. Never silently dropped.
    pub skipped: Vec<(String, String)>,
}

fn notebook_by_name(store: &mut Store, name: Option<&String>) -> Option<u64> {
    name.map(|name| {
        store
            .notebooks
            .iter()
            .find(|n| n.name.eq_ignore_ascii_case(name))
            .map(|n| n.id)
            .unwrap_or_else(|| store.create_notebook(name, 0x64748b))
    })
}

/// Validate a fetched remote note before it touches the local
/// store. Remote content is untrusted input: field sizes and
/// tag/attachment counts are checked, and a bad note is a
/// skipped action with a reason. Individual unsafe attachment
/// records (traversal path, bad hash/mime/name, oversized) are
/// stripped rather than skipping the whole note — the note
/// still pulls (transport reports the file missing), and no
/// record that persist would reject on reload enters the store.
fn validate_remote_note(
    remote: &Note,
    notebook_name: Option<&String>,
) -> std::result::Result<Note, String> {
    if remote.title.len() > MAX_REMOTE_TITLE_BYTES {
        return Err("remote title too large".into());
    }
    if remote.body.len() > MAX_REMOTE_BODY_BYTES {
        return Err("remote body too large".into());
    }
    if remote.tags.len() > MAX_REMOTE_TAGS
        || remote.tags.iter().any(|t| t.len() > MAX_REMOTE_TAG_BYTES)
    {
        return Err("remote tags too large".into());
    }
    if notebook_name.is_some_and(|n| n.len() > MAX_REMOTE_NOTEBOOK_BYTES) {
        return Err("remote notebook name too large".into());
    }
    if remote.attachments.len() > MAX_REMOTE_ATTACHMENTS {
        return Err("too many remote attachments".into());
    }
    let mut sanitized = remote.clone();
    // An out-of-range reminder from a hostile blob is dropped,
    // not a reason to refuse the whole note.
    if sanitized
        .reminder
        .is_some_and(|r| !crate::model::valid_reminder_at(r.at))
    {
        sanitized.reminder = None;
    }
    // An invalid repeat rule is dropped, keeping the reminder.
    if let Some(r) = &mut sanitized.reminder {
        if r.repeat.is_some_and(|rep| !rep.is_valid(r.at)) {
            r.repeat = None;
        }
    }
    sanitized.attachments.retain(|att| {
        att.size_bytes <= MAX_REMOTE_ATTACHMENT_SIZE
            && att.sha256_hex.as_deref().is_none_or(valid_sha256_hex)
            && att.mime.len() <= 128
            && att
                .mime
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"!#$&^_.+-/".contains(&c))
            && att
                .mime
                .split_once('/')
                .is_some_and(|(a, b)| !a.is_empty() && !b.is_empty() && !b.contains('/'))
            && !att.file_name.is_empty()
            && att.file_name.len() <= MAX_REMOTE_TAG_BYTES
            && att.file_name != "."
            && att.file_name != ".."
            && !att
                .file_name
                .chars()
                .any(|c| c == '/' || c == '\\' || (c as u32) < 0x20 || c as u32 == 0x7f)
            && !att.relative_path.is_empty()
            && att.relative_path.len() <= MAX_REMOTE_TAG_BYTES
            && !att.relative_path.starts_with('/')
            && !att.relative_path.starts_with('\\')
            && !(att.relative_path.len() >= 2
                && att.relative_path.as_bytes()[1] == b':'
                && att.relative_path.as_bytes()[0].is_ascii_alphabetic())
            && !att
                .relative_path
                .chars()
                .any(|c| (c as u32) < 0x20 || c as u32 == 0x7f)
            && att
                .relative_path
                .split(['/', '\\'])
                .all(|part| !part.is_empty() && part != "." && part != "..")
    });
    Ok(sanitized)
}

/// Replace a note's attachments with the remote records,
/// allocating fresh local ids (remote attachment ids are
/// device-local and would collide with local ids, corrupting
/// the store's unique-id invariant).
fn apply_remote_attachments(store: &mut Store, note_id: u64, remote: &Note) {
    if let Some(note) = store.notes.iter_mut().find(|n| n.id == note_id) {
        note.attachments.clear();
    }
    for att in &remote.attachments {
        if let Some(att_id) = store.add_attachment(
            note_id,
            &att.file_name,
            att.size_bytes,
            att.sha256_hex.clone(),
            &att.relative_path,
            remote.updated_at,
        ) {
            if let Some(note) = store.notes.iter_mut().find(|n| n.id == note_id) {
                if let Some(rec) = note.attachments.iter_mut().find(|a| a.id == att_id) {
                    rec.mime = att.mime.clone();
                }
            }
        }
    }
}

fn insert_remote(
    store: &mut Store,
    remote: &Note,
    title: &str,
    notebook_name: Option<&String>,
    now: i64,
) -> u64 {
    let notebook_id = notebook_by_name(store, notebook_name);
    let id = store.create_note(title, &remote.body, notebook_id, now);
    for tag in &remote.tags {
        store.add_tag(id, tag, now);
    }
    store.set_pinned(id, remote.pinned);
    if remote.archived {
        store.set_archived(id, true, now);
    }
    apply_remote_attachments(store, id, remote);
    if let Some(note) = store.notes.iter_mut().find(|n| n.id == id) {
        note.created_at = remote.created_at;
        note.updated_at = remote.updated_at;
        note.trashed = remote.trashed;
        note.reminder = remote.reminder;
    }
    id
}

/// Apply the local half of a merge plan. `remote_notes` maps
/// sync_id -> the fetched remote note (blob decoded by the
/// host); `remote_notebooks` maps sync_id -> notebook *name*
/// (ids are device-local). Pull overwrites the known local note
/// in place (snapshotting it to revision history first) or
/// inserts a new one and records `known_ids`; PullDelete
/// trashes (never purges); Conflict keeps the local note and
/// inserts the remote as a conflict copy under a fresh sync id
/// (`<sync_id>-conflict-<local-id>`, recorded in `known_ids` so
/// it pushes next round). Push/PushDelete/Converged/Unchanged
/// change nothing locally. Attachment *files* are the host's
/// blob layer; records travel with the note.
pub fn apply_merge_plan(
    store: &mut Store,
    known_ids: &mut BTreeMap<u64, String>,
    plan: &[MergeAction],
    remote_notes: &BTreeMap<String, Note>,
    remote_notebooks: &BTreeMap<String, String>,
    now: i64,
) -> ApplyReport {
    let mut report = ApplyReport::default();
    // A stale mapping (note purged locally, or superseded by a
    // re-insert) must not shadow a live note with the same
    // sync id, or every Pull would insert another duplicate.
    let local_of = |known: &BTreeMap<u64, String>, sync_id: &str, store: &Store| {
        known
            .iter()
            .filter(|(_, v)| v.as_str() == sync_id)
            .map(|(k, _)| *k)
            .find(|id| store.note(*id).is_some())
    };
    for action in plan {
        match action {
            MergeAction::Pull(sync_id) => {
                let Some(remote) = remote_notes.get(sync_id) else {
                    report
                        .skipped
                        .push((sync_id.clone(), "remote blob not supplied".into()));
                    continue;
                };
                let remote = match validate_remote_note(remote, remote_notebooks.get(sync_id)) {
                    Ok(note) => note,
                    Err(reason) => {
                        report.skipped.push((sync_id.clone(), reason));
                        continue;
                    }
                };
                let remote = &remote;
                match local_of(known_ids, sync_id, store) {
                    Some(local_id) => {
                        store.snapshot_revision(local_id, now);
                        let notebook_id = notebook_by_name(store, remote_notebooks.get(sync_id));
                        if let Some(note) = store.notes.iter_mut().find(|n| n.id == local_id) {
                            note.title = remote.title.clone();
                            note.body = remote.body.clone();
                            note.notebook_id = notebook_id;
                            note.tags = remote.tags.clone();
                            note.pinned = remote.pinned;
                            note.archived = remote.archived;
                            note.trashed = remote.trashed;
                            note.reminder = remote.reminder;
                            note.updated_at = remote.updated_at;
                        }
                        apply_remote_attachments(store, local_id, remote);
                        if let Some(note) = store.notes.iter_mut().find(|n| n.id == local_id) {
                            note.updated_at = remote.updated_at;
                        }
                    }
                    None => {
                        let id = insert_remote(
                            store,
                            remote,
                            &remote.title,
                            remote_notebooks.get(sync_id),
                            now,
                        );
                        known_ids.insert(id, sync_id.clone());
                    }
                }
                report.pulled.push(sync_id.clone());
            }
            MergeAction::PullDelete(sync_id) => match local_of(known_ids, sync_id, store) {
                Some(local_id) => {
                    store.trash(local_id, now);
                    report.pull_deleted.push(sync_id.clone());
                }
                None => report
                    .skipped
                    .push((sync_id.clone(), "delete for unknown note".into())),
            },
            MergeAction::Conflict {
                sync_id,
                conflict_copy_name,
            } => {
                let Some(remote) = remote_notes.get(sync_id) else {
                    report
                        .skipped
                        .push((sync_id.clone(), "remote blob not supplied".into()));
                    continue;
                };
                let remote = match validate_remote_note(remote, remote_notebooks.get(sync_id)) {
                    Ok(note) => note,
                    Err(reason) => {
                        report.skipped.push((sync_id.clone(), reason));
                        continue;
                    }
                };
                let remote = &remote;
                // Idempotent re-apply: the same Conflict plan
                // applied twice must not insert a second copy.
                // Identity is the full content hash (title
                // normalised back from the conflict-copy name,
                // notebook by name): same name+body with
                // different tags/pin/reminder/attachments is a
                // different remote version and must insert, not
                // dedupe away.
                let prefix = format!("{sync_id}-conflict-");
                let remote_hash =
                    note_content_hash(remote, remote_notebooks.get(sync_id).map(String::as_str));
                let existing = known_ids
                    .iter()
                    .filter(|(_, v)| v.starts_with(&prefix))
                    .map(|(k, _)| *k)
                    .find(|id| {
                        store.note(*id).is_some_and(|n| {
                            if n.title != *conflict_copy_name {
                                return false;
                            }
                            let mut normalised = n.clone();
                            normalised.title = remote.title.clone();
                            let notebook_name = normalised
                                .notebook_id
                                .and_then(|nb| store.notebooks.iter().find(|b| b.id == nb))
                                .map(|b| b.name.as_str());
                            note_content_hash(&normalised, notebook_name) == remote_hash
                        })
                    });
                if let Some(existing_id) = existing {
                    report.conflicts.push((sync_id.clone(), existing_id));
                    continue;
                }
                let id = insert_remote(
                    store,
                    remote,
                    conflict_copy_name,
                    remote_notebooks.get(sync_id),
                    now,
                );
                known_ids.insert(id, format!("{sync_id}-conflict-{id}"));
                report.conflicts.push((sync_id.clone(), id));
            }
            MergeAction::Push(_)
            | MergeAction::PushDelete(_)
            | MergeAction::Converged(_)
            | MergeAction::Unchanged(_) => {}
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::demo_store;

    fn manifest(device: &str, recs: &[(&str, &str, bool)]) -> SyncManifest {
        SyncManifest {
            device_id: device.into(),
            generated_at: 100,
            records: recs
                .iter()
                .map(|(id, hash, deleted)| {
                    (
                        id.to_string(),
                        SyncRecord {
                            sync_id: id.to_string(),
                            content_hash: format!("{hash:0>64}"),
                            updated_at: 100,
                            deleted: *deleted,
                            clock: BTreeMap::new(),
                            attachment_hashes: Vec::new(),
                        },
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn clocks_order_causality() {
        let a: VectorClock = [("laptop".into(), 2)].into();
        let b: VectorClock = [("laptop".into(), 3)].into();
        let c: VectorClock = [("phone".into(), 1)].into();
        assert_eq!(compare_clocks(&a, &b), ClockOrder::Before);
        assert_eq!(compare_clocks(&a, &c), ClockOrder::Concurrent);
        assert_eq!(compare_clocks(&a, &a), ClockOrder::Equal);
        assert_eq!(merge_clocks(&a, &c).len(), 2);
    }

    #[test]
    fn manifest_round_trip_and_strictness() {
        let store = demo_store(1_700_000_000);
        let m = build_manifest(&store, "laptop", &BTreeMap::new(), None, 1_700_000_100);
        assert!(!m.records.is_empty());
        let text = serialize_manifest(&m);
        assert_eq!(parse_manifest(&text).unwrap(), m);
        assert!(parse_manifest("nope\n").is_err());
        assert!(parse_manifest(&text.replace("record\t", "record\tbad\t")).is_err());
        // Rebuild unchanged: clocks must not bump.
        let known: BTreeMap<u64, String> = store
            .notes
            .iter()
            .map(|n| (n.id, mint_sync_id("laptop", n.id)))
            .collect();
        let m2 = build_manifest(&store, "laptop", &known, Some(&m), 1_700_000_200);
        assert_eq!(m2.records, m.records);
    }

    #[test]
    fn tombstones_and_merge_matrix() {
        let base = manifest(
            "laptop",
            &[
                ("a", "aa", false),
                ("b", "bb", false),
                ("c", "cc", false),
                ("d", "dd", false),
            ],
        );
        let local = manifest(
            "laptop",
            &[
                ("a", "aa", false),
                ("b", "b2", false),
                ("c", "c2", false),
                ("d", "dd", true),
                ("e", "ee", false),
            ],
        );
        let remote = manifest(
            "phone",
            &[
                ("a", "aa", false),
                ("b", "bb", false),
                ("c", "c3", false),
                ("d", "d2", false),
                ("f", "ff", false),
            ],
        );
        let titles: BTreeMap<String, String> = [("c".into(), "Trip plan".into())].into();
        let plan = plan_merge(&base, &local, &remote, &titles, "2026-12-16");
        assert!(plan.contains(&MergeAction::Unchanged("a".into())));
        assert!(plan.contains(&MergeAction::Push("b".into())));
        assert!(plan.contains(&MergeAction::Conflict {
            sync_id: "c".into(),
            conflict_copy_name: "Trip plan (conflict from phone 2026-12-16)".into(),
        }));
        // delete (local) vs edit (remote) = conflict, never silent.
        assert!(plan
            .iter()
            .any(|a| matches!(a, MergeAction::Conflict { sync_id, .. } if sync_id == "d")));
        assert!(plan.contains(&MergeAction::Push("e".into())));
        assert!(plan.contains(&MergeAction::Pull("f".into())));
    }

    #[test]
    fn delete_vs_delete_converges_and_manifest_escapes_are_strict() {
        // Both sides deleted, tombstones carry different hashes.
        let base = manifest("laptop", &[("a", "aa", false)]);
        let local = manifest("laptop", &[("a", "a1", true)]);
        let remote = manifest("phone", &[("a", "a2", true)]);
        let plan = plan_merge(&base, &local, &remote, &BTreeMap::new(), "2026-12-17");
        assert_eq!(plan, vec![MergeAction::Converged("a".into())]);

        // Device ids containing the clock field's structural
        // characters round-trip instead of corrupting the clock.
        let mut m = manifest("lap,top=1", &[("a", "aa", false)]);
        m.records.get_mut("a").unwrap().clock =
            [("lap,top=1".into(), 3), ("phone".into(), 1)].into();
        m.records.get_mut("a").unwrap().attachment_hashes = vec!["b".repeat(64)];
        assert_eq!(parse_manifest(&serialize_manifest(&m)).unwrap(), m);

        // Strictness: malformed attachment hash and duplicate clock
        // device are errors, not silently accepted records.
        let text = serialize_manifest(&m);
        assert!(parse_manifest(&text.replace(&"b".repeat(64), "not-a-hash")).is_err());
        let dup = text.replace("phone=1", "lap\\,top\\=1=9");
        assert!(parse_manifest(&dup).is_err());
    }

    #[test]
    fn apply_plan_pull_delete_conflict() {
        let mut store = Store::new();
        let local = store.create_note("Trip plan", "local edit", None, 100);
        let gone = store.create_note("Gone", "x", None, 100);
        let mut known: BTreeMap<u64, String> = [(local, "a".into()), (gone, "b".into())].into();
        let mut remote_store = Store::new();
        let r1 = remote_store.create_note("Trip plan", "remote edit", None, 200);
        let r2 = remote_store.create_note("Fresh", "from phone", None, 200);
        let remote_notes: BTreeMap<String, Note> = [
            ("a".into(), remote_store.note(r1).unwrap().clone()),
            ("c".into(), remote_store.note(r2).unwrap().clone()),
        ]
        .into();
        let notebooks: BTreeMap<String, String> = [("c".into(), "Work".into())].into();
        let plan = vec![
            MergeAction::Conflict {
                sync_id: "a".into(),
                conflict_copy_name: "Trip plan (conflict from phone 2026-12-17)".into(),
            },
            MergeAction::PullDelete("b".into()),
            MergeAction::Pull("c".into()),
            MergeAction::Pull("missing".into()),
            MergeAction::Push("a".into()),
        ];
        let report = apply_merge_plan(
            &mut store,
            &mut known,
            &plan,
            &remote_notes,
            &notebooks,
            300,
        );
        assert_eq!(report.pulled, vec!["c".to_string()]);
        assert_eq!(report.pull_deleted, vec!["b".to_string()]);
        assert_eq!(report.conflicts.len(), 1);
        assert_eq!(report.skipped.len(), 1);
        // Local kept, conflict copy inserted + tracked, delete trashed not purged.
        assert_eq!(store.note(local).unwrap().body, "local edit");
        let copy = store.note(report.conflicts[0].1).unwrap();
        assert_eq!(copy.body, "remote edit");
        assert!(copy.title.contains("conflict from phone"));
        assert!(known[&copy.id].starts_with("a-conflict-"));
        assert!(store.note(gone).unwrap().trashed);
        // Pulled note filed under a created Work notebook, tracked.
        let fresh = store.notes.iter().find(|n| n.title == "Fresh").unwrap();
        assert_eq!(known[&fresh.id], "c");
        assert_eq!(
            store.notebook(fresh.notebook_id.unwrap()).unwrap().name,
            "Work"
        );
        // Pull over a known note snapshots then overwrites in place.
        let plan2 = vec![MergeAction::Pull("a".into())];
        let report2 = apply_merge_plan(
            &mut store,
            &mut known,
            &plan2,
            &remote_notes,
            &BTreeMap::new(),
            400,
        );
        assert_eq!(report2.pulled, vec!["a".to_string()]);
        assert_eq!(store.note(local).unwrap().body, "remote edit");
        assert!(!store.revisions_for(local).is_empty());
    }
    #[test]
    fn manifest_rejects_traversal_ids_and_device_anomalies() {
        let store = demo_store(1_700_000_000);
        let m = build_manifest(&store, "laptop", &BTreeMap::new(), None, 1_700_000_100);
        let text = serialize_manifest(&m);
        // Traversal / unsafe sync ids never enter the model.
        for bad in [
            "../escape",
            "..\\escape",
            "/abs",
            ".hidden",
            "a/b",
            "a b",
            "",
        ] {
            let mutated = text.replacen(
                &format!("record\t{}", m.records.keys().next().unwrap()),
                &format!("record\t{bad}"),
                1,
            );
            assert!(
                parse_manifest(&mutated).is_err(),
                "accepted sync_id {bad:?}"
            );
        }
        // Missing device record, duplicate device record, and a
        // record before the device record are all errors.
        let no_device: String = text
            .lines()
            .filter(|l| !l.starts_with("device\t"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(parse_manifest(&no_device).is_err());
        let dup_device = text.replacen(
            "device\tlaptop\t1700000100\n",
            "device\tlaptop\t1700000100\ndevice\tphone\t1700000100\n",
            1,
        );
        assert!(parse_manifest(&dup_device).is_err());
        // Duplicate attachment hashes are rejected.
        let mut m2 = manifest("laptop", &[("a", "aa", false)]);
        m2.records.get_mut("a").unwrap().attachment_hashes = vec!["b".repeat(64), "b".repeat(64)];
        assert!(parse_manifest(&serialize_manifest(&m2)).is_err());
    }

    #[test]
    fn manifest_roundtrips_duplicate_attachment_content_and_minted_ids() {
        // Two copies of the same file: build_manifest dedupes the
        // hash list so parse_manifest accepts its own output.
        let mut store = Store::new();
        let id = store.create_note("N", "body", None, 100);
        let hash = "b".repeat(64);
        store.add_attachment(id, "a.png", 3, Some(hash.clone()), "attachments/a.png", 100);
        store.add_attachment(id, "b.png", 3, Some(hash), "attachments/b.png", 100);
        let m = build_manifest(&store, "laptop", &BTreeMap::new(), None, 200);
        let parsed = parse_manifest(&serialize_manifest(&m)).unwrap();
        assert_eq!(
            parsed
                .records
                .values()
                .next()
                .unwrap()
                .attachment_hashes
                .len(),
            1
        );
        // Minted ids always satisfy the grammar, even for symbol-
        // only or overlong device ids.
        for device in ["!!!", "", &"x".repeat(500), "-a-"] {
            let minted = mint_sync_id(device, 42);
            assert!(valid_sync_id(&minted), "minted {minted:?} for {device:?}");
        }
    }

    #[test]
    fn clock_increment_and_tombstone_retention_saturate() {
        let mut store = Store::new();
        let id = store.create_note("N", "body", None, 100);
        let known: BTreeMap<u64, String> = [(id, "laptop-1".into())].into();
        let mut previous = build_manifest(&store, "laptop", &known, None, 100);
        previous
            .records
            .get_mut("laptop-1")
            .unwrap()
            .clock
            .insert("laptop".into(), u64::MAX);
        previous.records.get_mut("laptop-1").unwrap().content_hash = "0".repeat(64);
        // Changed note with a maxed clock: saturates, never panics.
        let rebuilt = build_manifest(&store, "laptop", &known, Some(&previous), 200);
        assert_eq!(rebuilt.records["laptop-1"].clock["laptop"], u64::MAX);
        // Tombstone with extreme timestamps: retention arithmetic
        // saturates instead of overflowing.
        let empty = Store::new();
        let mut prev_tomb = previous.clone();
        prev_tomb.records.get_mut("laptop-1").unwrap().deleted = true;
        prev_tomb.records.get_mut("laptop-1").unwrap().updated_at = i64::MIN;
        let kept = build_manifest(
            &empty,
            "laptop",
            &BTreeMap::new(),
            Some(&prev_tomb),
            i64::MAX,
        );
        assert!(kept.records.is_empty(), "ancient tombstone expired");
    }

    #[test]
    fn apply_conflict_is_idempotent_and_remote_is_validated() {
        let mut store = Store::new();
        let local = store.create_note("Trip", "local", None, 100);
        let mut known: BTreeMap<u64, String> = [(local, "a".into())].into();
        let mut remote_store = Store::new();
        let r = remote_store.create_note("Trip", "remote", None, 200);
        // Remote attachment id deliberately collides with a local
        // id; apply must reassign, keeping store ids unique.
        remote_store.add_attachment(r, "x.png", 3, None, "attachments/x.png", 200);
        if let Some(n) = remote_store.notes.iter_mut().find(|n| n.id == r) {
            n.attachments[0].id = local;
        }
        let remote_notes: BTreeMap<String, Note> =
            [("a".into(), remote_store.note(r).unwrap().clone())].into();
        let plan = vec![MergeAction::Conflict {
            sync_id: "a".into(),
            conflict_copy_name: "Trip (conflict from phone 2026-12-17)".into(),
        }];
        let first = apply_merge_plan(
            &mut store,
            &mut known,
            &plan,
            &remote_notes,
            &BTreeMap::new(),
            300,
        );
        let count_after_first = store.notes.len();
        let second = apply_merge_plan(
            &mut store,
            &mut known,
            &plan,
            &remote_notes,
            &BTreeMap::new(),
            400,
        );
        assert_eq!(store.notes.len(), count_after_first, "no duplicate copy");
        assert_eq!(first.conflicts, second.conflicts);
        // Attachment ids unique across the whole store.
        let mut ids: Vec<u64> = store
            .notes
            .iter()
            .flat_map(|n| n.attachments.iter().map(|a| a.id))
            .collect();
        ids.sort();
        ids.dedup();
        let total: usize = store.notes.iter().map(|n| n.attachments.len()).sum();
        assert_eq!(ids.len(), total);
        assert!(!ids.contains(&local));

        // Unsafe remote attachment path: note pulls with the
        // unsafe record stripped (never registered, store stays
        // reloadable); oversized body still skips whole-note.
        let mut evil_store = Store::new();
        let e = evil_store.create_note("Trip", "evil", None, 200);
        evil_store.add_attachment(e, "x.png", 3, None, "../escape.png", 200);
        let evil: BTreeMap<String, Note> =
            [("a".into(), evil_store.note(e).unwrap().clone())].into();
        let report = apply_merge_plan(
            &mut store,
            &mut known,
            &[MergeAction::Pull("a".into())],
            &evil,
            &BTreeMap::new(),
            500,
        );
        assert_eq!(report.pulled.len(), 1);
        assert_eq!(store.note(local).unwrap().body, "evil");
        assert!(store.note(local).unwrap().attachments.is_empty());
    }

    #[test]
    fn conflict_copy_name_fits_store_title_cap() {
        let long = "é".repeat(4_096); // 8192 bytes, multibyte
        let name = conflict_copy_name(&long, "laptop", "2026-12-18");
        assert!(name.len() <= MAX_REMOTE_TITLE_BYTES, "{}", name.len());
        assert!(name.ends_with("(conflict from laptop 2026-12-18)"));
        assert_eq!(
            conflict_copy_name("Trip", "laptop", "2026-12-18"),
            "Trip (conflict from laptop 2026-12-18)"
        );
        assert!(
            conflict_copy_name("  ", "laptop", "2026-12-18").starts_with("Untitled note (conflict")
        );
    }

    #[test]
    fn chief1741_causal_dominance_is_not_a_conflict() {
        // Both sides changed vs base, but one vector clock dominates:
        // the dominated side is an ancestor (edit propagated via a
        // third device), so the dominating side wins outright.
        // Concurrent or equal clocks with different content still
        // conflict; clocks never pick a winner by timestamp.
        let rec = |hash: &str, deleted: bool, clock: &[(&str, u64)]| SyncRecord {
            sync_id: "a".into(),
            content_hash: format!("{hash:0>64}"),
            updated_at: 100,
            deleted,
            clock: clock.iter().map(|(d, n)| (d.to_string(), *n)).collect(),
            attachment_hashes: Vec::new(),
        };
        let man = |device: &str, r: SyncRecord| SyncManifest {
            device_id: device.into(),
            generated_at: 100,
            records: [("a".to_string(), r)].into(),
        };
        let base = man("laptop", rec("aa", false, &[("laptop", 1)]));
        // Remote dominates local (saw laptop:2, then phone edited).
        let local = man("laptop", rec("a1", false, &[("laptop", 2)]));
        let remote = man("phone", rec("a2", false, &[("laptop", 2), ("phone", 1)]));
        assert_eq!(
            plan_merge(&base, &local, &remote, &BTreeMap::new(), "2026-12-21"),
            vec![MergeAction::Pull("a".into())]
        );
        // Local dominates remote.
        assert_eq!(
            plan_merge(&base, &remote, &local, &BTreeMap::new(), "2026-12-21"),
            vec![MergeAction::Push("a".into())]
        );
        // Dominating delete vs dominated edit: delete wins, no copy.
        let local_del = man("laptop", rec("a1", true, &[("laptop", 2), ("phone", 1)]));
        let remote_edit = man("phone", rec("a2", false, &[("phone", 1)]));
        assert_eq!(
            plan_merge(
                &base,
                &local_del,
                &remote_edit,
                &BTreeMap::new(),
                "2026-12-21"
            ),
            vec![MergeAction::PushDelete("a".into())]
        );
        let remote_del = man("phone", rec("a2", true, &[("laptop", 2), ("phone", 1)]));
        assert_eq!(
            plan_merge(&base, &local, &remote_del, &BTreeMap::new(), "2026-12-21"),
            vec![MergeAction::PullDelete("a".into())]
        );
        // Concurrent clocks: still a conflict.
        let conc_local = man("laptop", rec("a1", false, &[("laptop", 2)]));
        let conc_remote = man("phone", rec("a2", false, &[("laptop", 1), ("phone", 1)]));
        assert!(matches!(
            plan_merge(
                &base,
                &conc_local,
                &conc_remote,
                &BTreeMap::new(),
                "2026-12-21"
            )[..],
            [MergeAction::Conflict { .. }]
        ));
        // Equal clocks, different content (fork/corruption): conflict.
        let eq_remote = man("phone", rec("a2", false, &[("laptop", 2)]));
        assert!(matches!(
            plan_merge(
                &base,
                &conc_local,
                &eq_remote,
                &BTreeMap::new(),
                "2026-12-21"
            )[..],
            [MergeAction::Conflict { .. }]
        ));
        // Empty clocks (pre-clock manifests): conflict, never a guess.
        let empty_local = man("laptop", rec("a1", false, &[]));
        let empty_remote = man("phone", rec("a2", false, &[]));
        assert!(matches!(
            plan_merge(
                &base,
                &empty_local,
                &empty_remote,
                &BTreeMap::new(),
                "2026-12-21"
            )[..],
            [MergeAction::Conflict { .. }]
        ));
    }

    #[test]
    fn chief1741_conflict_copy_dedupe_compares_full_content() {
        // Same conflict-copy name + body but different tags is a
        // different remote version: it must insert, not dedupe away.
        // A truly identical re-apply still dedupes.
        let mut store = Store::new();
        let local = store.create_note("Trip plan", "local edit", None, 100);
        let mut known: BTreeMap<u64, String> = [(local, "a".into())].into();
        let mut remote_store = Store::new();
        let r1 = remote_store.create_note("Trip plan", "remote edit", None, 200);
        remote_store.add_tag(r1, "work", 200);
        let plan = vec![MergeAction::Conflict {
            sync_id: "a".into(),
            conflict_copy_name: "Trip plan (conflict from phone 2026-12-21)".into(),
        }];
        let notes1: BTreeMap<String, Note> =
            [("a".into(), remote_store.note(r1).unwrap().clone())].into();
        let rep1 = apply_merge_plan(
            &mut store,
            &mut known,
            &plan,
            &notes1,
            &BTreeMap::new(),
            300,
        );
        assert_eq!(rep1.conflicts.len(), 1);
        // Identical re-apply: deduped.
        let rep2 = apply_merge_plan(
            &mut store,
            &mut known,
            &plan,
            &notes1,
            &BTreeMap::new(),
            400,
        );
        assert_eq!(rep2.conflicts, rep1.conflicts);
        // Same name/body, extra tag + pinned: new copy, nothing lost.
        let mut changed = remote_store.note(r1).unwrap().clone();
        changed.tags = vec!["personal".into(), "work".into()];
        changed.pinned = true;
        let notes2: BTreeMap<String, Note> = [("a".into(), changed)].into();
        let rep3 = apply_merge_plan(
            &mut store,
            &mut known,
            &plan,
            &notes2,
            &BTreeMap::new(),
            500,
        );
        assert_eq!(rep3.conflicts.len(), 1);
        assert_ne!(rep3.conflicts[0].1, rep1.conflicts[0].1);
        let copy = store.note(rep3.conflicts[0].1).unwrap();
        assert_eq!(copy.tags, vec!["personal".to_string(), "work".to_string()]);
        assert!(copy.pinned);
    }
}
