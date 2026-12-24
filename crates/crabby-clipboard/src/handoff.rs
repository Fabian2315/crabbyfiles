//! Leap-12 cross-device handoff planning: how a set of
//! clipboard entries would move to another device over a
//! constrained channel (QR codes shown to a camera, a
//! BLE/NFC-style small-packet link, a file drop, or a
//! LAN transfer), planned *before* anything is sent.
//!
//! `syncproto` plans ongoing replica sync (vector
//! clocks, deltas); this module plans a one-shot,
//! user-initiated handoff: channel capability profiles,
//! entry selection under a byte budget with priority
//! ordering, chunking into channel-sized frames with
//! per-frame checksums, a manifest the receiver can
//! Privacy: sensitive entries/inputs are refused or
//! excluded-and-uncounted in every path here.
//! Hostile-input caps + checked arithmetic; no panics.

use crate::bundle::{crc32, fnv1a64};
use crate::model::{Entry, History};
use std::collections::HashSet;

/// Entries considered per plan.
pub const MAX_HANDOFF_ENTRIES: usize = 1_000;
/// Frames per plan.
pub const MAX_HANDOFF_FRAMES: usize = 4_096;
/// Byte budget for entry text charged before the
/// sensitivity scan when planning over the whole history.
pub const MAX_HANDOFF_SCAN_BYTES: usize = 4 << 20;
/// Received-index list length accepted for resume.
pub const MAX_RECEIVED_INDICES: usize = 8_192;
/// Largest single frame payload any channel allows.
pub const MAX_FRAME_BYTES: usize = 256 * 1024;

/// A constrained channel a handoff could travel over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandoffChannel {
    /// QR codes displayed and scanned one by one.
    QrCodes,
    /// Small-packet radio link (BLE/NFC-style).
    SmallPacket,
    /// A file the user carries across.
    FileDrop,
    /// Direct local-network transfer.
    Lan,
}

impl HandoffChannel {
    pub fn token(self) -> &'static str {
        match self {
            HandoffChannel::QrCodes => "qr",
            HandoffChannel::SmallPacket => "small-packet",
            HandoffChannel::FileDrop => "file",
            HandoffChannel::Lan => "lan",
        }
    }
    pub fn from_token(token: &str) -> Option<HandoffChannel> {
        match token {
            "qr" => Some(HandoffChannel::QrCodes),
            "small-packet" => Some(HandoffChannel::SmallPacket),
            "file" => Some(HandoffChannel::FileDrop),
            "lan" => Some(HandoffChannel::Lan),
            _ => None,
        }
    }
    pub const ALL: [HandoffChannel; 4] = [
        HandoffChannel::QrCodes,
        HandoffChannel::SmallPacket,
        HandoffChannel::FileDrop,
        HandoffChannel::Lan,
    ];
    /// Usable payload bytes per frame after the channel's
    /// own framing (QR byte-mode at medium ECC, BLE ATT
    /// payload, conservative file/LAN blocks).
    pub fn frame_payload_bytes(self) -> usize {
        match self {
            HandoffChannel::QrCodes => 1_024,
            HandoffChannel::SmallPacket => 512,
            HandoffChannel::FileDrop => 64 * 1024,
            HandoffChannel::Lan => 16 * 1024,
        }
    }
    /// Total payload ceiling for one handoff offer.
    pub fn total_budget_bytes(self) -> u64 {
        match self {
            HandoffChannel::QrCodes => 64 * 1024,
            HandoffChannel::SmallPacket => 256 * 1024,
            HandoffChannel::FileDrop => 16 * 1024 * 1024,
            HandoffChannel::Lan => 8 * 1024 * 1024,
        }
    }
    /// Rough frames-per-second a human/transport sustains,
    /// for duration estimates (planning only).
    pub fn frames_per_second(self) -> f64 {
        match self {
            HandoffChannel::QrCodes => 0.5,
            HandoffChannel::SmallPacket => 20.0,
            HandoffChannel::FileDrop => 100.0,
            HandoffChannel::Lan => 200.0,
        }
    }
}

/// Per-frame overhead this planner adds (index, total,
/// checksum, entry id) in bytes.
pub const FRAME_OVERHEAD_BYTES: usize = 24;

/// Why an entry was left out of a plan. Sensitive
/// entries have no variant: they are excluded silently
/// and never counted, so the plan cannot reveal them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkipReason {
    OverBudget,
    TooLargeForChannel,
    FrameLimit,
}

impl SkipReason {
    pub fn label(self) -> &'static str {
        match self {
            SkipReason::OverBudget => "over-budget",
            SkipReason::TooLargeForChannel => "too-large-for-channel",
            SkipReason::FrameLimit => "frame-limit",
        }
    }
}

/// One entry's place in a handoff plan. No content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedEntry {
    pub id: u64,
    pub bytes: usize,
    pub frames: usize,
    /// FNV-1a of the entry text (integrity, not auth).
    pub checksum: u64,
    pub pinned: bool,
}

/// A complete handoff plan (manifest).
#[derive(Clone, Debug, PartialEq)]
pub struct HandoffPlan {
    pub channel: HandoffChannel,
    pub entries: Vec<PlannedEntry>,
    /// (entry id, reason) for non-sensitive entries left out.
    pub skipped: Vec<(u64, SkipReason)>,
    pub total_payload_bytes: u64,
    pub total_frames: usize,
    /// Bytes on the wire including per-frame overhead.
    pub wire_bytes: u64,
    pub estimated_seconds: f64,
    /// Offer expiry (unix); frames after this are stale.
    pub expires_unix: i64,
    /// Manifest checksum over the channel, expiry, entry
    /// ids/sizes/frame counts/checksums, the skipped list,
    /// wire bytes, estimate, and truncation flag:
    /// extending the expiry, swapping the channel, or
    /// fabricating a skipped entry after planning breaks
    /// it. (Sensitive entries are never in `skipped`, so
    /// binding it cannot reveal one.)
    pub manifest_checksum: u64,
    pub truncated: bool,
}

impl HandoffPlan {
    pub fn summary(&self) -> String {
        format!(
            "{} entr{} via {}: {} frame(s), {} payload byte(s), ~{:.0}s, {} skipped",
            self.entries.len(),
            if self.entries.len() == 1 { "y" } else { "ies" },
            self.channel.token(),
            self.total_frames,
            self.total_payload_bytes,
            self.estimated_seconds,
            self.skipped.len()
        )
    }
    /// Is the offer still fresh at `now_unix`?
    pub fn is_fresh(&self, now_unix: i64) -> bool {
        now_unix <= self.expires_unix
    }
}

fn frames_for(bytes: usize, channel: HandoffChannel) -> usize {
    let payload = channel.frame_payload_bytes().max(1);
    bytes.div_ceil(payload).max(1)
}

fn manifest_checksum(plan: &HandoffPlan) -> u64 {
    let mut material = Vec::new();
    material.extend_from_slice(plan.channel.token().as_bytes());
    material.extend_from_slice(&plan.expires_unix.to_le_bytes());
    for entry in &plan.entries {
        material.extend_from_slice(&entry.id.to_le_bytes());
        material.extend_from_slice(&(entry.bytes as u64).to_le_bytes());
        material.extend_from_slice(&(entry.frames as u64).to_le_bytes());
        material.extend_from_slice(&entry.checksum.to_le_bytes());
        material.push(u8::from(entry.pinned));
    }
    // The rest of the manifest is bound too: a forged
    // skipped list could claim a secret was considered
    // and skipped, and understated wire/estimate figures
    // mislead the sending UI.
    material.extend_from_slice(&(plan.skipped.len() as u64).to_le_bytes());
    for (id, reason) in &plan.skipped {
        material.extend_from_slice(&id.to_le_bytes());
        material.extend_from_slice(reason.label().as_bytes());
    }
    material.extend_from_slice(&plan.wire_bytes.to_le_bytes());
    material.extend_from_slice(&plan.estimated_seconds.to_bits().to_le_bytes());
    material.push(u8::from(plan.truncated));
    fnv1a64(&material)
}

/// Plan a handoff of the given entry ids (empty = all
/// non-sensitive entries, newest first). Selection is
/// priority-ordered: explicitly requested order is
/// honoured, otherwise pinned first then newest. The
/// channel budget and frame cap bound the plan;
/// overflow entries are reported as skipped with a
/// reason. Sensitive entries are excluded silently —
/// even when explicitly requested by id, so the plan
/// cannot confirm a secret exists.
pub fn plan_handoff(
    history: &History,
    ids: &[u64],
    channel: HandoffChannel,
    ttl_secs: i64,
    now_unix: i64,
) -> Result<HandoffPlan, String> {
    if ids.len() > MAX_HANDOFF_ENTRIES {
        return Err(format!(
            "{} ids requested; the limit is {MAX_HANDOFF_ENTRIES}",
            ids.len()
        ));
    }
    if !(0..=7 * 24 * 3600).contains(&ttl_secs) {
        return Err("handoff ttl must be within 0..=604800 seconds".into());
    }
    let ttl = ttl_secs;
    let mut candidates: Vec<&Entry> = Vec::new();
    let mut scan_truncated = false;
    if ids.is_empty() {
        // Charge entry text before the sensitivity scan
        // (flag-set sensitive entries are O(1)): a forged
        // history must not make planning scan unbounded
        // text or collect unbounded candidates. Stopping
        // early is reported as truncation.
        let mut charged = 0usize;
        let mut seen_ids: HashSet<u64> = HashSet::new();
        let mut all: Vec<&Entry> = Vec::new();
        for entry in &history.entries {
            if entry.sensitive {
                continue;
            }
            if entry.text.len() > crate::model::MAX_ENTRY_BYTES
                || charged.saturating_add(entry.text.len()) > MAX_HANDOFF_SCAN_BYTES
                || all.len() >= MAX_HANDOFF_ENTRIES * 5
            {
                scan_truncated = true;
                break;
            }
            charged = charged.saturating_add(entry.text.len());
            // A duplicate-id history must not produce a
            // plan its own frame builder rejects: first
            // copy of an id wins, as history.get resolves.
            if !entry.is_sensitive() && seen_ids.insert(entry.id) {
                all.push(entry);
            }
        }
        // Pinned first (stable), then newest first as stored.
        all.sort_by_key(|e| !e.pinned);
        candidates = all;
    } else {
        let mut seen: HashSet<u64> = HashSet::new();
        for id in ids {
            if !seen.insert(*id) {
                continue;
            }
            if let Some(entry) = history.get(*id) {
                // Length first: an over-cap hand-built
                // entry is silently absent like a sensitive
                // one, never sensitivity-scanned whole.
                if entry.text.len() <= crate::model::MAX_ENTRY_BYTES && !entry.is_sensitive() {
                    candidates.push(entry);
                }
            }
            // Unknown or sensitive ids are silently
            // absent: distinguishing them would leak.
        }
    }
    let mut plan = HandoffPlan {
        channel,
        entries: Vec::new(),
        skipped: Vec::new(),
        total_payload_bytes: 0,
        total_frames: 0,
        wire_bytes: 0,
        estimated_seconds: 0.0,
        expires_unix: now_unix.saturating_add(ttl),
        manifest_checksum: 0,
        truncated: scan_truncated,
    };
    let budget = channel.total_budget_bytes();
    for (index, entry) in candidates.iter().enumerate() {
        if index >= MAX_HANDOFF_ENTRIES {
            plan.truncated = true;
            break;
        }
        // An empty/whitespace hand-built entry, or id 0,
        // is not a model entry and `validate_plan`
        // refuses it; never plan one (silently absent,
        // like sensitive/unknown ids).
        if entry.id == 0 || entry.text.trim().is_empty() {
            continue;
        }
        let bytes = entry.text.len();
        if bytes as u64 > budget {
            plan.skipped
                .push((entry.id, SkipReason::TooLargeForChannel));
            continue;
        }
        let frames = frames_for(bytes, channel);
        if plan.total_frames.saturating_add(frames) > MAX_HANDOFF_FRAMES {
            plan.skipped.push((entry.id, SkipReason::FrameLimit));
            continue;
        }
        let new_total = plan
            .total_payload_bytes
            .checked_add(bytes as u64)
            .ok_or("handoff size overflow")?;
        if new_total > budget {
            plan.skipped.push((entry.id, SkipReason::OverBudget));
            continue;
        }
        plan.total_payload_bytes = new_total;
        plan.total_frames += frames;
        plan.entries.push(PlannedEntry {
            id: entry.id,
            bytes,
            frames,
            checksum: fnv1a64(entry.text.as_bytes()),
            pinned: entry.pinned,
        });
    }
    plan.wire_bytes = plan
        .total_payload_bytes
        .saturating_add((plan.total_frames as u64).saturating_mul(FRAME_OVERHEAD_BYTES as u64));
    plan.estimated_seconds = plan.total_frames as f64 / channel.frames_per_second();
    plan.manifest_checksum = manifest_checksum(&plan);
    Ok(plan)
}

/// A plan is caller-supplied data (all fields are pub, and
/// a received manifest is hostile until checked), so every
/// consumer re-validates the invariants `plan_handoff`
/// establishes: entry/frame caps, no duplicate entries,
/// per-entry frame counts matching the channel chunking,
/// totals matching the entries, payload within the channel
/// budget, and the manifest checksum. Without this a
/// forged `total_frames` forced unbounded allocation in
/// `plan_resume` and `verify_frames` reassembled orders of
/// magnitude more than the channel budget.
fn validate_plan(plan: &HandoffPlan) -> Result<(), String> {
    if plan.entries.len() > MAX_HANDOFF_ENTRIES {
        return Err("plan exceeds the entry limit".into());
    }
    if plan.total_frames > MAX_HANDOFF_FRAMES {
        return Err("plan exceeds the frame limit".into());
    }
    let mut seen: HashSet<u64> = HashSet::new();
    let mut frames = 0usize;
    let mut bytes = 0u64;
    for entry in &plan.entries {
        if entry.id == 0 {
            return Err("plan lists entry 0".into());
        }
        if !seen.insert(entry.id) {
            return Err(format!("plan lists entry {} twice", entry.id));
        }
        // A planned entry is one model entry: empty, or
        // past the model cap, is forged however consistent
        // its totals, frame count and checksum are (the
        // channel budget alone allows a 256 KiB+ entry on
        // FileDrop/LAN, and `plan_handoff` never plans
        // either shape).
        if entry.bytes == 0 || entry.bytes > crate::model::MAX_ENTRY_BYTES {
            return Err(format!(
                "entry {} declares {} bytes, outside 1..={}",
                entry.id,
                entry.bytes,
                crate::model::MAX_ENTRY_BYTES
            ));
        }
        if entry.frames != frames_for(entry.bytes, plan.channel) {
            return Err(format!(
                "entry {} frame count does not match channel chunking",
                entry.id
            ));
        }
        frames = frames
            .checked_add(entry.frames)
            .ok_or("plan frame count overflow")?;
        bytes = bytes
            .checked_add(entry.bytes as u64)
            .ok_or("plan size overflow")?;
    }
    if frames != plan.total_frames {
        return Err("plan frame total does not match its entries".into());
    }
    if bytes != plan.total_payload_bytes {
        return Err("plan payload total does not match its entries".into());
    }
    if bytes > plan.channel.total_budget_bytes() {
        return Err("plan payload exceeds the channel budget".into());
    }
    if plan.skipped.len() > MAX_HANDOFF_ENTRIES {
        return Err("plan skipped list exceeds the entry limit".into());
    }
    let mut skipped_seen: HashSet<u64> = HashSet::new();
    for (id, _) in &plan.skipped {
        if seen.contains(id) || !skipped_seen.insert(*id) {
            return Err(format!("plan lists entry {id} as both planned and skipped"));
        }
    }
    // Derived figures must be the ones planning computes,
    // not caller-supplied understatements.
    let wire = plan
        .total_payload_bytes
        .saturating_add((plan.total_frames as u64).saturating_mul(FRAME_OVERHEAD_BYTES as u64));
    if plan.wire_bytes != wire {
        return Err("plan wire bytes do not match its entries".into());
    }
    let estimated = plan.total_frames as f64 / plan.channel.frames_per_second();
    if plan.estimated_seconds.to_bits() != estimated.to_bits() {
        return Err("plan time estimate does not match its entries".into());
    }
    if plan.manifest_checksum != manifest_checksum(plan) {
        return Err("plan manifest checksum mismatch".into());
    }
    Ok(())
}

/// One frame of an entry's payload.
#[derive(Clone, PartialEq, Eq)]
pub struct HandoffFrame {
    /// Global frame index across the whole plan.
    pub index: usize,
    pub entry_id: u64,
    /// Frame number within the entry.
    pub part: usize,
    pub parts: usize,
    pub payload: Vec<u8>,
    /// CRC-32 of the payload (corruption check only).
    pub crc: u32,
}

/// Hand-written `Debug`: the payload is clipboard content
/// (a byte list is the same secret in another spelling)
/// and must not ride a `{:?}` into logs.
impl std::fmt::Debug for HandoffFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandoffFrame")
            .field("index", &self.index)
            .field("entry_id", &self.entry_id)
            .field("part", &self.part)
            .field("parts", &self.parts)
            .field("payload_bytes", &self.payload.len())
            .field("crc", &self.crc)
            .finish()
    }
}

/// Materialise the frames for a plan. Re-checks every
/// entry against the history: an entry that has become
/// sensitive (or vanished) since planning aborts the
/// whole materialisation rather than sending a partial
/// or unsafe set.
pub fn build_frames(
    history: &History,
    plan: &HandoffPlan,
    now_unix: i64,
) -> Result<Vec<HandoffFrame>, String> {
    if !plan.is_fresh(now_unix) {
        return Err("handoff offer has expired; plan again".into());
    }
    validate_plan(plan)?;
    let payload_size = plan.channel.frame_payload_bytes().min(MAX_FRAME_BYTES);
    let mut frames = Vec::new();
    for planned in &plan.entries {
        let Some(entry) = history.get(planned.id) else {
            return Err(format!("entry {} no longer exists", planned.id));
        };
        if entry.is_sensitive() {
            return Err("an entry became sensitive; handoff refused".into());
        }
        if fnv1a64(entry.text.as_bytes()) != planned.checksum {
            return Err(format!(
                "entry {} changed since planning; plan again",
                planned.id
            ));
        }
        // The plan's declared size/frame counts must
        // match the actual entry before any chunking: a
        // forged plan claiming 1 byte for a huge entry
        // (with its correct checksum) must not
        // materialise far past the planned budget.
        if entry.text.len() != planned.bytes {
            return Err(format!(
                "entry {} size does not match the plan; plan again",
                planned.id
            ));
        }
        let bytes = entry.text.as_bytes();
        let parts = frames_for(bytes.len(), plan.channel);
        if parts != planned.frames {
            return Err(format!(
                "entry {} frame count does not match the plan; plan again",
                planned.id
            ));
        }
        if frames.len().saturating_add(parts) > MAX_HANDOFF_FRAMES {
            return Err("plan exceeds the frame limit".into());
        }
        for part in 0..parts {
            let start = part.saturating_mul(payload_size);
            let end = start.saturating_add(payload_size).min(bytes.len());
            let payload = if start >= bytes.len() {
                Vec::new()
            } else {
                bytes[start..end].to_vec()
            };
            let crc = crc32(&payload);
            frames.push(HandoffFrame {
                index: frames.len(),
                entry_id: planned.id,
                part,
                parts,
                payload,
                crc,
            });
            if frames.len() > MAX_HANDOFF_FRAMES {
                return Err("plan exceeds the frame limit".into());
            }
        }
    }
    Ok(frames)
}

/// Verify a received frame set against a plan: every
/// frame present exactly once, CRCs intact, reassembled
/// entry checksums matching the manifest. Returns the
/// reassembled (id, text) pairs. Sensitive-looking
/// reassembled content is refused, never returned.
pub fn verify_frames(
    plan: &HandoffPlan,
    frames: &[HandoffFrame],
) -> Result<Vec<(u64, String)>, String> {
    validate_plan(plan)?;
    if frames.len() > MAX_HANDOFF_FRAMES {
        return Err("too many frames".into());
    }
    let mut seen: HashSet<usize> = HashSet::new();
    for frame in frames {
        if frame.index >= plan.total_frames {
            return Err(format!("frame index {} out of range", frame.index));
        }
        if !seen.insert(frame.index) {
            return Err(format!("duplicate frame {}", frame.index));
        }
        // Size before CRC: an oversized forged frame is
        // refused without hashing megabytes first.
        if frame.payload.len() > plan.channel.frame_payload_bytes().min(MAX_FRAME_BYTES) {
            return Err(format!("frame {} exceeds the size limit", frame.index));
        }
        if crc32(&frame.payload) != frame.crc {
            return Err(format!("frame {} failed its CRC check", frame.index));
        }
    }
    if seen.len() != plan.total_frames {
        return Err(format!(
            "{} of {} frames present",
            seen.len(),
            plan.total_frames
        ));
    }
    let mut ordered: Vec<&HandoffFrame> = frames.iter().collect();
    ordered.sort_by_key(|f| f.index);
    let mut out = Vec::new();
    let mut cursor = 0usize;
    let chunk = plan.channel.frame_payload_bytes().max(1);
    for planned in &plan.entries {
        let mut bytes = Vec::new();
        for part in 0..planned.frames {
            let frame = ordered.get(cursor).ok_or("frame set incomplete")?;
            if frame.entry_id != planned.id {
                return Err("frame entry mismatch against manifest".into());
            }
            if frame.part != part || frame.parts != planned.frames {
                return Err("frame part numbering mismatch against manifest".into());
            }
            let expected = if part + 1 == planned.frames {
                planned.bytes - part * chunk
            } else {
                chunk
            };
            if frame.payload.len() != expected {
                return Err("frame payload length mismatch against manifest".into());
            }
            bytes.extend_from_slice(&frame.payload);
            cursor += 1;
        }
        if bytes.len() != planned.bytes || fnv1a64(&bytes) != planned.checksum {
            return Err(format!("entry {} failed manifest verification", planned.id));
        }
        let text = String::from_utf8(bytes)
            .map_err(|_| format!("entry {} is not valid UTF-8", planned.id))?;
        if crate::model::looks_sensitive(&text) {
            return Err("reassembled entry looks sensitive; refused".into());
        }
        out.push((planned.id, text));
    }
    Ok(out)
}

/// Resume plan: which frame indices still need sending
/// given the receiver's received set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResumePlan {
    pub missing: Vec<usize>,
    pub received: usize,
    pub total: usize,
    /// Out-of-range indices the receiver claimed.
    pub bogus: usize,
    pub complete: bool,
}

impl ResumePlan {
    pub fn summary(&self) -> String {
        format!(
            "{}/{} frame(s) received, {} to (re)send{}",
            self.received,
            self.total,
            self.missing.len(),
            if self.bogus > 0 {
                format!(", {} bogus index claim(s)", self.bogus)
            } else {
                String::new()
            }
        )
    }
}

pub fn plan_resume(plan: &HandoffPlan, received: &[usize]) -> Result<ResumePlan, String> {
    validate_plan(plan)?;
    if received.len() > MAX_RECEIVED_INDICES {
        return Err(format!(
            "{} received indices; the limit is {MAX_RECEIVED_INDICES}",
            received.len()
        ));
    }
    let mut have: HashSet<usize> = HashSet::new();
    let mut bogus = 0usize;
    for index in received {
        if *index >= plan.total_frames {
            bogus += 1;
        } else {
            have.insert(*index);
        }
    }
    let missing: Vec<usize> = (0..plan.total_frames)
        .filter(|i| !have.contains(i))
        .collect();
    Ok(ResumePlan {
        complete: missing.is_empty(),
        received: have.len(),
        total: plan.total_frames,
        bogus,
        missing,
    })
}

/// Compare channels for the same selection: one plan per
/// channel, so a UI can show "QR: 40 codes, LAN: 1
/// frame" before the user commits.
pub fn compare_channels(
    history: &History,
    ids: &[u64],
    ttl_secs: i64,
    now_unix: i64,
) -> Result<Vec<HandoffPlan>, String> {
    HandoffChannel::ALL
        .iter()
        .map(|channel| plan_handoff(history, ids, *channel, ttl_secs, now_unix))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EntryKind, Source};

    fn history_with(entries: &[(u64, &str, bool, bool)]) -> History {
        let mut history = History::new(100);
        for (id, text, pinned, sensitive) in entries {
            history.entries.push(Entry {
                id: *id,
                text: text.to_string(),
                kind: EntryKind::Text,
                pinned: *pinned,
                created_unix: 100,
                source: Source::Manual,
                sensitive: *sensitive,
                copy_count: 1,
            });
        }
        history
    }

    #[test]
    fn plan_selects_pinned_first_and_budgets() {
        let big = "x".repeat(40_000);
        let history = history_with(&[
            (1, "small note", false, false),
            (2, &big, false, false),
            (3, "pinned note", true, false),
        ]);
        // QR budget is 64 KiB: big fits alone, ordering
        // puts pinned first.
        let plan = plan_handoff(&history, &[], HandoffChannel::QrCodes, 600, 1_000).unwrap();
        assert_eq!(plan.entries[0].id, 3);
        assert!(plan.total_payload_bytes <= HandoffChannel::QrCodes.total_budget_bytes());
        assert!(plan.is_fresh(1_600));
        assert!(!plan.is_fresh(1_601));
        assert!(plan.summary().contains("via qr"));
    }

    #[test]
    fn over_budget_and_too_large_are_skipped_with_reasons() {
        let huge = "y".repeat(70_000); // > QR total budget
        let history = history_with(&[(1, &huge, false, false), (2, "ok", false, false)]);
        let plan = plan_handoff(&history, &[], HandoffChannel::QrCodes, 60, 0).unwrap();
        assert_eq!(plan.entries.len(), 1);
        assert_eq!(plan.skipped, vec![(1, SkipReason::TooLargeForChannel)]);
        // Same entry fits a file drop.
        let plan = plan_handoff(&history, &[], HandoffChannel::FileDrop, 60, 0).unwrap();
        assert_eq!(plan.entries.len(), 2);
    }

    #[test]
    fn frames_round_trip_and_verify() {
        let text = "hello handoff ".repeat(200); // ~2800 bytes, multi-frame on QR
        let history = history_with(&[(1, &text, false, false), (2, "second", false, false)]);
        let plan = plan_handoff(&history, &[1, 2], HandoffChannel::QrCodes, 600, 0).unwrap();
        assert!(plan.total_frames > 2);
        let frames = build_frames(&history, &plan, 10).unwrap();
        assert_eq!(frames.len(), plan.total_frames);
        // Shuffled delivery still verifies.
        let mut shuffled = frames.clone();
        shuffled.reverse();
        let out = verify_frames(&plan, &shuffled).unwrap();
        assert_eq!(out[0].1, text);
        assert_eq!(out[1].1, "second");
        // Corruption is caught.
        let mut corrupt = frames.clone();
        corrupt[0].payload[0] ^= 0xff;
        assert!(verify_frames(&plan, &corrupt).is_err());
        // Missing frame is caught.
        assert!(verify_frames(&plan, &frames[..frames.len() - 1]).is_err());
    }

    #[test]
    fn resume_plan_reports_missing_and_bogus() {
        let history = history_with(&[(1, "abc", false, false)]);
        let plan = plan_handoff(&history, &[], HandoffChannel::Lan, 60, 0).unwrap();
        assert_eq!(plan.total_frames, 1);
        let resume = plan_resume(&plan, &[0, 0, 99]).unwrap();
        assert!(resume.complete);
        assert_eq!(resume.bogus, 1);
        let resume = plan_resume(&plan, &[]).unwrap();
        assert_eq!(resume.missing, vec![0]);
        assert!(plan_resume(&plan, &vec![0; MAX_RECEIVED_INDICES + 1]).is_err());
    }

    #[test]
    fn expired_or_changed_plans_refuse_frames() {
        let mut history = history_with(&[(1, "note", false, false)]);
        let plan = plan_handoff(&history, &[], HandoffChannel::Lan, 10, 0).unwrap();
        assert!(build_frames(&history, &plan, 11).is_err());
        history.entries[0].text = "edited".into();
        assert!(build_frames(&history, &plan, 5).is_err());
    }

    #[test]
    fn sensitive_entries_excluded_even_when_requested() {
        let history = history_with(&[
            (1, "visible note", false, false),
            (2, "password: hunter2secret", false, false), // unflagged secret
            (3, "flagged", false, true),
        ]);
        for ids in [&[][..], &[1, 2, 3][..], &[2][..]] {
            let plan = plan_handoff(&history, ids, HandoffChannel::Lan, 60, 0).unwrap();
            assert!(
                plan.entries.iter().all(|e| e.id == 1),
                "ids {ids:?} -> {:?}",
                plan.entries
            );
            assert!(plan.skipped.iter().all(|(id, _)| *id == 1));
        }
        // Channel comparison also excludes them.
        let plans = compare_channels(&history, &[], 60, 0).unwrap();
        assert_eq!(plans.len(), 4);
        assert!(plans.iter().all(|p| p.entries.len() == 1));
    }

    #[test]
    fn channel_tokens_round_trip() {
        for channel in HandoffChannel::ALL {
            assert_eq!(HandoffChannel::from_token(channel.token()), Some(channel));
        }
        assert_eq!(HandoffChannel::from_token("smoke-signals"), None);
    }

    #[test]
    fn hostile_inputs_bounded() {
        let history = history_with(&[(1, "note", false, false)]);
        assert!(plan_handoff(
            &history,
            &vec![1; MAX_HANDOFF_ENTRIES + 1],
            HandoffChannel::Lan,
            60,
            0
        )
        .is_err());
        // Duplicate ids collapse; unknown ids are silent.
        let plan = plan_handoff(&history, &[1, 1, 999], HandoffChannel::Lan, 60, 0).unwrap();
        assert_eq!(plan.entries.len(), 1);
        // Absurd TTL refuses instead of clamping; a valid
        // TTL near i64::MAX still saturates the expiry.
        assert!(plan_handoff(&history, &[], HandoffChannel::Lan, i64::MAX, 0).is_err());
        let plan = plan_handoff(&history, &[], HandoffChannel::Lan, 60, i64::MAX - 10).unwrap();
        assert_eq!(plan.expires_unix, i64::MAX);
    }
}
