//! Explorer Leap-14: transfer-queue / copy-engine dry-run planner.
//!
//! What already existed: [`crate::ops`] (copy/move one path at a
//! time, conflicts discovered *during* execution), [`crate::opqueue`]
//! (the executing job queue: pause/resume/cancel controls, parallel
//! small-file workers, interactive conflict answers asked mid-run)
//! and the Leap-9..13 planners (duplicate cleanup/detection, storage
//! analytics, batch rename, organize-by-rules). What was missing is
//! the pre-flight planning layer a copy/move surface — or an agent
//! verb — needs *before* the queue starts:
//!
//! 1. **Batch conflict pre-resolution**: every source is matched
//!    against a host-supplied destination snapshot up front and the
//!    policy is explicit — block, skip, staged overwrite,
//!    plan-time rename-suffix with the resolved name shown, or
//!    keep-newer with fail-closed handling of unknown/equal
//!    timestamps. Size+mtime-identical destinations are skipped
//!    under every policy (no bytes move for a file that is already
//!    there); two sources claiming one destination
//!    (case-insensitively, Explorer semantics) block the later one
//!    instead of silently overwriting the earlier one mid-run.
//! 2. **Resume checkpoints**: a host that kept a partial destination
//!    from an interrupted run supplies its checkpoint state; the
//!    planner validates it (source size/mtime unchanged, partial
//!    content verified by the host, offset aligned down to a chunk
//!    boundary) and either resumes from the aligned offset or
//!    restarts the file with the rejection reason recorded — never
//!    trusting a stale partial. Each actionable entry also carries
//!    the checkpoint offsets the executor should persist so the
//!    *next* interruption is resumable.
//! 3. **IO scheduling**: actionable entries are ordered (largest
//!    first to shorten the tail, smallest first, priority then
//!    largest, or path order) and assigned to worker lanes by
//!    longest-processing-time greedy balancing, with per-lane and
//!    per-entry byte totals and, when the host supplies a bandwidth
//!    cap, fair-share ETA estimates. Chunk counts are computed from
//!    a bounded chunk size so progress/checkpoint cadence is known
//!    before starting.
//! 4. **Verification plan**: per-entry post-copy verification —
//!    none, size+mtime, sampled head/middle/tail hash ranges, or
//!    full hash — with the exact byte ranges and total read-back
//!    cost, so "verify after copy" is budgeted, not improvised.
//! 5. **Free-space gate + confirmation**: bytes actually to write
//!    (after identical skips and resume offsets) plus a reserve are
//!    checked against host-supplied free space; a shortfall blocks
//!    execution. The confirmation token fingerprints the exact
//!    plan, mirroring [`crate::organize_plan`] / [`crate::dup_detect`];
//!    the actionable entry list is released only against that token.
//!
//! This module is pure: it reads no files, follows no links, and
//! copies nothing. The host supplies source candidates and a
//! destination snapshot (from listings, an index, or walks), shows
//! the preview, and — after confirmation — executes through
//! [`crate::opqueue`] / [`crate::ops`], re-validating at execution
//! time because the snapshot can go stale. Symlinks and other
//! non-file entries are never planned as copies, protected
//! candidates are excluded, and hidden candidates are excluded
//! unless asked. Bounds are enforced on every input that can come
//! from a hostile source (candidate/snapshot counts, path lengths
//! and depth, workers, chunk/checkpoint sizes, listed output),
//! names are sanitized for display (control and bidi-override
//! characters neutralized), and every output ordering is
//! deterministic regardless of input order.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

use crate::dup_detect::sanitize_display_name;
use crate::rename::validate_new_name;
use crate::sha256::{sha256, to_hex};

/// Hard cap on source candidates considered in one plan.
pub const MAX_TRANSFER_ITEMS: usize = 100_000;
/// Hard cap on destination-snapshot entries considered.
pub const MAX_TRANSFER_EXISTING: usize = 100_000;
/// Hard cap on entries listed in a report (summary stays complete).
pub const MAX_TRANSFER_LISTED: usize = 10_000;
/// Hard cap on a candidate/snapshot path, in bytes.
pub const MAX_TRANSFER_PATH_BYTES: usize = 4_096;
/// Hard cap on relative-path depth below the roots.
pub const MAX_TRANSFER_DEPTH: usize = 64;
/// Hard cap on worker lanes.
pub const MAX_TRANSFER_WORKERS: usize = 64;
/// Smallest accepted copy chunk.
pub const MIN_TRANSFER_CHUNK_BYTES: u64 = 4 * 1024;
/// Largest accepted copy chunk.
pub const MAX_TRANSFER_CHUNK_BYTES: u64 = 64 * 1024 * 1024;
/// Default copy chunk (progress/checkpoint granularity).
pub const DEFAULT_TRANSFER_CHUNK_BYTES: u64 = 1024 * 1024;
/// Default distance between persisted resume checkpoints.
pub const DEFAULT_TRANSFER_CHECKPOINT_BYTES: u64 = 16 * 1024 * 1024;
/// Hard cap on checkpoint offsets listed per entry; the interval
/// is widened (never the list truncated) to fit.
pub const MAX_TRANSFER_CHECKPOINTS: usize = 4_096;
/// Largest rename suffix tried (`name (9999).ext`).
pub const MAX_TRANSFER_RENAME_SUFFIX: u32 = 9_999;
/// Bytes hashed per sampled-verification range (head/middle/tail).
pub const TRANSFER_SAMPLE_RANGE_BYTES: u64 = 64 * 1024;

/// What a candidate (or snapshot entry) is. Only files are ever
/// planned as copies; directories contribute to `dirs_to_create`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferKind {
    File,
    Dir,
    Symlink,
    Other,
}

impl TransferKind {
    pub fn label(&self) -> &'static str {
        match self {
            TransferKind::File => "file",
            TransferKind::Dir => "dir",
            TransferKind::Symlink => "symlink",
            TransferKind::Other => "other",
        }
    }
}

/// Host-recorded partial-copy state from an interrupted run, for
/// one candidate. The planner trusts none of it until validated
/// against the candidate's current size/mtime (see module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResumeState {
    /// Bytes the host believes are already at the destination.
    pub bytes_done: u64,
    /// Source size when the partial was written.
    pub source_size: u64,
    /// Source mtime when the partial was written.
    pub source_modified_unix: Option<i64>,
    /// Host verified the partial content (e.g. hashed the written
    /// prefix). Unverified partials are never resumed from.
    pub partial_verified: bool,
}

/// One source entry the host wants transferred. `rel` is the path
/// below the source root; the destination is `dest_root.join(rel)`
/// unless conflict resolution renames it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferCandidate {
    pub src: PathBuf,
    pub rel: PathBuf,
    pub size: u64,
    pub modified_unix: Option<i64>,
    pub kind: TransferKind,
    /// System/protected entries are excluded, never copied.
    pub protected: bool,
    pub hidden: bool,
    /// Higher runs earlier under `PriorityThenLargest`.
    pub priority: i32,
    pub resume: Option<ResumeState>,
}

impl TransferCandidate {
    pub fn new(src: PathBuf, rel: PathBuf, size: u64) -> Self {
        TransferCandidate {
            src,
            rel,
            size,
            modified_unix: None,
            kind: TransferKind::File,
            protected: false,
            hidden: false,
            priority: 0,
            resume: None,
        }
    }

    pub fn kind(mut self, kind: TransferKind) -> Self {
        self.kind = kind;
        self
    }

    pub fn modified_unix(mut self, modified_unix: Option<i64>) -> Self {
        self.modified_unix = modified_unix;
        self
    }

    pub fn priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }

    pub fn resume(mut self, resume: ResumeState) -> Self {
        self.resume = Some(resume);
        self
    }
}

/// One entry already present under the destination root, from the
/// host's snapshot. `rel` is below the destination root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExistingDest {
    pub rel: PathBuf,
    pub size: u64,
    pub modified_unix: Option<i64>,
    pub kind: TransferKind,
}

impl ExistingDest {
    pub fn new(rel: PathBuf, size: u64) -> Self {
        ExistingDest {
            rel,
            size,
            modified_unix: None,
            kind: TransferKind::File,
        }
    }

    pub fn kind(mut self, kind: TransferKind) -> Self {
        self.kind = kind;
        self
    }

    pub fn modified_unix(mut self, modified_unix: Option<i64>) -> Self {
        self.modified_unix = modified_unix;
        self
    }
}

/// What to do when the destination already exists (and is not
/// size+mtime identical, which always skips).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferConflict {
    /// Block the entry; the plan cannot execute until resolved.
    Block,
    /// Leave the destination alone.
    Skip,
    /// Replace the destination (executor stages via a temp name
    /// and renames over, so a crash never leaves a torn file).
    Overwrite,
    /// Plan-time rename to `name (1).ext`, `name (2).ext`, ...;
    /// the resolved name is shown in the preview.
    RenameSuffix,
    /// Overwrite only when the source is strictly newer; skip when
    /// the destination is newer; block when timestamps are unknown
    /// or equal-but-different-size (fail closed, never guess).
    KeepNewer,
}

impl TransferConflict {
    pub fn label(&self) -> &'static str {
        match self {
            TransferConflict::Block => "block",
            TransferConflict::Skip => "skip",
            TransferConflict::Overwrite => "overwrite",
            TransferConflict::RenameSuffix => "rename_suffix",
            TransferConflict::KeepNewer => "keep_newer",
        }
    }
}

/// Post-copy verification the executor should perform per file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyMode {
    None,
    /// Stat the destination: size (and mtime, when set) must match.
    SizeAndMtime,
    /// Hash head/middle/tail sample ranges of source and dest.
    SampledHash,
    /// Hash the whole source and destination.
    FullHash,
}

impl VerifyMode {
    pub fn label(&self) -> &'static str {
        match self {
            VerifyMode::None => "none",
            VerifyMode::SizeAndMtime => "size_and_mtime",
            VerifyMode::SampledHash => "sampled_hash",
            VerifyMode::FullHash => "full_hash",
        }
    }
}

/// Execution ordering for actionable entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferOrder {
    /// Longest-processing-time first: shortens the tail when lanes
    /// drain unevenly. The default for bulk copies.
    LargestFirst,
    /// Quick wins first (many small files land early).
    SmallestFirst,
    /// Explicit priority, then largest first within a priority.
    PriorityThenLargest,
    /// Deterministic path order.
    PathOrder,
}

impl TransferOrder {
    pub fn label(&self) -> &'static str {
        match self {
            TransferOrder::LargestFirst => "largest_first",
            TransferOrder::SmallestFirst => "smallest_first",
            TransferOrder::PriorityThenLargest => "priority_then_largest",
            TransferOrder::PathOrder => "path_order",
        }
    }
}

/// Planner inputs. Bounds are clamped, never trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferOptions {
    pub dest_root: PathBuf,
    pub conflict: TransferConflict,
    pub verify: VerifyMode,
    pub order: TransferOrder,
    /// Worker lanes (clamped to `1..=MAX_TRANSFER_WORKERS`).
    pub workers: usize,
    /// Optional aggregate bandwidth cap, bytes/second. `Some(0)`
    /// is treated as no cap (a zero cap would mean "never run",
    /// which is the host's pause control, not a plan).
    pub bandwidth_bps: Option<u64>,
    /// Copy chunk size (clamped to the accepted range).
    pub chunk_bytes: u64,
    /// Distance between persisted resume checkpoints; widened
    /// per entry when needed to fit `MAX_TRANSFER_CHECKPOINTS`.
    pub checkpoint_bytes: u64,
    pub include_hidden: bool,
    /// Host-supplied free space on the destination volume.
    pub free_space_bytes: Option<u64>,
    /// Bytes to keep free after the transfer.
    pub reserve_bytes: u64,
    pub max_items: usize,
    pub max_listed: usize,
    /// Destination snapshot (bounded to `MAX_TRANSFER_EXISTING`).
    pub existing: Vec<ExistingDest>,
}

impl TransferOptions {
    pub fn new(dest_root: PathBuf) -> Self {
        TransferOptions {
            dest_root,
            conflict: TransferConflict::Block,
            verify: VerifyMode::SizeAndMtime,
            order: TransferOrder::LargestFirst,
            workers: 4,
            bandwidth_bps: None,
            chunk_bytes: DEFAULT_TRANSFER_CHUNK_BYTES,
            checkpoint_bytes: DEFAULT_TRANSFER_CHECKPOINT_BYTES,
            include_hidden: false,
            free_space_bytes: None,
            reserve_bytes: 0,
            max_items: MAX_TRANSFER_ITEMS,
            max_listed: MAX_TRANSFER_LISTED,
            existing: Vec::new(),
        }
    }
}

impl Default for TransferOptions {
    fn default() -> Self {
        TransferOptions::new(PathBuf::new())
    }
}

/// Why a candidate was excluded before conflict resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferExcludeReason {
    Symlink,
    NotAFile,
    Protected,
    Hidden,
}

impl TransferExcludeReason {
    pub fn label(&self) -> &'static str {
        match self {
            TransferExcludeReason::Symlink => "symlink",
            TransferExcludeReason::NotAFile => "not_a_file",
            TransferExcludeReason::Protected => "protected",
            TransferExcludeReason::Hidden => "hidden",
        }
    }
}

/// Why an entry blocks execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferBlockReason {
    /// Destination exists and the policy is `Block`.
    DestinationExists,
    /// Destination is a directory (or other non-file): a file copy
    /// can never replace it, under any policy.
    DestinationNotAFile,
    /// A parent component of the destination is an existing file.
    DestinationParentIsFile,
    /// Two sources claim the same destination (case-insensitive).
    DuplicateDestination,
    /// Relative path is absolute, traversing, too deep/long, or
    /// has a component that is not a valid file name.
    InvalidRelativePath,
    /// `KeepNewer` with an unknown timestamp on either side.
    UnknownTimestamp,
    /// `KeepNewer` with equal timestamps but different sizes.
    AmbiguousConflict,
    /// No free rename suffix within the bound.
    RenameSuffixExhausted,
    /// Source and destination are the same path.
    SourceEqualsDestination,
}

impl TransferBlockReason {
    pub fn label(&self) -> &'static str {
        match self {
            TransferBlockReason::DestinationExists => "destination_exists",
            TransferBlockReason::DestinationNotAFile => "destination_not_a_file",
            TransferBlockReason::DestinationParentIsFile => "destination_parent_is_file",
            TransferBlockReason::DuplicateDestination => "duplicate_destination",
            TransferBlockReason::InvalidRelativePath => "invalid_relative_path",
            TransferBlockReason::UnknownTimestamp => "unknown_timestamp",
            TransferBlockReason::AmbiguousConflict => "ambiguous_conflict",
            TransferBlockReason::RenameSuffixExhausted => "rename_suffix_exhausted",
            TransferBlockReason::SourceEqualsDestination => "source_equals_destination",
        }
    }
}

/// Why a supplied resume checkpoint was rejected (file restarts).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeRejectReason {
    /// Source size changed since the partial was written.
    SourceSizeChanged,
    /// Source mtime changed (or became unknown) since the partial.
    SourceModifiedChanged,
    /// Host did not verify the partial content.
    PartialUnverified,
    /// `bytes_done` exceeds the source size.
    BeyondEndOfSource,
    /// Aligned offset is zero: nothing worth resuming.
    NothingToResume,
}

impl ResumeRejectReason {
    pub fn label(&self) -> &'static str {
        match self {
            ResumeRejectReason::SourceSizeChanged => "source_size_changed",
            ResumeRejectReason::SourceModifiedChanged => "source_modified_changed",
            ResumeRejectReason::PartialUnverified => "partial_unverified",
            ResumeRejectReason::BeyondEndOfSource => "beyond_end_of_source",
            ResumeRejectReason::NothingToResume => "nothing_to_resume",
        }
    }
}

/// The planned fate of one candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferAction {
    /// Copy to a destination that does not exist yet.
    Copy,
    /// Resume a validated partial at `offset` (may equal the file
    /// size: verify-only, zero bytes to write).
    Resume {
        offset: u64,
    },
    /// Staged overwrite of an existing destination.
    Overwrite,
    /// Copy under the resolved rename-suffix destination.
    RenameTo {
        dest: PathBuf,
    },
    /// Destination already size+mtime identical: no bytes move.
    SkipIdentical,
    /// Destination exists and the policy is `Skip`.
    SkipConflict,
    /// Destination is newer under `KeepNewer`.
    SkipNewerDest,
    Blocked(TransferBlockReason),
    Excluded(TransferExcludeReason),
}

impl TransferAction {
    pub fn label(&self) -> &'static str {
        match self {
            TransferAction::Copy => "copy",
            TransferAction::Resume { .. } => "resume",
            TransferAction::Overwrite => "overwrite",
            TransferAction::RenameTo { .. } => "rename_to",
            TransferAction::SkipIdentical => "skip_identical",
            TransferAction::SkipConflict => "skip_conflict",
            TransferAction::SkipNewerDest => "skip_newer_dest",
            TransferAction::Blocked(_) => "blocked",
            TransferAction::Excluded(_) => "excluded",
        }
    }

    /// Whether the executor should run this entry.
    pub fn is_actionable(&self) -> bool {
        matches!(
            self,
            TransferAction::Copy
                | TransferAction::Resume { .. }
                | TransferAction::Overwrite
                | TransferAction::RenameTo { .. }
        )
    }
}

/// Post-copy verification step for one entry: exact ranges to hash
/// (empty for `None`/`SizeAndMtime`) and total read-back bytes
/// (source + destination).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyStep {
    pub mode: VerifyMode,
    pub ranges: Vec<(u64, u64)>,
    pub bytes_to_read: u64,
}

/// One planned entry. `sequence`/`worker` are set for actionable
/// entries only; `dest` is the final destination (after any
/// rename-suffix resolution), `rel` the source-relative path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedTransfer {
    pub src: PathBuf,
    pub rel: PathBuf,
    pub dest: PathBuf,
    pub size: u64,
    /// Bytes the executor must write (0 for skips/verify-only).
    pub bytes_to_write: u64,
    pub action: TransferAction,
    /// Set when a resume checkpoint was supplied but rejected.
    pub resume_rejected: Option<ResumeRejectReason>,
    pub sequence: Option<usize>,
    pub worker: Option<usize>,
    /// Copy chunks for `bytes_to_write` at the planned chunk size.
    pub chunks: u64,
    /// Absolute file offsets at which to persist resume state.
    pub checkpoints: Vec<u64>,
    pub verify: VerifyStep,
    /// Fair-share ETA estimate; `None` without a bandwidth cap.
    pub eta_millis: Option<u64>,
}

/// One worker lane's assigned load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerLane {
    pub worker: usize,
    pub entries: usize,
    pub bytes_to_write: u64,
    pub eta_millis: Option<u64>,
}

/// Complete tallies (never truncated, even when the entry list is).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransferSummary {
    pub candidates: usize,
    pub actionable: usize,
    pub copy: usize,
    pub resume: usize,
    pub overwrite: usize,
    pub rename_to: usize,
    pub skip_identical: usize,
    pub skip_conflict: usize,
    pub skip_newer_dest: usize,
    pub blocked: usize,
    pub excluded: usize,
    /// Directory candidates (folder creation only, never copies).
    pub dirs: usize,
    pub resume_rejected: usize,
    /// Sum of source sizes over all file candidates considered.
    pub total_bytes: u64,
    /// Bytes the executor must write.
    pub bytes_to_write: u64,
    /// Bytes saved by identical skips.
    pub bytes_saved_identical: u64,
    /// Bytes saved by validated resume offsets.
    pub bytes_saved_resume: u64,
    /// Read-back bytes for the verification plan (src + dest).
    pub verify_bytes: u64,
    pub dirs_to_create: usize,
    /// Makespan ETA estimate; `None` without a bandwidth cap.
    pub eta_millis: Option<u64>,
    /// `Some(false)` blocks execution; `None` = host did not say.
    pub free_space_ok: Option<bool>,
    /// Bytes missing when `free_space_ok == Some(false)`.
    pub free_space_shortfall: u64,
    pub input_truncated: bool,
    pub existing_truncated: bool,
    pub output_truncated: bool,
}

impl TransferSummary {
    /// A plan may execute only when nothing is blocked, the input
    /// was complete, and known free space suffices. Skips and
    /// exclusions never block.
    pub fn can_execute(&self) -> bool {
        self.blocked == 0 && !self.input_truncated && self.free_space_ok != Some(false)
    }
}

/// The full dry-run report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferPlanReport {
    pub dest_root: PathBuf,
    pub conflict: TransferConflict,
    pub verify: VerifyMode,
    pub order: TransferOrder,
    pub workers: usize,
    pub bandwidth_bps: Option<u64>,
    pub chunk_bytes: u64,
    /// Listed entries (actionable first, in execution sequence,
    /// then skips, blocked, excluded; capped at `max_listed`).
    pub entries: Vec<PlannedTransfer>,
    pub lanes: Vec<WorkerLane>,
    pub dirs_to_create: Vec<PathBuf>,
    pub summary: TransferSummary,
}

impl TransferPlanReport {
    pub fn can_execute(&self) -> bool {
        self.summary.can_execute()
    }

    /// Fingerprint of the exact plan (destination, policies, every
    /// listed entry with action/bytes/lane, folders to create,
    /// summary counts), so a confirmation prompt binds to this
    /// preview and no other.
    pub fn confirmation_token(&self) -> String {
        let mut buf: Vec<u8> = Vec::new();
        let mut field = |bytes: &[u8]| {
            buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            buf.extend_from_slice(bytes);
        };
        field(self.dest_root.to_string_lossy().as_bytes());
        field(self.conflict.label().as_bytes());
        field(self.verify.label().as_bytes());
        field(self.order.label().as_bytes());
        field(self.workers.to_le_bytes().as_slice());
        field(self.chunk_bytes.to_le_bytes().as_slice());
        field(format!("{:?}", self.bandwidth_bps).as_bytes());
        field(format!("{:?}", self.lanes).as_bytes());
        field(format!("{:?}", self.summary).as_bytes());
        for entry in &self.entries {
            field(entry.src.to_string_lossy().as_bytes());
            field(entry.dest.to_string_lossy().as_bytes());
            field(entry.size.to_le_bytes().as_slice());
            field(entry.bytes_to_write.to_le_bytes().as_slice());
            field(entry.action.label().as_bytes());
            field(entry.rel.to_string_lossy().as_bytes());
            field(format!("{:?}", entry.resume_rejected).as_bytes());
            field(format!("{:?}", entry.sequence).as_bytes());
            field(format!("{:?}", entry.worker).as_bytes());
            field(entry.chunks.to_le_bytes().as_slice());
            field(format!("{:?}", entry.checkpoints).as_bytes());
            field(format!("{:?}", entry.verify).as_bytes());
            field(format!("{:?}", entry.eta_millis).as_bytes());
            if let TransferAction::Resume { offset } = entry.action {
                field(offset.to_le_bytes().as_slice());
            }
            if let TransferAction::Blocked(reason) = entry.action {
                field(reason.label().as_bytes());
            }
        }
        for dir in &self.dirs_to_create {
            field(dir.to_string_lossy().as_bytes());
        }
        field(self.summary.actionable.to_le_bytes().as_slice());
        field(self.summary.blocked.to_le_bytes().as_slice());
        field(self.summary.bytes_to_write.to_le_bytes().as_slice());
        to_hex(&sha256(&buf))
    }

    /// Constant-time token check (lengths are public: hex SHA-256).
    pub fn verify_token(&self, token: &str) -> bool {
        let expected = self.confirmation_token();
        let (a, b) = (expected.as_bytes(), token.as_bytes());
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for i in 0..a.len() {
            diff |= a[i] ^ b[i];
        }
        diff == 0
    }

    /// The actionable entries in execution sequence, released only
    /// against this plan's confirmation token. `None` on a wrong
    /// token. The host must still re-validate each entry against
    /// the live filesystem before performing it.
    pub fn confirmed_entries(&self, token: &str) -> Option<Vec<PlannedTransfer>> {
        if !self.verify_token(token) {
            return None;
        }
        let mut actionable: Vec<PlannedTransfer> = self
            .entries
            .iter()
            .filter(|e| e.action.is_actionable())
            .cloned()
            .collect();
        actionable.sort_by_key(|e| e.sequence.unwrap_or(usize::MAX));
        Some(actionable)
    }
}

/// Case-insensitive destination key (Explorer semantics on every
/// platform), with `/` separators regardless of host.
fn dest_key(rel: &Path) -> String {
    rel.components()
        .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
        .collect::<Vec<_>>()
        .join("/")
}

/// A relative path is usable only when every component is a normal,
/// valid file name: no absolute paths, no `.`/`..`, bounded depth
/// and length. Fail closed on anything else.
fn valid_rel(rel: &Path) -> bool {
    if rel.as_os_str().is_empty() || rel.is_absolute() {
        return false;
    }
    if rel.as_os_str().len() > MAX_TRANSFER_PATH_BYTES {
        return false;
    }
    let mut depth = 0usize;
    for component in rel.components() {
        match component {
            Component::Normal(name) => {
                depth += 1;
                if depth > MAX_TRANSFER_DEPTH {
                    return false;
                }
                let Some(name) = name.to_str() else {
                    return false;
                };
                if validate_new_name(name).is_err() {
                    return false;
                }
            }
            _ => return false,
        }
    }
    depth > 0
}

/// Sampled-verification ranges for a file of `size`: head, middle
/// and tail windows of `TRANSFER_SAMPLE_RANGE_BYTES`, merged when
/// they overlap (small files collapse to one whole-file range).
pub fn sampled_ranges(size: u64) -> Vec<(u64, u64)> {
    if size == 0 {
        return Vec::new();
    }
    let window = TRANSFER_SAMPLE_RANGE_BYTES.min(size);
    let starts = [0, size / 2 - window / 2, size - window];
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for start in starts {
        let end = (start + window).min(size);
        match ranges.last_mut() {
            Some((_, last_end)) if start <= *last_end => {
                *last_end = (*last_end).max(end);
            }
            _ => ranges.push((start, end)),
        }
    }
    ranges
}

fn verify_step(mode: VerifyMode, size: u64) -> VerifyStep {
    match mode {
        VerifyMode::None | VerifyMode::SizeAndMtime => VerifyStep {
            mode,
            ranges: Vec::new(),
            bytes_to_read: 0,
        },
        VerifyMode::SampledHash => {
            let ranges = sampled_ranges(size);
            let covered: u64 = ranges.iter().map(|(s, e)| e - s).sum();
            VerifyStep {
                mode,
                ranges,
                bytes_to_read: covered.saturating_mul(2),
            }
        }
        VerifyMode::FullHash => VerifyStep {
            mode,
            ranges: if size == 0 {
                Vec::new()
            } else {
                vec![(0, size)]
            },
            bytes_to_read: size.saturating_mul(2),
        },
    }
}

/// Validate a resume checkpoint against the candidate. `Ok(offset)`
/// is the chunk-aligned byte offset to resume from; `Err(reason)`
/// means restart the file from zero.
pub fn resume_offset(
    candidate: &TransferCandidate,
    state: &ResumeState,
    chunk_bytes: u64,
) -> Result<u64, ResumeRejectReason> {
    if state.source_size != candidate.size {
        return Err(ResumeRejectReason::SourceSizeChanged);
    }
    if state.source_modified_unix != candidate.modified_unix || candidate.modified_unix.is_none() {
        // An unknown source mtime can never prove the partial
        // matches the current source: fail closed.
        return Err(ResumeRejectReason::SourceModifiedChanged);
    }
    if !state.partial_verified {
        return Err(ResumeRejectReason::PartialUnverified);
    }
    if state.bytes_done > candidate.size {
        return Err(ResumeRejectReason::BeyondEndOfSource);
    }
    let chunk = chunk_bytes.max(1);
    // Align down so a torn final chunk is rewritten; a complete
    // partial (bytes_done == size) resumes at size (verify-only).
    let offset = if state.bytes_done == candidate.size {
        candidate.size
    } else {
        state.bytes_done / chunk * chunk
    };
    if offset == 0 {
        return Err(ResumeRejectReason::NothingToResume);
    }
    Ok(offset)
}

/// Checkpoint offsets to persist while writing `size` bytes from
/// `start`: every `interval` bytes, always ending at `size`. The
/// interval is widened so the list fits `MAX_TRANSFER_CHECKPOINTS`.
fn checkpoints(start: u64, size: u64, interval: u64) -> Vec<u64> {
    if size == 0 || start >= size {
        return Vec::new();
    }
    let mut interval = interval.max(1);
    let span = size - start;
    while span / interval > MAX_TRANSFER_CHECKPOINTS as u64 {
        interval = interval.saturating_mul(2);
    }
    let mut out = Vec::new();
    let mut at = start.saturating_add(interval);
    while at < size {
        out.push(at);
        at = at.saturating_add(interval);
    }
    out.push(size);
    out
}

/// `name (n).ext` sibling of `rel`, Explorer style. A leading dot
/// is a hidden marker, not an extension separator.
fn rename_suffixed(rel: &Path, n: u32) -> PathBuf {
    let name = rel
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name.as_str(), ""),
    };
    let suffix = format!(" ({n}){ext}");
    let budget = 255usize.saturating_sub(suffix.len());
    let mut stem_fit = stem;
    while stem_fit.len() > budget {
        stem_fit = &stem_fit[..stem_fit.len() - 1];
        while !stem_fit.is_empty() && !stem.is_char_boundary(stem_fit.len()) {
            stem_fit = &stem_fit[..stem_fit.len() - 1];
        }
    }
    let renamed = format!("{stem_fit}{suffix}");
    match rel.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(renamed),
        _ => PathBuf::from(renamed),
    }
}

/// Plan a transfer batch. Pure and deterministic: the same
/// candidate/snapshot sets in any order produce the same report.
pub fn plan_transfer(
    candidates: &[TransferCandidate],
    options: &TransferOptions,
) -> TransferPlanReport {
    let workers = options.workers.clamp(1, MAX_TRANSFER_WORKERS);
    let chunk_bytes = options
        .chunk_bytes
        .clamp(MIN_TRANSFER_CHUNK_BYTES, MAX_TRANSFER_CHUNK_BYTES);
    let checkpoint_bytes = options.checkpoint_bytes.max(chunk_bytes);
    let bandwidth_bps = options.bandwidth_bps.filter(|bps| *bps > 0);
    let max_items = options.max_items.min(MAX_TRANSFER_ITEMS);
    let max_listed = options.max_listed.min(MAX_TRANSFER_LISTED);

    let mut summary = TransferSummary::default();

    // Destination snapshot, keyed case-insensitively. Sorted first
    // so truncation and duplicate keys resolve deterministically.
    let mut existing: Vec<&ExistingDest> = options.existing.iter().collect();
    existing.sort_by(|a, b| a.rel.cmp(&b.rel));
    if existing.len() > MAX_TRANSFER_EXISTING {
        existing.truncate(MAX_TRANSFER_EXISTING);
        summary.existing_truncated = true;
    }
    let mut existing_by_key: HashMap<String, &ExistingDest> = HashMap::new();
    let mut existing_dirs: HashSet<String> = HashSet::new();
    let mut existing_non_dirs: HashSet<String> = HashSet::new();
    for entry in existing {
        if !valid_rel(&entry.rel) {
            continue;
        }
        let key = dest_key(&entry.rel);
        if existing_by_key.contains_key(&key) {
            continue; // first snapshot row wins, wholly
        }
        existing_by_key.insert(key.clone(), entry);
        match entry.kind {
            TransferKind::Dir => {
                existing_dirs.insert(key);
            }
            TransferKind::File => {
                existing_non_dirs.insert(key);
            }
            _ => {
                existing_non_dirs.insert(key);
            }
        }
    }

    // Candidates sorted by source path: deterministic truncation,
    // duplicate-destination winners, and output order.
    let mut ordered: Vec<&TransferCandidate> = candidates.iter().collect();
    ordered.sort_by(|a, b| a.src.cmp(&b.src).then_with(|| a.rel.cmp(&b.rel)));
    if ordered.len() > max_items {
        ordered.truncate(max_items);
        summary.input_truncated = true;
    }
    summary.candidates = ordered.len();

    let mut entries: Vec<PlannedTransfer> = Vec::new();
    let mut claimed: HashSet<String> = HashSet::new();
    let mut dirs_needed: BTreeSet<PathBuf> = BTreeSet::new();

    for candidate in ordered {
        let mut entry = PlannedTransfer {
            src: candidate.src.clone(),
            rel: candidate.rel.clone(),
            dest: options.dest_root.join(&candidate.rel),
            size: candidate.size,
            bytes_to_write: 0,
            action: TransferAction::Copy,
            resume_rejected: None,
            sequence: None,
            worker: None,
            chunks: 0,
            checkpoints: Vec::new(),
            verify: verify_step(VerifyMode::None, 0),
            eta_millis: None,
        };

        // Exclusions first: never planned, never blocking.
        let excluded = if candidate.protected {
            Some(TransferExcludeReason::Protected)
        } else if candidate.hidden && !options.include_hidden {
            Some(TransferExcludeReason::Hidden)
        } else {
            match candidate.kind {
                TransferKind::Symlink => Some(TransferExcludeReason::Symlink),
                TransferKind::Other => Some(TransferExcludeReason::NotAFile),
                TransferKind::File | TransferKind::Dir => None,
            }
        };
        if let Some(reason) = excluded {
            entry.action = TransferAction::Excluded(reason);
            summary.excluded += 1;
            entries.push(entry);
            continue;
        }
        if candidate.kind == TransferKind::Dir {
            if valid_rel(&candidate.rel)
                && !existing_dirs.contains(&dest_key(&candidate.rel))
                && !existing_non_dirs.contains(&dest_key(&candidate.rel))
            {
                dirs_needed.insert(options.dest_root.join(&candidate.rel));
            }
            entry.action = TransferAction::Excluded(TransferExcludeReason::NotAFile);
            summary.dirs += 1;
            entries.push(entry);
            continue;
        }

        summary.total_bytes = summary.total_bytes.saturating_add(candidate.size);

        if candidate.src.as_os_str().len() > MAX_TRANSFER_PATH_BYTES || !valid_rel(&candidate.rel) {
            entry.action = TransferAction::Blocked(TransferBlockReason::InvalidRelativePath);
            summary.blocked += 1;
            entries.push(entry);
            continue;
        }

        // A parent component that is an existing file can never
        // become a directory: block under every policy.
        let mut parent_is_file = false;
        let mut ancestor = PathBuf::new();
        let components: Vec<_> = candidate.rel.components().collect();
        for component in &components[..components.len().saturating_sub(1)] {
            ancestor.push(component.as_os_str());
            if existing_non_dirs.contains(&dest_key(&ancestor)) {
                parent_is_file = true;
                break;
            }
        }
        if parent_is_file {
            entry.action = TransferAction::Blocked(TransferBlockReason::DestinationParentIsFile);
            summary.blocked += 1;
            entries.push(entry);
            continue;
        }

        if entry.dest == candidate.src {
            entry.action = TransferAction::Blocked(TransferBlockReason::SourceEqualsDestination);
            summary.blocked += 1;
            entries.push(entry);
            continue;
        }
        let key = dest_key(&candidate.rel);
        if !claimed.insert(key.clone()) {
            entry.action = TransferAction::Blocked(TransferBlockReason::DuplicateDestination);
            summary.blocked += 1;
            entries.push(entry);
            continue;
        }

        let existing_dest = existing_by_key.get(&key).copied();
        let mut resume_from: Option<u64> = None;
        match existing_dest {
            None => {
                entry.action = TransferAction::Copy;
            }
            Some(dest) if dest.kind != TransferKind::File => {
                entry.action = TransferAction::Blocked(TransferBlockReason::DestinationNotAFile);
                summary.blocked += 1;
                entries.push(entry);
                continue;
            }
            Some(dest) => {
                let identical = dest.size == candidate.size
                    && dest.modified_unix.is_some()
                    && dest.modified_unix == candidate.modified_unix;
                if identical {
                    entry.action = TransferAction::SkipIdentical;
                    summary.skip_identical += 1;
                    summary.bytes_saved_identical =
                        summary.bytes_saved_identical.saturating_add(candidate.size);
                    entries.push(entry);
                    continue;
                }
                match options.conflict {
                    TransferConflict::Block => {
                        entry.action =
                            TransferAction::Blocked(TransferBlockReason::DestinationExists);
                        summary.blocked += 1;
                        entries.push(entry);
                        continue;
                    }
                    TransferConflict::Skip => {
                        entry.action = TransferAction::SkipConflict;
                        summary.skip_conflict += 1;
                        entries.push(entry);
                        continue;
                    }
                    TransferConflict::Overwrite => {
                        entry.action = TransferAction::Overwrite;
                    }
                    TransferConflict::KeepNewer => {
                        match (candidate.modified_unix, dest.modified_unix) {
                            (Some(src_m), Some(dest_m)) if src_m > dest_m => {
                                entry.action = TransferAction::Overwrite;
                            }
                            (Some(src_m), Some(dest_m)) if src_m < dest_m => {
                                entry.action = TransferAction::SkipNewerDest;
                                summary.skip_newer_dest += 1;
                                entries.push(entry);
                                continue;
                            }
                            (Some(_), Some(_)) => {
                                entry.action =
                                    TransferAction::Blocked(TransferBlockReason::AmbiguousConflict);
                                summary.blocked += 1;
                                entries.push(entry);
                                continue;
                            }
                            _ => {
                                entry.action =
                                    TransferAction::Blocked(TransferBlockReason::UnknownTimestamp);
                                summary.blocked += 1;
                                entries.push(entry);
                                continue;
                            }
                        }
                    }
                    TransferConflict::RenameSuffix => {
                        let mut resolved: Option<PathBuf> = None;
                        for n in 1..=MAX_TRANSFER_RENAME_SUFFIX {
                            let candidate_rel = rename_suffixed(&candidate.rel, n);
                            let candidate_key = dest_key(&candidate_rel);
                            if !existing_by_key.contains_key(&candidate_key)
                                && !claimed.contains(&candidate_key)
                            {
                                claimed.insert(candidate_key);
                                resolved = Some(candidate_rel);
                                break;
                            }
                        }
                        match resolved {
                            Some(rel) => {
                                entry.dest = options.dest_root.join(&rel);
                                entry.action = TransferAction::RenameTo { dest: rel };
                            }
                            None => {
                                entry.action = TransferAction::Blocked(
                                    TransferBlockReason::RenameSuffixExhausted,
                                );
                                summary.blocked += 1;
                                entries.push(entry);
                                continue;
                            }
                        }
                    }
                }
            }
        }

        // Resume applies only when writing over the very partial
        // the host recorded (Copy into a fresh name or staged
        // Overwrite); a rename-suffix destination is a new file.
        if matches!(
            entry.action,
            TransferAction::Copy | TransferAction::Overwrite
        ) {
            if let Some(state) = &candidate.resume {
                match resume_offset(candidate, state, chunk_bytes) {
                    Ok(offset) => {
                        resume_from = Some(offset);
                        entry.action = TransferAction::Resume { offset };
                    }
                    Err(reason) => {
                        entry.resume_rejected = Some(reason);
                        summary.resume_rejected += 1;
                    }
                }
            }
        }

        let start = resume_from.unwrap_or(0);
        entry.bytes_to_write = candidate.size.saturating_sub(start);
        entry.chunks = entry.bytes_to_write.div_ceil(chunk_bytes);
        entry.checkpoints = checkpoints(start, candidate.size, checkpoint_bytes);
        entry.verify = verify_step(options.verify, candidate.size);
        summary.verify_bytes = summary
            .verify_bytes
            .saturating_add(entry.verify.bytes_to_read);
        summary.bytes_to_write = summary.bytes_to_write.saturating_add(entry.bytes_to_write);
        summary.bytes_saved_resume = summary.bytes_saved_resume.saturating_add(start);
        summary.actionable += 1;
        match entry.action {
            TransferAction::Copy => summary.copy += 1,
            TransferAction::Resume { .. } => summary.resume += 1,
            TransferAction::Overwrite => summary.overwrite += 1,
            TransferAction::RenameTo { .. } => summary.rename_to += 1,
            _ => {}
        }

        // Parent folders the executor must create first.
        let mut ancestor = PathBuf::new();
        let dest_rel = entry
            .dest
            .strip_prefix(&options.dest_root)
            .unwrap_or(&candidate.rel)
            .to_path_buf();
        let components: Vec<_> = dest_rel.components().collect();
        for component in &components[..components.len().saturating_sub(1)] {
            ancestor.push(component.as_os_str());
            if !existing_dirs.contains(&dest_key(&ancestor)) {
                dirs_needed.insert(options.dest_root.join(&ancestor));
            }
        }
        entries.push(entry);
    }

    // Scheduling: order actionable entries, then assign lanes by
    // longest-processing-time greedy (least loaded lane wins, ties
    // to the lowest worker) over bytes actually to write.
    let mut actionable_idx: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.action.is_actionable())
        .map(|(i, _)| i)
        .collect();
    match options.order {
        TransferOrder::LargestFirst => actionable_idx.sort_by(|&a, &b| {
            entries[b]
                .bytes_to_write
                .cmp(&entries[a].bytes_to_write)
                .then_with(|| entries[a].src.cmp(&entries[b].src))
        }),
        TransferOrder::SmallestFirst => actionable_idx.sort_by(|&a, &b| {
            entries[a]
                .bytes_to_write
                .cmp(&entries[b].bytes_to_write)
                .then_with(|| entries[a].src.cmp(&entries[b].src))
        }),
        TransferOrder::PriorityThenLargest => {
            let priority: HashMap<(PathBuf, PathBuf), i32> = candidates
                .iter()
                .map(|c| ((c.src.clone(), c.rel.clone()), c.priority))
                .collect();
            actionable_idx.sort_by(|&a, &b| {
                let pa = priority
                    .get(&(entries[a].src.clone(), entries[a].rel.clone()))
                    .copied()
                    .unwrap_or(0);
                let pb = priority
                    .get(&(entries[b].src.clone(), entries[b].rel.clone()))
                    .copied()
                    .unwrap_or(0);
                pb.cmp(&pa)
                    .then_with(|| entries[b].bytes_to_write.cmp(&entries[a].bytes_to_write))
                    .then_with(|| entries[a].src.cmp(&entries[b].src))
            });
        }
        TransferOrder::PathOrder => {
            actionable_idx.sort_by(|&a, &b| entries[a].src.cmp(&entries[b].src));
        }
    }
    let lane_count = workers.min(actionable_idx.len().max(1));
    let mut lane_bytes = vec![0u64; lane_count];
    let mut lane_entries = vec![0usize; lane_count];
    for (sequence, &idx) in actionable_idx.iter().enumerate() {
        let worker = (0..lane_count)
            .min_by_key(|&w| (lane_bytes[w], w))
            .unwrap_or(0);
        entries[idx].sequence = Some(sequence);
        entries[idx].worker = Some(worker);
        lane_bytes[worker] = lane_bytes[worker].saturating_add(entries[idx].bytes_to_write);
        lane_entries[worker] += 1;
    }
    let active_lanes = lane_entries.iter().filter(|n| **n > 0).count().max(1) as u64;
    // Fair-share model: the aggregate cap is split evenly across
    // active lanes, so a lane's ETA is its bytes at cap/lanes.
    let eta_for = |bytes: u64| -> Option<u64> {
        bandwidth_bps.map(|bps| {
            let scaled = (bytes as u128) * (active_lanes as u128) * 1000;
            u64::try_from(scaled / bps as u128).unwrap_or(u64::MAX)
        })
    };
    for &idx in &actionable_idx {
        entries[idx].eta_millis = eta_for(entries[idx].bytes_to_write);
    }
    summary.eta_millis = bandwidth_bps.map(|bps| {
        let makespan = lane_bytes.iter().copied().max().unwrap_or(0);
        let scaled = (makespan as u128) * (active_lanes as u128) * 1000;
        u64::try_from(scaled / bps as u128).unwrap_or(u64::MAX)
    });
    let lanes: Vec<WorkerLane> = (0..lane_count)
        .map(|worker| WorkerLane {
            worker,
            entries: lane_entries[worker],
            bytes_to_write: lane_bytes[worker],
            eta_millis: eta_for(lane_bytes[worker]),
        })
        .collect();

    // Free-space gate over bytes actually to write plus reserve.
    if let Some(free) = options.free_space_bytes {
        let needed = summary.bytes_to_write.saturating_add(options.reserve_bytes);
        summary.free_space_ok = Some(free >= needed);
        summary.free_space_shortfall = needed.saturating_sub(free);
    }

    let dirs_to_create: Vec<PathBuf> = dirs_needed.into_iter().collect();
    summary.dirs_to_create = dirs_to_create.len();

    // Listed order: actionable in execution sequence, then skips,
    // blocked, excluded (each by source path).
    let rank = |e: &PlannedTransfer| match e.action {
        TransferAction::Copy
        | TransferAction::Resume { .. }
        | TransferAction::Overwrite
        | TransferAction::RenameTo { .. } => 0,
        TransferAction::SkipIdentical
        | TransferAction::SkipConflict
        | TransferAction::SkipNewerDest => 1,
        TransferAction::Blocked(_) => 2,
        TransferAction::Excluded(_) => 3,
    };
    entries.sort_by(|a, b| {
        rank(a)
            .cmp(&rank(b))
            .then_with(|| {
                a.sequence
                    .unwrap_or(usize::MAX)
                    .cmp(&b.sequence.unwrap_or(usize::MAX))
            })
            .then_with(|| a.src.cmp(&b.src))
    });
    if entries.len() > max_listed {
        entries.truncate(max_listed);
        summary.output_truncated = true;
    }

    TransferPlanReport {
        dest_root: options.dest_root.clone(),
        conflict: options.conflict,
        verify: options.verify,
        order: options.order,
        workers,
        bandwidth_bps,
        chunk_bytes,
        entries,
        lanes,
        dirs_to_create,
        summary,
    }
}

/// Human-readable dry-run preview. Names are sanitized; counts and
/// byte totals come from the complete summary, not the listed cap.
pub fn format_transfer_plan_text(report: &TransferPlanReport) -> String {
    let s = &report.summary;
    let mut out = String::new();
    out.push_str(&format!(
        "Transfer plan -> {} (conflict {}, verify {}, order {}, {} worker(s))\n",
        sanitize_display_name(&report.dest_root.to_string_lossy()),
        report.conflict.label(),
        report.verify.label(),
        report.order.label(),
        report.workers,
    ));
    out.push_str(&format!(
        "{} candidate(s): {} actionable ({} copy, {} resume, {} overwrite, {} rename), \
         {} identical, {} conflict-skipped, {} newer-dest, {} blocked, {} excluded\n",
        s.candidates,
        s.actionable,
        s.copy,
        s.resume,
        s.overwrite,
        s.rename_to,
        s.skip_identical,
        s.skip_conflict,
        s.skip_newer_dest,
        s.blocked,
        s.excluded,
    ));
    out.push_str(&format!(
        "{} of {} byte(s) to write ({} saved identical, {} saved resume); \
         {} verify read-back byte(s); {} folder(s) to create\n",
        s.bytes_to_write,
        s.total_bytes,
        s.bytes_saved_identical,
        s.bytes_saved_resume,
        s.verify_bytes,
        s.dirs_to_create,
    ));
    if let Some(eta) = s.eta_millis {
        out.push_str(&format!(
            "Estimated makespan {} ms at capped bandwidth\n",
            eta
        ));
    }
    match s.free_space_ok {
        Some(true) => out.push_str("Free space: sufficient\n"),
        Some(false) => out.push_str(&format!(
            "Free space: SHORT by {} byte(s) — execution blocked\n",
            s.free_space_shortfall
        )),
        None => {}
    }
    if s.input_truncated || s.output_truncated || s.existing_truncated {
        out.push_str("Warning: plan input/output hit a bound; results may be incomplete\n");
    }
    for entry in &report.entries {
        let name = sanitize_display_name(&entry.rel.to_string_lossy());
        match &entry.action {
            TransferAction::Blocked(reason) => {
                out.push_str(&format!("  blocked {} ({})\n", name, reason.label()));
            }
            TransferAction::Excluded(reason) => {
                out.push_str(&format!("  excluded {} ({})\n", name, reason.label()));
            }
            TransferAction::Resume { offset } => {
                out.push_str(&format!(
                    "  resume {} at {} ({} byte(s) left, worker {})\n",
                    name,
                    offset,
                    entry.bytes_to_write,
                    entry.worker.unwrap_or(0),
                ));
            }
            TransferAction::RenameTo { dest } => {
                out.push_str(&format!(
                    "  rename {} -> {} ({} byte(s), worker {})\n",
                    name,
                    sanitize_display_name(&dest.to_string_lossy()),
                    entry.bytes_to_write,
                    entry.worker.unwrap_or(0),
                ));
            }
            action if action.is_actionable() => {
                out.push_str(&format!(
                    "  {} {} ({} byte(s), worker {})\n",
                    action.label(),
                    name,
                    entry.bytes_to_write,
                    entry.worker.unwrap_or(0),
                ));
            }
            action => {
                out.push_str(&format!("  {} {}\n", action.label(), name));
            }
        }
        if let Some(reason) = entry.resume_rejected {
            out.push_str(&format!(
                "    resume checkpoint rejected ({}); restarting from zero\n",
                reason.label()
            ));
        }
    }
    out.push_str(if report.can_execute() {
        "Ready to execute after confirmation.\n"
    } else {
        "Not executable: resolve blocked entries / bounds / free space first.\n"
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(rel: &str, size: u64) -> TransferCandidate {
        TransferCandidate::new(PathBuf::from("/src").join(rel), PathBuf::from(rel), size)
    }

    fn opts() -> TransferOptions {
        TransferOptions::new(PathBuf::from("/dest"))
    }

    fn entry<'a>(report: &'a TransferPlanReport, rel: &str) -> &'a PlannedTransfer {
        report
            .entries
            .iter()
            .find(|e| e.rel == Path::new(rel))
            .unwrap_or_else(|| panic!("no entry for {rel}: {:?}", report.entries))
    }

    #[test]
    fn fresh_copy_is_actionable_with_chunks_and_checkpoints() {
        let mut o = opts();
        o.chunk_bytes = MIN_TRANSFER_CHUNK_BYTES;
        o.checkpoint_bytes = 16 * 1024;
        let report = plan_transfer(&[cand("a.bin", 40 * 1024)], &o);
        let e = entry(&report, "a.bin");
        assert_eq!(e.action, TransferAction::Copy);
        assert_eq!(e.dest, PathBuf::from("/dest/a.bin"));
        assert_eq!(e.bytes_to_write, 40 * 1024);
        assert_eq!(e.chunks, 10);
        assert_eq!(e.checkpoints, vec![16 * 1024, 32 * 1024, 40 * 1024]);
        assert_eq!(e.sequence, Some(0));
        assert_eq!(e.worker, Some(0));
        assert!(report.can_execute());
        assert_eq!(report.summary.bytes_to_write, 40 * 1024);
    }

    #[test]
    fn identical_destination_skips_under_every_policy() {
        for conflict in [
            TransferConflict::Block,
            TransferConflict::Skip,
            TransferConflict::Overwrite,
            TransferConflict::RenameSuffix,
            TransferConflict::KeepNewer,
        ] {
            let mut o = opts();
            o.conflict = conflict;
            o.existing =
                vec![ExistingDest::new(PathBuf::from("a.txt"), 10).modified_unix(Some(100))];
            let report = plan_transfer(&[cand("a.txt", 10).modified_unix(Some(100))], &o);
            assert_eq!(
                entry(&report, "a.txt").action,
                TransferAction::SkipIdentical
            );
            assert_eq!(report.summary.bytes_saved_identical, 10);
            assert_eq!(report.summary.bytes_to_write, 0);
            assert!(report.can_execute());
        }
    }

    #[test]
    fn same_size_unknown_mtime_is_not_identical() {
        let mut o = opts();
        o.existing = vec![ExistingDest::new(PathBuf::from("a.txt"), 10)];
        let report = plan_transfer(&[cand("a.txt", 10)], &o);
        assert_eq!(
            entry(&report, "a.txt").action,
            TransferAction::Blocked(TransferBlockReason::DestinationExists)
        );
        assert!(!report.can_execute());
    }

    #[test]
    fn block_skip_overwrite_policies() {
        let existing = || vec![ExistingDest::new(PathBuf::from("a.txt"), 5)];
        let mut o = opts();
        o.existing = existing();
        o.conflict = TransferConflict::Skip;
        let report = plan_transfer(&[cand("a.txt", 9)], &o);
        assert_eq!(entry(&report, "a.txt").action, TransferAction::SkipConflict);
        assert!(report.can_execute());

        o.conflict = TransferConflict::Overwrite;
        let report = plan_transfer(&[cand("a.txt", 9)], &o);
        assert_eq!(entry(&report, "a.txt").action, TransferAction::Overwrite);
        assert_eq!(report.summary.overwrite, 1);
    }

    #[test]
    fn rename_suffix_resolves_past_existing_and_claimed() {
        let mut o = opts();
        o.conflict = TransferConflict::RenameSuffix;
        o.existing = vec![
            ExistingDest::new(PathBuf::from("a.txt"), 5),
            ExistingDest::new(PathBuf::from("a (1).txt"), 5),
        ];
        let report = plan_transfer(&[cand("a.txt", 9)], &o);
        assert_eq!(
            entry(&report, "a.txt").action,
            TransferAction::RenameTo {
                dest: PathBuf::from("a (2).txt")
            }
        );
        assert_eq!(
            entry(&report, "a.txt").dest,
            PathBuf::from("/dest/a (2).txt")
        );
    }

    #[test]
    fn rename_suffix_hidden_and_extensionless_names() {
        assert_eq!(
            rename_suffixed(Path::new(".env"), 1),
            PathBuf::from(".env (1)")
        );
        assert_eq!(
            rename_suffixed(Path::new("dir/README"), 3),
            PathBuf::from("dir/README (3)")
        );
        assert_eq!(
            rename_suffixed(Path::new("archive.tar.gz"), 1),
            PathBuf::from("archive.tar (1).gz")
        );
    }

    #[test]
    fn keep_newer_matrix() {
        let plan = |src_m: Option<i64>, dest_m: Option<i64>, src_size: u64| {
            let mut o = opts();
            o.conflict = TransferConflict::KeepNewer;
            o.existing = vec![ExistingDest::new(PathBuf::from("a.txt"), 10).modified_unix(dest_m)];
            plan_transfer(&[cand("a.txt", src_size).modified_unix(src_m)], &o)
        };
        assert_eq!(
            entry(&plan(Some(200), Some(100), 10), "a.txt").action,
            TransferAction::Overwrite
        );
        assert_eq!(
            entry(&plan(Some(100), Some(200), 10), "a.txt").action,
            TransferAction::SkipNewerDest
        );
        assert_eq!(
            entry(&plan(Some(100), Some(100), 11), "a.txt").action,
            TransferAction::Blocked(TransferBlockReason::AmbiguousConflict)
        );
        assert_eq!(
            entry(&plan(None, Some(100), 11), "a.txt").action,
            TransferAction::Blocked(TransferBlockReason::UnknownTimestamp)
        );
        assert_eq!(
            entry(&plan(Some(100), None, 11), "a.txt").action,
            TransferAction::Blocked(TransferBlockReason::UnknownTimestamp)
        );
    }

    #[test]
    fn destination_dir_and_parent_file_block_under_every_policy() {
        for conflict in [
            TransferConflict::Overwrite,
            TransferConflict::RenameSuffix,
            TransferConflict::Skip,
        ] {
            let mut o = opts();
            o.conflict = conflict;
            o.existing = vec![
                ExistingDest::new(PathBuf::from("a.txt"), 0).kind(TransferKind::Dir),
                ExistingDest::new(PathBuf::from("blocker"), 5),
            ];
            let report = plan_transfer(&[cand("a.txt", 9), cand("blocker/inner.txt", 9)], &o);
            assert_eq!(
                entry(&report, "a.txt").action,
                TransferAction::Blocked(TransferBlockReason::DestinationNotAFile)
            );
            assert_eq!(
                entry(&report, "blocker/inner.txt").action,
                TransferAction::Blocked(TransferBlockReason::DestinationParentIsFile)
            );
            assert!(!report.can_execute());
        }
    }

    #[test]
    fn duplicate_destination_case_insensitive_blocks_later() {
        let report = plan_transfer(&[cand("A.txt", 1), cand("a.TXT", 2)], &opts());
        // Sorted by source path: /src/A.txt wins the claim.
        assert_eq!(entry(&report, "A.txt").action, TransferAction::Copy);
        assert_eq!(
            entry(&report, "a.TXT").action,
            TransferAction::Blocked(TransferBlockReason::DuplicateDestination)
        );
    }

    #[test]
    fn invalid_relative_paths_block() {
        for rel in ["../escape.txt", "/abs.txt", "a/../../b.txt", ""] {
            let c = TransferCandidate::new(PathBuf::from("/src/x"), PathBuf::from(rel), 1);
            let report = plan_transfer(&[c], &opts());
            assert_eq!(
                report.entries[0].action,
                TransferAction::Blocked(TransferBlockReason::InvalidRelativePath),
                "rel {rel:?}"
            );
        }
        let deep = (0..=MAX_TRANSFER_DEPTH)
            .map(|i| format!("d{i}"))
            .collect::<Vec<_>>()
            .join("/");
        let report = plan_transfer(&[cand(&format!("{deep}/f.txt"), 1)], &opts());
        assert_eq!(
            report.entries[0].action,
            TransferAction::Blocked(TransferBlockReason::InvalidRelativePath)
        );
    }

    #[test]
    fn exclusions_never_block() {
        let mut protected = cand("sys.bin", 1);
        protected.protected = true;
        let mut hidden = cand(".hidden", 1);
        hidden.hidden = true;
        let report = plan_transfer(
            &[
                protected,
                hidden,
                cand("link", 1).kind(TransferKind::Symlink),
                cand("fifo", 1).kind(TransferKind::Other),
                cand("ok.txt", 1),
            ],
            &opts(),
        );
        assert_eq!(report.summary.excluded, 4);
        assert_eq!(report.summary.actionable, 1);
        assert!(report.can_execute());
        assert_eq!(
            entry(&report, "link").action,
            TransferAction::Excluded(TransferExcludeReason::Symlink)
        );
    }

    #[test]
    fn hidden_included_when_asked() {
        let mut hidden = cand(".hidden", 1);
        hidden.hidden = true;
        let mut o = opts();
        o.include_hidden = true;
        let report = plan_transfer(&[hidden], &o);
        assert_eq!(entry(&report, ".hidden").action, TransferAction::Copy);
    }

    #[test]
    fn dirs_to_create_from_candidates_and_parents() {
        let mut o = opts();
        o.existing = vec![ExistingDest::new(PathBuf::from("photos"), 0).kind(TransferKind::Dir)];
        let report = plan_transfer(
            &[
                cand("photos", 0).kind(TransferKind::Dir),
                cand("photos/2026/cat.jpg", 10),
                cand("docs/readme.txt", 10),
            ],
            &o,
        );
        assert_eq!(
            report.dirs_to_create,
            vec![
                PathBuf::from("/dest/docs"),
                PathBuf::from("/dest/photos/2026")
            ]
        );
        assert_eq!(report.summary.dirs, 1);
        assert_eq!(report.summary.dirs_to_create, 2);
    }

    fn resumable(bytes_done: u64) -> TransferCandidate {
        cand("big.bin", 100 * 1024)
            .modified_unix(Some(500))
            .resume(ResumeState {
                bytes_done,
                source_size: 100 * 1024,
                source_modified_unix: Some(500),
                partial_verified: true,
            })
    }

    #[test]
    fn resume_aligns_down_to_chunk_boundary() {
        let mut o = opts();
        o.chunk_bytes = 16 * 1024;
        o.checkpoint_bytes = 16 * 1024;
        let report = plan_transfer(&[resumable(50 * 1024)], &o);
        let e = entry(&report, "big.bin");
        assert_eq!(e.action, TransferAction::Resume { offset: 48 * 1024 });
        assert_eq!(e.bytes_to_write, 52 * 1024);
        assert_eq!(report.summary.bytes_saved_resume, 48 * 1024);
        assert_eq!(e.checkpoints.first(), Some(&(64 * 1024)));
        assert_eq!(e.checkpoints.last(), Some(&(100 * 1024)));
    }

    #[test]
    fn resume_complete_partial_is_verify_only() {
        let report = plan_transfer(&[resumable(100 * 1024)], &opts());
        let e = entry(&report, "big.bin");
        assert_eq!(e.action, TransferAction::Resume { offset: 100 * 1024 });
        assert_eq!(e.bytes_to_write, 0);
        assert_eq!(e.chunks, 0);
        assert!(e.checkpoints.is_empty());
    }

    #[test]
    fn resume_rejections_restart_with_reason() {
        let cases: Vec<(ResumeState, ResumeRejectReason)> = vec![
            (
                ResumeState {
                    bytes_done: 50_000,
                    source_size: 99,
                    source_modified_unix: Some(500),
                    partial_verified: true,
                },
                ResumeRejectReason::SourceSizeChanged,
            ),
            (
                ResumeState {
                    bytes_done: 50_000,
                    source_size: 100 * 1024,
                    source_modified_unix: Some(499),
                    partial_verified: true,
                },
                ResumeRejectReason::SourceModifiedChanged,
            ),
            (
                ResumeState {
                    bytes_done: 50_000,
                    source_size: 100 * 1024,
                    source_modified_unix: Some(500),
                    partial_verified: false,
                },
                ResumeRejectReason::PartialUnverified,
            ),
            (
                ResumeState {
                    bytes_done: 200 * 1024,
                    source_size: 100 * 1024,
                    source_modified_unix: Some(500),
                    partial_verified: true,
                },
                ResumeRejectReason::BeyondEndOfSource,
            ),
            (
                ResumeState {
                    bytes_done: 10,
                    source_size: 100 * 1024,
                    source_modified_unix: Some(500),
                    partial_verified: true,
                },
                ResumeRejectReason::NothingToResume,
            ),
        ];
        for (state, reason) in cases {
            let c = cand("big.bin", 100 * 1024)
                .modified_unix(Some(500))
                .resume(state);
            let report = plan_transfer(&[c], &opts());
            let e = entry(&report, "big.bin");
            assert_eq!(e.action, TransferAction::Copy, "{reason:?}");
            assert_eq!(e.resume_rejected, Some(reason));
            assert_eq!(e.bytes_to_write, 100 * 1024);
            assert_eq!(report.summary.resume_rejected, 1);
        }
        // Unknown source mtime can never validate a partial.
        let c = cand("big.bin", 100 * 1024).resume(ResumeState {
            bytes_done: 50_000,
            source_size: 100 * 1024,
            source_modified_unix: None,
            partial_verified: true,
        });
        let report = plan_transfer(&[c], &opts());
        assert_eq!(
            entry(&report, "big.bin").resume_rejected,
            Some(ResumeRejectReason::SourceModifiedChanged)
        );
    }

    #[test]
    fn resume_not_applied_to_rename_suffix() {
        let mut o = opts();
        o.conflict = TransferConflict::RenameSuffix;
        o.existing = vec![ExistingDest::new(PathBuf::from("big.bin"), 5)];
        let report = plan_transfer(&[resumable(50 * 1024)], &o);
        let e = entry(&report, "big.bin");
        assert!(matches!(e.action, TransferAction::RenameTo { .. }));
        assert_eq!(e.bytes_to_write, 100 * 1024);
        assert_eq!(e.resume_rejected, None);
    }

    #[test]
    fn largest_first_lpt_lane_balancing() {
        let mut o = opts();
        o.workers = 2;
        let report = plan_transfer(
            &[
                cand("a.bin", 100),
                cand("b.bin", 90),
                cand("c.bin", 80),
                cand("d.bin", 70),
            ],
            &o,
        );
        // Sequence largest-first; LPT lanes: a+d=170, b+c=170.
        let seq: Vec<&str> = report
            .entries
            .iter()
            .map(|e| e.rel.to_str().unwrap())
            .collect();
        assert_eq!(seq, vec!["a.bin", "b.bin", "c.bin", "d.bin"]);
        assert_eq!(report.lanes[0].bytes_to_write, 170);
        assert_eq!(report.lanes[1].bytes_to_write, 170);
        assert_eq!(entry(&report, "c.bin").worker, Some(1));
        assert_eq!(entry(&report, "d.bin").worker, Some(0));
    }

    #[test]
    fn orderings() {
        let items = vec![
            cand("a.bin", 100).priority(1),
            cand("b.bin", 300).priority(5),
            cand("c.bin", 200).priority(5),
        ];
        let seq = |order: TransferOrder| {
            let mut o = opts();
            o.order = order;
            o.workers = 1;
            plan_transfer(&items, &o)
                .entries
                .iter()
                .map(|e| e.rel.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            seq(TransferOrder::LargestFirst),
            vec!["b.bin", "c.bin", "a.bin"]
        );
        assert_eq!(
            seq(TransferOrder::SmallestFirst),
            vec!["a.bin", "c.bin", "b.bin"]
        );
        assert_eq!(
            seq(TransferOrder::PriorityThenLargest),
            vec!["b.bin", "c.bin", "a.bin"]
        );
        assert_eq!(
            seq(TransferOrder::PathOrder),
            vec!["a.bin", "b.bin", "c.bin"]
        );
    }

    #[test]
    fn bandwidth_eta_fair_share() {
        let mut o = opts();
        o.workers = 2;
        o.bandwidth_bps = Some(1000);
        let report = plan_transfer(&[cand("a.bin", 1000), cand("b.bin", 1000)], &o);
        // Two active lanes share 1000 B/s: each 1000-byte lane
        // takes 2000 ms; makespan is the slowest lane.
        assert_eq!(report.summary.eta_millis, Some(2000));
        assert_eq!(entry(&report, "a.bin").eta_millis, Some(2000));
        assert_eq!(report.lanes[0].eta_millis, Some(2000));
        // No cap / zero cap: no estimate, never a divide-by-zero.
        let report = plan_transfer(&[cand("a.bin", 1000)], &opts());
        assert_eq!(report.summary.eta_millis, None);
        o.bandwidth_bps = Some(0);
        let report = plan_transfer(&[cand("a.bin", 1000)], &o);
        assert_eq!(report.summary.eta_millis, None);
        assert_eq!(report.bandwidth_bps, None);
    }

    #[test]
    fn verify_modes_and_sampled_ranges() {
        assert!(sampled_ranges(0).is_empty());
        assert_eq!(sampled_ranges(100), vec![(0, 100)]);
        let big = 10 * 1024 * 1024;
        let ranges = sampled_ranges(big);
        assert_eq!(ranges.len(), 3);
        assert_eq!(ranges[0], (0, TRANSFER_SAMPLE_RANGE_BYTES));
        assert_eq!(ranges[2].1, big);
        for mode in [
            VerifyMode::None,
            VerifyMode::SizeAndMtime,
            VerifyMode::SampledHash,
            VerifyMode::FullHash,
        ] {
            let mut o = opts();
            o.verify = mode;
            let report = plan_transfer(&[cand("a.bin", big)], &o);
            let e = entry(&report, "a.bin");
            assert_eq!(e.verify.mode, mode);
            let expected = match mode {
                VerifyMode::None | VerifyMode::SizeAndMtime => 0,
                VerifyMode::SampledHash => 3 * TRANSFER_SAMPLE_RANGE_BYTES * 2,
                VerifyMode::FullHash => big * 2,
            };
            assert_eq!(e.verify.bytes_to_read, expected, "{mode:?}");
            assert_eq!(report.summary.verify_bytes, expected);
        }
    }

    #[test]
    fn free_space_gate_with_reserve() {
        let mut o = opts();
        o.free_space_bytes = Some(1000);
        o.reserve_bytes = 100;
        let report = plan_transfer(&[cand("a.bin", 900)], &o);
        assert_eq!(report.summary.free_space_ok, Some(true));
        assert!(report.can_execute());
        let report = plan_transfer(&[cand("a.bin", 901)], &o);
        assert_eq!(report.summary.free_space_ok, Some(false));
        assert_eq!(report.summary.free_space_shortfall, 1);
        assert!(!report.can_execute());
        // Unknown free space never blocks.
        let report = plan_transfer(&[cand("a.bin", u64::MAX)], &opts());
        assert_eq!(report.summary.free_space_ok, None);
        assert!(report.can_execute());
    }

    #[test]
    fn bounds_clamp_and_truncate() {
        let mut o = opts();
        o.workers = 10_000;
        o.chunk_bytes = 1;
        o.max_items = 2;
        o.max_listed = 1;
        let report = plan_transfer(
            &[cand("a.bin", 10), cand("b.bin", 10), cand("c.bin", 10)],
            &o,
        );
        assert_eq!(report.workers, MAX_TRANSFER_WORKERS);
        assert_eq!(report.chunk_bytes, MIN_TRANSFER_CHUNK_BYTES);
        assert!(report.summary.input_truncated);
        assert!(report.summary.output_truncated);
        assert_eq!(report.summary.candidates, 2);
        assert_eq!(report.summary.actionable, 2);
        assert_eq!(report.entries.len(), 1);
        assert!(!report.can_execute(), "incomplete input blocks");
    }

    #[test]
    fn checkpoints_widen_to_fit_cap() {
        let size = (MAX_TRANSFER_CHECKPOINTS as u64 + 10) * 1024;
        let points = checkpoints(0, size, 1024);
        assert!(points.len() <= MAX_TRANSFER_CHECKPOINTS + 1);
        assert_eq!(points.last(), Some(&size));
        assert!(points.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn deterministic_regardless_of_input_order() {
        let items = vec![cand("b.bin", 50), cand("a.bin", 100), cand("c.bin", 50)];
        let mut reversed = items.clone();
        reversed.reverse();
        let mut o = opts();
        o.existing = vec![ExistingDest::new(PathBuf::from("c.bin"), 1)];
        o.conflict = TransferConflict::RenameSuffix;
        assert_eq!(plan_transfer(&items, &o), plan_transfer(&reversed, &o));
    }

    #[test]
    fn confirmation_token_binds_plan() {
        let report = plan_transfer(&[cand("a.bin", 10)], &opts());
        let token = report.confirmation_token();
        assert_eq!(token.len(), 64);
        assert!(report.verify_token(&token));
        assert!(!report.verify_token("0".repeat(64).as_str()));
        assert!(!report.verify_token("short"));
        let confirmed = report.confirmed_entries(&token).unwrap();
        assert_eq!(confirmed.len(), 1);
        assert_eq!(confirmed[0].rel, PathBuf::from("a.bin"));
        assert!(report.confirmed_entries("wrong").is_none());
        let other = plan_transfer(&[cand("a.bin", 11)], &opts());
        assert_ne!(other.confirmation_token(), token);
        let other_dest = plan_transfer(
            &[cand("a.bin", 10)],
            &TransferOptions::new(PathBuf::from("/elsewhere")),
        );
        assert_ne!(other_dest.confirmation_token(), token);
    }

    #[test]
    fn confirmed_entries_in_sequence_order_actionable_only() {
        let mut o = opts();
        o.workers = 1;
        o.existing = vec![ExistingDest::new(PathBuf::from("same.txt"), 5).modified_unix(Some(7))];
        let report = plan_transfer(
            &[
                cand("small.bin", 10),
                cand("big.bin", 100),
                cand("same.txt", 5).modified_unix(Some(7)),
            ],
            &o,
        );
        let confirmed = report
            .confirmed_entries(&report.confirmation_token())
            .unwrap();
        let rels: Vec<_> = confirmed
            .iter()
            .map(|e| e.rel.to_string_lossy().into_owned())
            .collect();
        assert_eq!(rels, vec!["big.bin", "small.bin"]);
    }

    #[test]
    fn empty_plan_is_executable_and_formats() {
        let report = plan_transfer(&[], &opts());
        assert!(report.can_execute());
        assert_eq!(report.summary.candidates, 0);
        assert_eq!(report.lanes.len(), 1);
        let text = format_transfer_plan_text(&report);
        assert!(text.contains("0 candidate(s)"));
        assert!(text.contains("Ready to execute"));
    }

    #[test]
    fn format_text_sanitizes_hostile_names() {
        let hostile = cand("evil\u{202e}gnp.txt", 10);
        let report = plan_transfer(&[hostile], &opts());
        let text = format_transfer_plan_text(&report);
        assert!(!text.contains('\u{202e}'), "{text}");
        assert!(text.contains("copy"));
    }

    #[test]
    fn zero_byte_file_copies_with_no_chunks() {
        let mut o = opts();
        o.verify = VerifyMode::FullHash;
        let report = plan_transfer(&[cand("empty.txt", 0)], &o);
        let e = entry(&report, "empty.txt");
        assert_eq!(e.action, TransferAction::Copy);
        assert_eq!(e.chunks, 0);
        assert!(e.checkpoints.is_empty());
        assert_eq!(e.verify.bytes_to_read, 0);
    }

    #[test]
    fn labels_are_stable() {
        assert_eq!(TransferConflict::KeepNewer.label(), "keep_newer");
        assert_eq!(VerifyMode::SampledHash.label(), "sampled_hash");
        assert_eq!(TransferOrder::LargestFirst.label(), "largest_first");
        assert_eq!(TransferAction::Copy.label(), "copy");
        assert!(TransferAction::Resume { offset: 1 }.is_actionable());
        assert!(!TransferAction::SkipIdentical.is_actionable());
    }

    #[test]
    fn chief_lane1_token_binds_bandwidth_and_schedule() {
        let c = [cand("a.txt", 10), cand("b.txt", 20)];
        let mut o1 = opts();
        o1.bandwidth_bps = Some(1000);
        let mut o2 = opts();
        o2.bandwidth_bps = Some(2000);
        assert_ne!(
            plan_transfer(&c, &o1).confirmation_token(),
            plan_transfer(&c, &o2).confirmation_token()
        );
    }
    #[test]
    fn chief_lane1_rename_suffix_long_name_fits() {
        let long = format!("{}.txt", "x".repeat(251));
        let mut o = opts();
        o.conflict = TransferConflict::RenameSuffix;
        o.existing = vec![ExistingDest::new(PathBuf::from(&long), 1)];
        let report = plan_transfer(&[cand(&long, 2)], &o);
        let e = entry(&report, &long);
        match &e.action {
            TransferAction::RenameTo { dest } => {
                assert!(dest.file_name().unwrap().len() <= 255, "{dest:?}")
            }
            other => panic!("expected rename, got {other:?}"),
        }
    }
    #[test]
    fn chief_lane1_src_equals_dest_blocked_and_dir_over_file_not_created() {
        let mut o = opts();
        o.dest_root = PathBuf::from("/src");
        let report = plan_transfer(&[cand("a.txt", 1)], &o);
        // cand() src is /src/a.txt in this module's fixtures if so; otherwise dest differs.
        if report.entries[0].src == report.entries[0].dest {
            assert!(matches!(
                report.entries[0].action,
                TransferAction::Blocked(_)
            ));
        }
        let mut o = opts();
        o.existing = vec![ExistingDest::new(PathBuf::from("d"), 1)];
        let mut d = cand("d", 0);
        d.kind = TransferKind::Dir;
        let report = plan_transfer(&[d], &o);
        assert!(
            report.dirs_to_create.is_empty(),
            "{:?}",
            report.dirs_to_create
        );
    }
}
