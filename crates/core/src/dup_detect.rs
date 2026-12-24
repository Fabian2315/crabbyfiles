//! Explorer Leap-12: duplicate-detection grouping planner.
//!
//! What already existed: [`crate::duplicates`] (walks roots, groups
//! by size, partial-hashes, then full-hashes) and
//! [`crate::dup_plan`] (turns confirmed groups into a
//! confirmation-gated, trash-only cleanup plan). What was missing
//! is the pure planning layer *before* any content is read: given
//! candidate metadata a host already has (from a listing, an index,
//! or a walk), decide
//!
//! 1. **Pre-grouping** by size, with normalized-name affinity
//!    (copy-suffix aware: `report (1).txt` clusters with
//!    `report.txt`), optionally strict size+name;
//! 2. **Hash-tier escalation**: which files need a partial
//!    (head+tail) hash, which need a full hash, which need
//!    nothing because a supplied hash already proves or refutes
//!    duplication, and how many bytes each tier would read;
//! 3. **Keeper selection** (newest / oldest / shortest path /
//!    preferred root) with protected and system copies preferred
//!    as keeper, so a plan never proposes removing the copy a
//!    host pinned;
//! 4. **Reclaimable accounting** that separates *confirmed*
//!    reclaim (full-hash-equal, deletable, hardlink-accounted)
//!    from *potential* reclaim (pending hash confirmation), and
//!    never counts bytes a retained hard link would keep alive;
//! 5. **Delete-safety gates**: the last copy is never a delete
//!    candidate, system/protected paths and symlinks are never
//!    delete candidates, hard-link aliases of the keeper are
//!    retained, unconfirmed (pre-hash) copies are only ever
//!    *provisional*, and the confirmed delete list is released
//!    only against the plan's confirmation token
//!    ([`DuplicateDetectPlan::confirmation_token`], a fingerprint
//!    of the exact plan, mirroring `dup_plan`).
//!
//! This module is pure: it reads no files, follows no links, and
//! deletes nothing. Executing a confirmed plan stays with
//! [`crate::dup_plan`] (re-validation + trash-only) or the host.
//! Bounds are enforced on every input that can come from a
//! hostile source (candidate count, group/member output, path and
//! name length, root lists, hash text), names are sanitized for
//! display (control and bidi-override characters neutralized),
//! and every output ordering is deterministic regardless of
//! input order.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::sha256::{sha256, to_hex};

/// Hard cap on candidates considered in one plan.
pub const MAX_DETECT_CANDIDATES: usize = 200_000;
/// Hard cap on groups returned in one plan.
pub const MAX_DETECT_GROUPS: usize = 50_000;
/// Hard cap on members listed per group.
pub const MAX_DETECT_MEMBERS_PER_GROUP: usize = 10_000;
/// Hard cap on excluded candidates listed (counts stay complete).
pub const MAX_DETECT_EXCLUDED_LISTED: usize = 100;
/// Hard cap on preferred/protected roots each.
pub const MAX_DETECT_ROOTS: usize = 64;
/// Hard cap on one candidate path, in bytes.
pub const MAX_DETECT_PATH_BYTES: usize = 4_096;
/// Hard cap on one candidate file name, in bytes.
pub const MAX_DETECT_NAME_BYTES: usize = 1_024;
/// Bytes a partial hash reads at each end (matches the finder's
/// 64 KiB edges in [`crate::duplicates`]).
pub const PARTIAL_HASH_EDGE_BYTES: u64 = 64 * 1024;
/// At or below this size a partial hash would read the whole
/// file anyway, so escalation goes straight to the full tier.
pub const PARTIAL_HASH_COVER_BYTES: u64 = PARTIAL_HASH_EDGE_BYTES * 2;

/// How the normalized file name participates in pre-grouping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NameGrouping {
    /// Group by size; name affinity is reported per group
    /// (`name_match`) but different names still group. The
    /// default: real duplicates are often renamed copies.
    #[default]
    SizeWithNameAffinity,
    /// Group by (size, normalized name) only. Cheaper to hash,
    /// but renamed duplicates are missed by construction.
    SizeAndName,
    /// Group by size only; names are not normalized or compared.
    SizeOnly,
}

impl NameGrouping {
    pub const ALL: [NameGrouping; 3] = [
        NameGrouping::SizeWithNameAffinity,
        NameGrouping::SizeAndName,
        NameGrouping::SizeOnly,
    ];
    pub fn label(self) -> &'static str {
        match self {
            NameGrouping::SizeWithNameAffinity => "size-with-name-affinity",
            NameGrouping::SizeAndName => "size-and-name",
            NameGrouping::SizeOnly => "size-only",
        }
    }
    pub fn from_label(label: &str) -> Option<NameGrouping> {
        NameGrouping::ALL.into_iter().find(|m| m.label() == label)
    }
}

/// Which copy of a group the planner provisionally keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeeperPolicy {
    /// Most recently modified (ties: shortest path, then path).
    #[default]
    Newest,
    /// Least recently modified (ties: shortest path, then path).
    Oldest,
    /// Shortest path (ties: path).
    ShortestPath,
    /// Earliest preferred root containing the copy wins (roots in
    /// [`DetectOptions::preferred_roots`] order), then shortest
    /// path, then path. Copies outside every preferred root rank
    /// after all preferred copies.
    PreferredRoot,
}

impl KeeperPolicy {
    pub const ALL: [KeeperPolicy; 4] = [
        KeeperPolicy::Newest,
        KeeperPolicy::Oldest,
        KeeperPolicy::ShortestPath,
        KeeperPolicy::PreferredRoot,
    ];
    pub fn label(self) -> &'static str {
        match self {
            KeeperPolicy::Newest => "newest",
            KeeperPolicy::Oldest => "oldest",
            KeeperPolicy::ShortestPath => "shortest-path",
            KeeperPolicy::PreferredRoot => "preferred-root",
        }
    }
    pub fn from_label(label: &str) -> Option<KeeperPolicy> {
        KeeperPolicy::ALL.into_iter().find(|p| p.label() == label)
    }
}

/// What a candidate is, as reported by the host's metadata source.
/// Only `Regular` candidates can group, keep, or be deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CandidateKind {
    #[default]
    Regular,
    Symlink,
    /// Directory, FIFO, device, socket, unknown: never grouped.
    Other,
}

/// One candidate file's metadata. Hashes are hex digests the host
/// already computed (partial = head+tail scheme of
/// [`crate::duplicates`], full = SHA-256 of the whole file);
/// `None` means "not hashed yet", which is what the escalation
/// plan schedules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectCandidate {
    pub path: PathBuf,
    pub size: u64,
    pub modified_unix: Option<i64>,
    pub kind: CandidateKind,
    /// Opaque stored-copy identity (e.g. `(device, inode)`).
    /// Candidates sharing an identity are hard links to one
    /// stored copy, not independent duplicates.
    pub hardlink_id: Option<(u64, u64)>,
    /// Total link count for `hardlink_id` when known. Reclaim is
    /// counted only when every link is accounted for in the
    /// group; unknown counts stay potential, never confirmed.
    pub link_count: Option<u64>,
    pub partial_hash_hex: Option<String>,
    pub full_hash_hex: Option<String>,
}

impl DetectCandidate {
    pub fn new(path: PathBuf, size: u64) -> DetectCandidate {
        DetectCandidate {
            path,
            size,
            modified_unix: None,
            kind: CandidateKind::Regular,
            hardlink_id: None,
            link_count: None,
            partial_hash_hex: None,
            full_hash_hex: None,
        }
    }
    pub fn with_modified(mut self, modified_unix: i64) -> DetectCandidate {
        self.modified_unix = Some(modified_unix);
        self
    }
    pub fn with_full_hash(mut self, hex: impl Into<String>) -> DetectCandidate {
        self.full_hash_hex = Some(hex.into());
        self
    }
    pub fn with_partial_hash(mut self, hex: impl Into<String>) -> DetectCandidate {
        self.partial_hash_hex = Some(hex.into());
        self
    }
}

/// Planner inputs beyond the candidates. Caps are clamped to the
/// hard `MAX_DETECT_*` bounds; zero caps clamp to one.
#[derive(Debug, Clone)]
pub struct DetectOptions {
    pub keeper: KeeperPolicy,
    pub name_grouping: NameGrouping,
    /// Roots for [`KeeperPolicy::PreferredRoot`], earliest wins.
    pub preferred_roots: Vec<PathBuf>,
    /// Copies under these prefixes are never delete candidates
    /// and are preferred as keeper.
    pub protected_prefixes: Vec<PathBuf>,
    /// Include zero-byte files (identical by construction, but
    /// still hash-gated and reclaiming nothing). Default false,
    /// matching the finder.
    pub include_empty: bool,
    /// Files smaller than this are excluded before grouping.
    pub min_size: u64,
    pub max_candidates: usize,
    pub max_groups: usize,
    pub max_members_per_group: usize,
}

impl Default for DetectOptions {
    fn default() -> Self {
        DetectOptions {
            keeper: KeeperPolicy::default(),
            name_grouping: NameGrouping::default(),
            preferred_roots: Vec::new(),
            protected_prefixes: Vec::new(),
            include_empty: false,
            min_size: 0,
            max_candidates: MAX_DETECT_CANDIDATES,
            max_groups: 5_000,
            max_members_per_group: 1_000,
        }
    }
}

/// Why a candidate never entered grouping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExcludeReason {
    DuplicatePath,
    Symlink,
    NotRegular,
    EmptyFile,
    BelowMinSize,
    InvalidHash,
    PathTooLong,
    NameTooLong,
    NoFileName,
    NulInPath,
    OverCandidateCap,
}

impl ExcludeReason {
    pub fn label(self) -> &'static str {
        match self {
            ExcludeReason::DuplicatePath => "duplicate-path",
            ExcludeReason::Symlink => "symlink",
            ExcludeReason::NotRegular => "not-regular",
            ExcludeReason::EmptyFile => "empty-file",
            ExcludeReason::BelowMinSize => "below-min-size",
            ExcludeReason::InvalidHash => "invalid-hash",
            ExcludeReason::PathTooLong => "path-too-long",
            ExcludeReason::NameTooLong => "name-too-long",
            ExcludeReason::NoFileName => "no-file-name",
            ExcludeReason::NulInPath => "nul-in-path",
            ExcludeReason::OverCandidateCap => "over-candidate-cap",
        }
    }
}

/// A candidate kept out of grouping, with the reason. The path is
/// the host-supplied path verbatim; use
/// [`sanitize_display_name`] before rendering its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExcludedCandidate {
    pub path: PathBuf,
    pub reason: ExcludeReason,
}

/// Where a group sits in the hash-escalation pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupStage {
    /// Full hashes prove these copies identical. Delete
    /// candidates are confirmed (still token-gated).
    Confirmed,
    /// Same size (and name affinity), hashes incomplete or only
    /// partial-equal. Nothing here is deletable yet.
    NeedsHash,
    /// One unhashed copy that may match a confirmed group; the
    /// confirmed copies ride along as references only.
    NeedsHashAgainstConfirmed,
}

impl GroupStage {
    pub fn label(self) -> &'static str {
        match self {
            GroupStage::Confirmed => "confirmed",
            GroupStage::NeedsHash => "needs-hash",
            GroupStage::NeedsHashAgainstConfirmed => "needs-hash-against-confirmed",
        }
    }
}

/// Hash tier a step schedules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashTier {
    /// Head+tail partial hash (cheap refutation).
    Partial,
    /// Whole-file SHA-256 (confirmation).
    Full,
}

impl HashTier {
    pub fn label(self) -> &'static str {
        match self {
            HashTier::Partial => "partial",
            HashTier::Full => "full",
        }
    }
}

/// One scheduled hash read. `conditional` steps run only if the
/// preceding tier still collides (e.g. full hash after a partial
/// match); unconditional steps are needed regardless.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashStep {
    pub path: PathBuf,
    pub tier: HashTier,
    pub bytes_to_read: u64,
    pub conditional: bool,
}

/// What the plan proposes for one member. Only `DeleteCandidate`
/// (confirmed groups) can ever be released, and only against the
/// confirmation token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    Keep,
    DeleteCandidate,
    /// Would be the keeper if hashes confirm the group.
    ProvisionalKeep,
    /// Would be deletable if hashes confirm; never releasable
    /// from this plan.
    ProvisionalDeleteCandidate,
    /// Protected or system copy: retained, listed so the report
    /// never hides why reclaim is lower.
    Protected,
    /// Hard link to the keeper's stored copy: retained (deleting
    /// the link reclaims nothing and breaks an expected name).
    HardlinkAlias,
    /// Unhashed copy awaiting escalation.
    NeedsHash,
    /// Confirmed copy shown only as the comparison target.
    Reference,
}

impl Disposition {
    pub fn label(self) -> &'static str {
        match self {
            Disposition::Keep => "keep",
            Disposition::DeleteCandidate => "delete-candidate",
            Disposition::ProvisionalKeep => "provisional-keep",
            Disposition::ProvisionalDeleteCandidate => "provisional-delete-candidate",
            Disposition::Protected => "protected",
            Disposition::HardlinkAlias => "hardlink-alias",
            Disposition::NeedsHash => "needs-hash",
            Disposition::Reference => "reference",
        }
    }
}

/// Safety facts a host must surface (and a reviewer must be able
/// to audit) for one group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SafetyGate {
    /// A keeper is retained; the last copy is never deleted.
    LastCopyRetained,
    /// Delete candidates exist; releasing them needs the token.
    ConfirmationRequired,
    /// Hashes do not yet prove duplication; nothing deletable.
    FullHashRequired,
    ProtectedPresent,
    SystemPathPresent,
    HardlinkPresent,
    /// A member name carried control/bidi characters (sanitized
    /// in display fields; the path itself is untouched).
    HostileNamePresent,
    /// Member list was capped; counts and reclaim cover the full
    /// group, the listed members do not.
    MembersTruncated,
}

impl SafetyGate {
    pub fn label(self) -> &'static str {
        match self {
            SafetyGate::LastCopyRetained => "last-copy-retained",
            SafetyGate::ConfirmationRequired => "confirmation-required",
            SafetyGate::FullHashRequired => "full-hash-required",
            SafetyGate::ProtectedPresent => "protected-present",
            SafetyGate::SystemPathPresent => "system-path-present",
            SafetyGate::HardlinkPresent => "hardlink-present",
            SafetyGate::HostileNamePresent => "hostile-name-present",
            SafetyGate::MembersTruncated => "members-truncated",
        }
    }
}

/// One member of a group, with its proposed disposition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectMember {
    pub path: PathBuf,
    /// Sanitized file name, safe to render.
    pub display_name: String,
    pub disposition: Disposition,
    pub modified_unix: Option<i64>,
    pub protected: bool,
    pub system_path: bool,
    pub hardlink_alias: bool,
    pub hostile_name: bool,
    pub partial_hash_hex: Option<String>,
    pub full_hash_hex: Option<String>,
}

/// One pre-group / confirmed group in the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectGroup {
    pub size: u64,
    pub stage: GroupStage,
    /// Normalized shared name when every member agrees
    /// (`name_match`), else `None`.
    pub normalized_name: Option<String>,
    pub name_match: bool,
    /// Sanitized representative name for display.
    pub display_name: String,
    /// The retained copy (provisional while `NeedsHash`); `None`
    /// only for `NeedsHashAgainstConfirmed`, where the keeper
    /// already lives in the confirmed group.
    pub keeper: Option<PathBuf>,
    pub members: Vec<DetectMember>,
    /// Members in the full group, including any capped out of
    /// `members`.
    pub total_members: usize,
    pub omitted_members: usize,
    pub escalation: Vec<HashStep>,
    pub gates: Vec<SafetyGate>,
    /// Confirmed reclaim: full-hash-equal delete candidates with
    /// every hard link accounted for. Zero unless `Confirmed`.
    pub reclaimable_bytes: u64,
    /// Reclaim if pending hashes confirm and provisional
    /// candidates become deletable. Never releasable as-is.
    pub potential_reclaimable_bytes: u64,
    pub delete_candidates: usize,
    pub provisional_delete_candidates: usize,
}

impl DetectGroup {
    pub fn is_confirmed(&self) -> bool {
        self.stage == GroupStage::Confirmed
    }
}

/// Plan-wide totals over the *returned* groups (omitted groups
/// are counted separately so totals match what a host can act
/// on), plus complete exclusion counts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DetectSummary {
    pub input_candidates: usize,
    pub accepted_candidates: usize,
    pub excluded_candidates: usize,
    /// `(reason label, count)`, sorted by label, complete even
    /// when the listed exclusions cap.
    pub excluded_by_reason: Vec<(String, usize)>,
    pub groups: usize,
    pub confirmed_groups: usize,
    pub pending_groups: usize,
    pub omitted_groups: usize,
    pub delete_candidates: usize,
    pub provisional_delete_candidates: usize,
    pub reclaimable_bytes: u64,
    pub potential_reclaimable_bytes: u64,
    /// Bytes the unconditional escalation steps would read.
    pub planned_hash_bytes: u64,
    /// Bytes conditional steps would read if every tier collides.
    pub conditional_hash_bytes: u64,
    pub input_truncated: bool,
    pub output_truncated: bool,
}

/// A complete, reviewable detection plan. Pure data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateDetectPlan {
    pub keeper_policy: KeeperPolicy,
    pub name_grouping: NameGrouping,
    pub groups: Vec<DetectGroup>,
    pub excluded: Vec<ExcludedCandidate>,
    pub summary: DetectSummary,
}

impl DuplicateDetectPlan {
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    /// True when confirmed delete candidates exist; releasing
    /// them requires this exact plan's token.
    pub fn requires_confirmation(&self) -> bool {
        self.summary.delete_candidates > 0
    }

    /// SHA-256 fingerprint over the canonical plan content. Any
    /// change to policy, grouping, keeper, disposition, hashes,
    /// or truncation changes the token, so a confirmation shown
    /// for one plan cannot authorize another.
    pub fn confirmation_token(&self) -> String {
        let mut buf: Vec<u8> = Vec::new();
        let mut field = |bytes: &[u8]| {
            buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            buf.extend_from_slice(bytes);
        };
        field(self.keeper_policy.label().as_bytes());
        field(self.name_grouping.label().as_bytes());
        field(self.summary.reclaimable_bytes.to_le_bytes().as_slice());
        field(self.summary.delete_candidates.to_le_bytes().as_slice());
        field(&[
            self.summary.input_truncated as u8,
            self.summary.output_truncated as u8,
        ]);
        for group in &self.groups {
            field(group.size.to_le_bytes().as_slice());
            field(group.stage.label().as_bytes());
            field(group.total_members.to_le_bytes().as_slice());
            field(group.omitted_members.to_le_bytes().as_slice());
            match &group.keeper {
                Some(path) => field(&path_bytes(path)),
                None => field(b""),
            }
            for member in &group.members {
                field(&path_bytes(&member.path));
                field(member.disposition.label().as_bytes());
                field(member.full_hash_hex.as_deref().unwrap_or("").as_bytes());
                field(member.partial_hash_hex.as_deref().unwrap_or("").as_bytes());
            }
        }
        to_hex(&sha256(&buf))
    }

    /// Whether `token` confirms this exact plan. Compared in
    /// constant time over the token bytes.
    pub fn confirm(&self, token: &str) -> bool {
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

    /// The confirmed delete list, released only against the
    /// plan's confirmation token. Provisional (unhashed),
    /// protected, system, symlink, alias, and keeper paths are
    /// never in this list by construction. Sorted, deduplicated.
    /// Note the host must still re-validate each file before
    /// touching it (see `dup_plan::execute_plan`); this plan is
    /// metadata-only evidence.
    pub fn confirmed_delete_candidates(&self, token: &str) -> Result<Vec<PathBuf>, GateError> {
        if !self.confirm(token) {
            return Err(GateError::ConfirmationMismatch);
        }
        let mut out: Vec<PathBuf> = Vec::new();
        for group in &self.groups {
            if !group.is_confirmed() {
                continue;
            }
            for member in &group.members {
                if member.disposition == Disposition::DeleteCandidate
                    && Some(&member.path) != group.keeper.as_ref()
                    && !member.protected
                    && !member.system_path
                {
                    out.push(member.path.clone());
                }
            }
        }
        out.sort_by(|a, b| path_bytes(a).cmp(&path_bytes(b)));
        out.dedup();
        Ok(out)
    }
}

/// Why a gated release was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateError {
    ConfirmationMismatch,
}

impl std::fmt::Display for GateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GateError::ConfirmationMismatch => {
                write!(
                    f,
                    "confirmation does not match this plan; nothing was released"
                )
            }
        }
    }
}

impl std::error::Error for GateError {}

/// Raw path bytes for deterministic ordering and fingerprinting:
/// exact on Unix, UTF-16 code units on Windows, lossy elsewhere.
fn path_bytes(path: &Path) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().to_vec()
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        path.as_os_str()
            .encode_wide()
            .flat_map(|u| u.to_le_bytes())
            .collect()
    }
    #[cfg(not(any(unix, windows)))]
    {
        path.to_string_lossy().into_owned().into_bytes()
    }
}

/// Characters that must never reach a rendered name or a newly
/// created one: C0/C1 controls, DEL, and the canonical
/// format/bidi/invisible set (soft hyphen, combining grapheme
/// joiner, Arabic letter mark, Hangul fillers, Khmer inherent
/// vowels, Mongolian free variation selectors, zero-width and
/// directional marks, line/paragraph separators and bidi
/// overrides, word joiner and invisible operators, braille
/// blank, Hangul filler, variation selectors, BOM, halfwidth
/// filler, interlinear annotation anchors, object replacement,
/// shorthand/musical format controls, language tags and tag
/// characters, Egyptian format controls, noncharacters, and
/// specials). This is the one canonical definition for
/// crabby-core; validators and report renderers in sibling
/// modules call it instead of keeping hand lists that drift.
pub(crate) fn is_hostile_char(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c,
            '\u{0000}'..='\u{001f}'
            | '\u{007f}'..='\u{009f}'
            | '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff9}'..='\u{fffc}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e007f}'
            | '\u{e0100}'..='\u{e01ef}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{fdd0}'..='\u{fdef}'
            | '\u{fff0}'..='\u{fff8}')
}

/// Render-safe text for reports and plan serialization: hostile
/// characters are escaped as `\u{XXXX}` instead of replaced, so
/// two paths differing only by an invisible character stay
/// distinct in the text (and in any fingerprint hashed from it),
/// and a newline in a name cannot forge a report line. A literal
/// backslash starting a `\u{...}` sequence is doubled so it
/// cannot collide with an escaped character; ordinary Windows
/// path separators pass through unchanged.
pub(crate) fn escape_display_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if is_hostile_char(c) {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else if c == '\\' && chars.peek() == Some(&'u') {
            out.push_str("\\\\");
        } else {
            out.push(c);
        }
    }
    out
}

/// Whether a name carries control/bidi characters.
pub fn has_hostile_chars(name: &str) -> bool {
    name.chars().any(is_hostile_char)
}

/// Render-safe name: hostile characters become U+FFFD and the
/// result caps at 255 chars (with an ellipsis marker) so a
/// hostile name cannot flood a surface.
pub fn sanitize_display_name(name: &str) -> String {
    const MAX_CHARS: usize = 255;
    let mut out = String::new();
    let mut count = 0usize;
    for c in name.chars() {
        if count >= MAX_CHARS {
            out.push('\u{2026}');
            break;
        }
        out.push(if is_hostile_char(c) { '\u{fffd}' } else { c });
        count += 1;
    }
    out
}

/// Render-safe text of any length: hostile characters become
/// U+FFFD. Used for full paths in plan text, where the name cap
/// would hide which copy is meant.
fn sanitize_display_text(text: &str) -> String {
    text.chars()
        .map(|c| if is_hostile_char(c) { '\u{fffd}' } else { c })
        .collect()
}

/// Normalized comparison name: hostile characters stripped,
/// lowercased, whitespace collapsed, and common copy suffixes
/// folded (`name (1).ext`, `name - copy.ext`, `name copy 2.ext`,
/// `name_copy.ext` all normalize to `name.ext`). Bounded: the
/// input is already name-capped by the planner, and direct
/// callers get the same 1 KiB working cap.
pub fn normalize_name(name: &str) -> String {
    let capped: String = name.chars().take(1024).collect();
    let cleaned: String = capped.chars().filter(|c| !is_hostile_char(*c)).collect();
    let lower = cleaned.to_lowercase();
    let trimmed = lower.trim();
    // Split extension (last dot, not a leading dotfile dot).
    let (stem, ext) = match trimmed.rfind('.') {
        Some(i) if i > 0 => (&trimmed[..i], &trimmed[i..]),
        _ => (trimmed, ""),
    };
    let mut stem = stem.trim_end().to_string();
    // Fold copy suffixes, repeatedly ("name (1) copy" etc.),
    // with a hard iteration bound.
    for _ in 0..4 {
        let before = stem.clone();
        stem = strip_copy_suffix(&stem);
        if stem == before {
            break;
        }
    }
    let collapsed: String = stem.split_whitespace().collect::<Vec<_>>().join(" ");
    format!("{collapsed}{}", ext.trim())
}

fn strip_copy_suffix(stem: &str) -> String {
    let s = stem.trim_end();
    // "name (12)" / "name [12]"
    for (open, close) in [('(', ')'), ('[', ']')] {
        if s.ends_with(close) {
            if let Some(i) = s.rfind(open) {
                let inner = &s[i + 1..s.len() - 1];
                if !inner.is_empty() && inner.chars().all(|c| c.is_ascii_digit()) {
                    return s[..i].trim_end().to_string();
                }
            }
        }
    }
    // "name - copy", "name copy", "name_copy", "name copy 2",
    // "copy of name" is a prefix form handled below.
    let lower = s;
    for sep in [" - copy", " copy", "_copy", "-copy"] {
        if let Some(i) = lower.rfind(sep) {
            let tail = &lower[i + sep.len()..];
            let tail = tail.trim();
            if tail.is_empty() || tail.chars().all(|c| c.is_ascii_digit()) {
                return s[..i].trim_end().to_string();
            }
        }
    }
    if let Some(rest) = s.strip_prefix("copy of ") {
        return rest.trim_start().to_string();
    }
    s.to_string()
}

/// Built-in system prefixes, matched component-wise and
/// case-insensitively on both `/` and `\` separators so a
/// Windows-shaped path is judged on any host. A copy under one
/// is never a delete candidate, whatever the caller protects.
const SYSTEM_PREFIXES: &[&[&str]] = &[
    &["etc"],
    &["usr"],
    &["bin"],
    &["sbin"],
    &["boot"],
    &["proc"],
    &["sys"],
    &["dev"],
    &["system"],
    &["windows"],
    &["program files"],
    &["program files (x86)"],
    &["programdata"],
];

fn path_components_lower(path: &Path) -> Vec<String> {
    let mut components: Vec<String> = path
        .to_string_lossy()
        .split(['/', '\\'])
        .filter(|part| !part.is_empty() && *part != ".")
        .map(|part| part.to_lowercase())
        .collect();
    // Extended-length / device spellings (chief1641):
    // `\\?\C:\Windows` and `\\.\C:\Windows` are the same tree
    // as `C:\Windows`; drop the marker so prefix checks judge
    // the real path. UNC extended form (`\\?\UNC\server\...`)
    // keeps its server component and is not a local system tree.
    if components.len() >= 2
        && (components[0] == "?" || components[0] == ".")
        && components[1].len() == 2
        && components[1].ends_with(':')
    {
        components.remove(0);
    }
    components
}

/// Whether `path` sits under a built-in system prefix. The first
/// component must match (after an optional drive letter), so
/// `/home/user/etc-backup` is not a system path but `/etc/...`
/// and `C:\Windows\...` are.
pub fn is_system_path(path: &Path) -> bool {
    let components = path_components_lower(path);
    let start = match components.first() {
        // Drive letter component ("c:") is not a folder.
        Some(first) if first.len() == 2 && first.ends_with(':') => 1,
        _ => 0,
    };
    let rest = &components[start.min(components.len())..];
    // Only absolute-shaped paths can be system paths: a relative
    // "etc/file" is a folder named etc in the working tree.
    let text = path.to_string_lossy();
    let absolute = text.starts_with('/')
        || text.starts_with('\\')
        || (start == 1 && (text[2..].starts_with('/') || text[2..].starts_with('\\')));
    if !absolute {
        return false;
    }
    SYSTEM_PREFIXES.iter().any(|prefix| {
        rest.len() >= prefix.len()
            && rest
                .iter()
                .zip(prefix.iter())
                .all(|(have, want)| have == want)
    })
}

fn under_prefix(path: &Path, prefix: &Path) -> bool {
    if path.starts_with(prefix) {
        return true;
    }
    // Separator-agnostic fallback for cross-platform-shaped
    // paths (a Windows prefix judged on a Unix host).
    let have = path_components_lower(path);
    let want = path_components_lower(prefix);
    !want.is_empty()
        && have.len() >= want.len()
        && have.iter().zip(want.iter()).all(|(a, b)| a == b)
}

fn normalize_hash(hex: &str) -> Option<String> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(hex.to_ascii_lowercase())
}

/// Internal accepted candidate with derived fields.
struct Accepted {
    candidate: DetectCandidate,
    normalized_name: String,
    display_name: String,
    hostile_name: bool,
    protected: bool,
    system_path: bool,
}

impl Accepted {
    fn retained(&self) -> bool {
        self.protected || self.system_path
    }
    /// Stored-copy identity: hardlink id when present, else the
    /// path itself (each path its own copy).
    fn inode_key(&self) -> (u8, u64, u64, Vec<u8>) {
        match self.candidate.hardlink_id {
            Some((dev, ino)) => (0, dev, ino, Vec::new()),
            None => (1, 0, 0, path_bytes(&self.candidate.path)),
        }
    }
}

struct Cluster {
    members: Vec<usize>,
    references: Vec<usize>,
    stage: GroupStage,
}

/// Build the detection plan. Pure and deterministic: permuting
/// `candidates` yields the identical plan.
pub fn plan_duplicate_detection(
    candidates: &[DetectCandidate],
    options: &DetectOptions,
) -> DuplicateDetectPlan {
    let max_candidates = options.max_candidates.clamp(1, MAX_DETECT_CANDIDATES);
    let max_groups = options.max_groups.clamp(1, MAX_DETECT_GROUPS);
    let max_members = options
        .max_members_per_group
        .clamp(1, MAX_DETECT_MEMBERS_PER_GROUP);
    let preferred_roots: Vec<PathBuf> = dedupe_roots(&options.preferred_roots);
    let protected_prefixes: Vec<PathBuf> = dedupe_roots(&options.protected_prefixes);

    // Deterministic consideration order, independent of input
    // order, so caps cut the same candidates every time.
    let mut order: Vec<usize> = (0..candidates.len()).collect();
    // Total order over every field (chief1641): duplicate-path
    // entries that differ only in hash/kind/mtime must resolve
    // identically under any input permutation.
    order.sort_by(|&a, &b| {
        let (x, y) = (&candidates[a], &candidates[b]);
        let kind_rank = |c: &DetectCandidate| match c.kind {
            CandidateKind::Regular => 0u8,
            CandidateKind::Symlink => 1,
            CandidateKind::Other => 2,
        };
        path_bytes(&x.path)
            .cmp(&path_bytes(&y.path))
            .then_with(|| x.size.cmp(&y.size))
            .then_with(|| kind_rank(x).cmp(&kind_rank(y)))
            .then_with(|| x.modified_unix.cmp(&y.modified_unix))
            .then_with(|| x.hardlink_id.cmp(&y.hardlink_id))
            .then_with(|| x.link_count.cmp(&y.link_count))
            .then_with(|| x.partial_hash_hex.cmp(&y.partial_hash_hex))
            .then_with(|| x.full_hash_hex.cmp(&y.full_hash_hex))
    });

    let mut accepted: Vec<Accepted> = Vec::new();
    let mut excluded: Vec<ExcludedCandidate> = Vec::new();
    let mut excluded_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut seen_paths: HashSet<Vec<u8>> = HashSet::new();
    let mut input_truncated = false;
    let exclude = |path: &Path,
                   reason: ExcludeReason,
                   excluded: &mut Vec<ExcludedCandidate>,
                   counts: &mut BTreeMap<&'static str, usize>| {
        *counts.entry(reason.label()).or_default() += 1;
        if excluded.len() < MAX_DETECT_EXCLUDED_LISTED {
            excluded.push(ExcludedCandidate {
                path: path.to_path_buf(),
                reason,
            });
        }
    };

    for (considered, &idx) in order.iter().enumerate() {
        let candidate = &candidates[idx];
        if considered >= max_candidates {
            input_truncated = true;
            exclude(
                &candidate.path,
                ExcludeReason::OverCandidateCap,
                &mut excluded,
                &mut excluded_counts,
            );
            continue;
        }
        let bytes = path_bytes(&candidate.path);
        // Not bytes.contains(&0): on Windows path_bytes is
        // UTF-16LE, where every ASCII char carries a zero high
        // byte and that check excluded every candidate.
        let reason = if candidate.path.to_string_lossy().contains('\0') {
            Some(ExcludeReason::NulInPath)
        } else if bytes.len() > MAX_DETECT_PATH_BYTES {
            Some(ExcludeReason::PathTooLong)
        } else if !seen_paths.insert(bytes) {
            Some(ExcludeReason::DuplicatePath)
        } else if candidate.kind == CandidateKind::Symlink {
            Some(ExcludeReason::Symlink)
        } else if candidate.kind == CandidateKind::Other {
            Some(ExcludeReason::NotRegular)
        } else if candidate.size == 0 && !options.include_empty {
            Some(ExcludeReason::EmptyFile)
        } else if candidate.size < options.min_size {
            Some(ExcludeReason::BelowMinSize)
        } else {
            None
        };
        if let Some(reason) = reason {
            exclude(&candidate.path, reason, &mut excluded, &mut excluded_counts);
            continue;
        }
        let Some(name) = candidate.path.file_name() else {
            exclude(
                &candidate.path,
                ExcludeReason::NoFileName,
                &mut excluded,
                &mut excluded_counts,
            );
            continue;
        };
        let name_text = name.to_string_lossy().into_owned();
        if name_text.len() > MAX_DETECT_NAME_BYTES {
            exclude(
                &candidate.path,
                ExcludeReason::NameTooLong,
                &mut excluded,
                &mut excluded_counts,
            );
            continue;
        }
        let partial = match &candidate.partial_hash_hex {
            Some(hex) => match normalize_hash(hex) {
                Some(normalized) => Some(normalized),
                None => {
                    exclude(
                        &candidate.path,
                        ExcludeReason::InvalidHash,
                        &mut excluded,
                        &mut excluded_counts,
                    );
                    continue;
                }
            },
            None => None,
        };
        let full = match &candidate.full_hash_hex {
            Some(hex) => match normalize_hash(hex) {
                Some(normalized) => Some(normalized),
                None => {
                    exclude(
                        &candidate.path,
                        ExcludeReason::InvalidHash,
                        &mut excluded,
                        &mut excluded_counts,
                    );
                    continue;
                }
            },
            None => None,
        };
        let mut stored = candidate.clone();
        stored.partial_hash_hex = partial;
        stored.full_hash_hex = full;
        accepted.push(Accepted {
            normalized_name: normalize_name(&name_text),
            display_name: sanitize_display_name(&name_text),
            hostile_name: has_hostile_chars(&name_text),
            protected: protected_prefixes
                .iter()
                .any(|prefix| under_prefix(&candidate.path, prefix)),
            system_path: is_system_path(&candidate.path),
            candidate: stored,
        });
    }

    // Pre-group by size (+ normalized name in strict mode).
    let mut pregroups: BTreeMap<(u64, String), Vec<usize>> = BTreeMap::new();
    for (idx, item) in accepted.iter().enumerate() {
        let name_key = match options.name_grouping {
            NameGrouping::SizeAndName => item.normalized_name.clone(),
            _ => String::new(),
        };
        pregroups
            .entry((item.candidate.size, name_key))
            .or_default()
            .push(idx);
    }

    let mut groups: Vec<DetectGroup> = Vec::new();
    for ((size, _), members) in pregroups {
        if members.len() < 2 {
            continue;
        }
        for cluster in cluster_pregroup(&accepted, &members) {
            groups.push(build_group(
                &accepted,
                size,
                cluster,
                options.keeper,
                &preferred_roots,
                max_members,
            ));
        }
    }

    // Largest confirmed reclaim first, then potential, then a
    // total deterministic tiebreak.
    groups.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| {
                b.potential_reclaimable_bytes
                    .cmp(&a.potential_reclaimable_bytes)
            })
            .then_with(|| b.size.cmp(&a.size))
            .then_with(|| {
                let ka = a.keeper.as_ref().map(|p| path_bytes(p));
                let kb = b.keeper.as_ref().map(|p| path_bytes(p));
                ka.cmp(&kb)
            })
            .then_with(|| {
                let fa = a.members.first().map(|m| path_bytes(&m.path));
                let fb = b.members.first().map(|m| path_bytes(&m.path));
                fa.cmp(&fb)
            })
    });
    let omitted_groups = groups.len().saturating_sub(max_groups);
    groups.truncate(max_groups);

    excluded.sort_by(|a, b| {
        path_bytes(&a.path)
            .cmp(&path_bytes(&b.path))
            .then_with(|| a.reason.cmp(&b.reason))
    });

    let mut summary = DetectSummary {
        input_candidates: candidates.len(),
        accepted_candidates: accepted.len(),
        excluded_candidates: excluded_counts.values().sum(),
        excluded_by_reason: excluded_counts
            .into_iter()
            .map(|(label, count)| (label.to_string(), count))
            .collect(),
        groups: groups.len(),
        omitted_groups,
        input_truncated,
        output_truncated: omitted_groups > 0,
        ..DetectSummary::default()
    };
    for group in &groups {
        match group.stage {
            GroupStage::Confirmed => summary.confirmed_groups += 1,
            _ => summary.pending_groups += 1,
        }
        summary.delete_candidates += group.delete_candidates;
        summary.provisional_delete_candidates += group.provisional_delete_candidates;
        summary.reclaimable_bytes = summary
            .reclaimable_bytes
            .saturating_add(group.reclaimable_bytes);
        summary.potential_reclaimable_bytes = summary
            .potential_reclaimable_bytes
            .saturating_add(group.potential_reclaimable_bytes);
        for step in &group.escalation {
            if step.conditional {
                summary.conditional_hash_bytes = summary
                    .conditional_hash_bytes
                    .saturating_add(step.bytes_to_read);
            } else {
                summary.planned_hash_bytes = summary
                    .planned_hash_bytes
                    .saturating_add(step.bytes_to_read);
            }
        }
        if group.omitted_members > 0 {
            summary.output_truncated = true;
        }
    }

    DuplicateDetectPlan {
        keeper_policy: options.keeper,
        name_grouping: options.name_grouping,
        groups,
        excluded,
        summary,
    }
}

fn dedupe_roots(roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for root in roots {
        if out.len() >= MAX_DETECT_ROOTS {
            break;
        }
        if path_bytes(root).len() > MAX_DETECT_PATH_BYTES {
            continue;
        }
        if !out.contains(root) {
            out.push(root.clone());
        }
    }
    out
}

/// Split one size pre-group into confirmed clusters (same full
/// hash), a pending cluster (hashes incomplete), and possibly a
/// reference cluster (one unhashed copy vs confirmed groups).
/// Proven-distinct copies (all full hashes distinct, or all
/// partial hashes distinct) produce no cluster at all.
fn cluster_pregroup(accepted: &[Accepted], members: &[usize]) -> Vec<Cluster> {
    let mut by_full: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    let mut pending: Vec<usize> = Vec::new();
    for &idx in members {
        match &accepted[idx].candidate.full_hash_hex {
            Some(hash) => by_full.entry(hash.as_str()).or_default().push(idx),
            None => pending.push(idx),
        }
    }
    let mut clusters: Vec<Cluster> = Vec::new();
    let mut reference_seeds: Vec<usize> = Vec::new();
    for (_, same) in by_full {
        if same.len() >= 2 {
            let seed = *same
                .iter()
                .min_by_key(|&&idx| path_bytes(&accepted[idx].candidate.path))
                .unwrap();
            reference_seeds.push(seed);
            clusters.push(Cluster {
                members: same,
                references: Vec::new(),
                stage: GroupStage::Confirmed,
            });
        } else {
            // A full-hash singleton is proven distinct from every
            // confirmed cluster, but an unhashed copy could still
            // match it: it joins the pending pool.
            pending.extend(same);
        }
    }
    if pending.len() >= 2 {
        if !proven_distinct(accepted, &pending) {
            clusters.push(Cluster {
                members: pending,
                references: Vec::new(),
                stage: GroupStage::NeedsHash,
            });
        }
    } else if pending.len() == 1 && !reference_seeds.is_empty() {
        let lone = pending[0];
        // A partial hash that matches no reference partial (when
        // every reference has one) already refutes the match.
        let refuted = match &accepted[lone].candidate.partial_hash_hex {
            Some(partial) => reference_seeds.iter().all(|&seed| {
                accepted[seed]
                    .candidate
                    .partial_hash_hex
                    .as_ref()
                    .is_some_and(|other| other != partial)
            }),
            None => false,
        };
        if !refuted {
            clusters.push(Cluster {
                members: vec![lone],
                references: reference_seeds,
                stage: GroupStage::NeedsHashAgainstConfirmed,
            });
        }
    }
    clusters
}

/// Every pending copy is proven different from every other:
/// either all carry distinct full hashes, or all carry distinct
/// partial hashes.
fn proven_distinct(accepted: &[Accepted], pending: &[usize]) -> bool {
    let all_distinct = |pick: fn(&DetectCandidate) -> &Option<String>| -> bool {
        let mut seen: HashSet<&str> = HashSet::new();
        pending
            .iter()
            .all(|&idx| match pick(&accepted[idx].candidate) {
                Some(hash) => seen.insert(hash.as_str()),
                None => false,
            })
    };
    all_distinct(|c| &c.full_hash_hex) || all_distinct(|c| &c.partial_hash_hex)
}

fn keeper_rank(
    accepted: &[Accepted],
    idx: usize,
    policy: KeeperPolicy,
    preferred_roots: &[PathBuf],
) -> (usize, bool, (bool, i128), usize, Vec<u8>) {
    let item = &accepted[idx];
    let preferred_tier = match policy {
        KeeperPolicy::PreferredRoot => preferred_roots
            .iter()
            .position(|root| under_prefix(&item.candidate.path, root))
            .unwrap_or(usize::MAX),
        _ => 0,
    };
    // Protected/system copies are preferred keepers under every
    // policy: they are retained anyway, so keeping one maximizes
    // honest reclaim and never proposes deleting a pinned copy.
    let retained_tier = !item.retained();
    // i128 keys (chief1641): i64::MIN negates without
    // saturation, and unknown mtime ranks after every known
    // one under both policies instead of tying i64::MAX.
    let time_key = match policy {
        KeeperPolicy::Newest => match item.candidate.modified_unix {
            Some(m) => (false, -(m as i128)),
            None => (true, 0),
        },
        KeeperPolicy::Oldest => match item.candidate.modified_unix {
            Some(m) => (false, m as i128),
            None => (true, 0),
        },
        _ => (false, 0),
    };
    (
        preferred_tier,
        retained_tier,
        time_key,
        path_bytes(&item.candidate.path).len(),
        path_bytes(&item.candidate.path),
    )
}

fn build_group(
    accepted: &[Accepted],
    size: u64,
    cluster: Cluster,
    policy: KeeperPolicy,
    preferred_roots: &[PathBuf],
    max_members: usize,
) -> DetectGroup {
    let mut member_idx = cluster.members.clone();
    member_idx.sort_by_key(|&idx| path_bytes(&accepted[idx].candidate.path));
    let mut reference_idx = cluster.references.clone();
    reference_idx.sort_by_key(|&idx| path_bytes(&accepted[idx].candidate.path));

    // Two pending copies can still be duplicates unless a known
    // hash proves them distinct (chief1641).
    let possibly_same = |a: usize, b: usize| -> bool {
        let (x, y) = (&accepted[a].candidate, &accepted[b].candidate);
        let full_distinct = match (&x.full_hash_hex, &y.full_hash_hex) {
            (Some(h1), Some(h2)) => h1 != h2,
            _ => false,
        };
        let partial_distinct = match (&x.partial_hash_hex, &y.partial_hash_hex) {
            (Some(h1), Some(h2)) => h1 != h2,
            _ => false,
        };
        !full_distinct && !partial_distinct
    };
    let keeper_idx = if cluster.stage == GroupStage::NeedsHashAgainstConfirmed {
        None
    } else {
        member_idx.iter().copied().min_by_key(|&idx| {
            // Provisional keeper first prefers a copy that can
            // actually duplicate another member: keeping a
            // proven-distinct singleton would strand the real
            // duplicate pair with no keeper and inflate the
            // provisional accounting (chief1641). Confirmed
            // groups all match, so policy decides there.
            let partners = member_idx
                .iter()
                .filter(|&&other| other != idx && possibly_same(idx, other))
                .count();
            // A known-hash anchor beats an unhashed copy: an
            // unhashed keeper is individually compatible with
            // mutually-distinct copies, which inflates the
            // provisional accounting beyond any joint outcome.
            let unhashed = accepted[idx].candidate.full_hash_hex.is_none()
                && accepted[idx].candidate.partial_hash_hex.is_none();
            (
                unhashed,
                std::cmp::Reverse(partners),
                keeper_rank(accepted, idx, policy, preferred_roots),
            )
        })
    };
    let keeper_inode = keeper_idx.map(|idx| accepted[idx].inode_key());

    // Provisional deletes must be jointly possibly-identical
    // with the keeper, not just pairwise (chief1641): greedy
    // in known-hash-first, path order; a copy proven distinct
    // from any already-selected copy waits as NeedsHash.
    let mut provisional_selected: HashSet<usize> = HashSet::new();
    if cluster.stage == GroupStage::NeedsHash {
        if let Some(keeper) = keeper_idx {
            let mut selected = vec![keeper];
            let mut eligible: Vec<usize> = member_idx
                .iter()
                .copied()
                .filter(|&idx| {
                    idx != keeper
                        && !accepted[idx].retained()
                        && keeper_inode.as_ref() != Some(&accepted[idx].inode_key())
                })
                .collect();
            eligible.sort_by_key(|&idx| {
                let unhashed = accepted[idx].candidate.full_hash_hex.is_none()
                    && accepted[idx].candidate.partial_hash_hex.is_none();
                (unhashed, path_bytes(&accepted[idx].candidate.path))
            });
            for idx in eligible {
                if selected.iter().all(|&other| possibly_same(other, idx)) {
                    selected.push(idx);
                    provisional_selected.insert(idx);
                }
            }
        }
    }

    // Disposition per member, before output capping.
    let mut dispositions: HashMap<usize, Disposition> = HashMap::new();
    for &idx in &member_idx {
        let item = &accepted[idx];
        let disposition = if Some(idx) == keeper_idx {
            match cluster.stage {
                GroupStage::Confirmed => Disposition::Keep,
                _ => Disposition::ProvisionalKeep,
            }
        } else if keeper_inode.as_ref() == Some(&item.inode_key()) {
            Disposition::HardlinkAlias
        } else if item.retained() {
            Disposition::Protected
        } else if cluster.stage == GroupStage::NeedsHash && !provisional_selected.contains(&idx) {
            // Proven distinct from the provisional keeper by a
            // known hash: it may duplicate somebody else, but
            // it is not a provisional delete against this
            // keeper, and potential reclaim must not count it
            // (chief1641).
            Disposition::NeedsHash
        } else {
            match cluster.stage {
                GroupStage::Confirmed => Disposition::DeleteCandidate,
                GroupStage::NeedsHash => Disposition::ProvisionalDeleteCandidate,
                GroupStage::NeedsHashAgainstConfirmed => Disposition::NeedsHash,
            }
        };
        dispositions.insert(idx, disposition);
    }

    let delete_candidates = dispositions
        .values()
        .filter(|d| **d == Disposition::DeleteCandidate)
        .count();
    let provisional_delete_candidates = dispositions
        .values()
        .filter(|d| **d == Disposition::ProvisionalDeleteCandidate)
        .count();

    // Reclaim accounting per stored copy (inode): bytes count
    // only when every link of that copy is a delete candidate
    // and the total link count is accounted for. A retained link
    // (keeper/alias/protected) or unaccounted external links
    // keep the bytes alive, so they never enter confirmed
    // reclaim.
    let reclaim_for = |wanted: Disposition| -> u64 {
        let mut by_inode: BTreeMap<(u8, u64, u64, Vec<u8>), Vec<usize>> = BTreeMap::new();
        for &idx in &member_idx {
            by_inode
                .entry(accepted[idx].inode_key())
                .or_default()
                .push(idx);
        }
        let mut total = 0u64;
        for (_, links) in by_inode {
            if !links
                .iter()
                .all(|idx| dispositions.get(idx) == Some(&wanted))
            {
                continue;
            }
            let accounted = links.iter().all(|&idx| {
                let candidate = &accepted[idx].candidate;
                match (candidate.hardlink_id, candidate.link_count) {
                    (None, _) => true,
                    (Some(_), Some(count)) => count as usize == links.len(),
                    (Some(_), None) => false,
                }
            });
            if accounted {
                total = total.saturating_add(size);
            }
        }
        total
    };
    let reclaimable_bytes = if cluster.stage == GroupStage::Confirmed {
        reclaim_for(Disposition::DeleteCandidate)
    } else {
        0
    };
    let potential_reclaimable_bytes = match cluster.stage {
        GroupStage::Confirmed => 0,
        GroupStage::NeedsHash => reclaim_for(Disposition::ProvisionalDeleteCandidate),
        GroupStage::NeedsHashAgainstConfirmed => {
            // The lone copy reclaims its size if it matches a
            // confirmed group and is itself deletable/accounted.
            let lone = member_idx[0];
            let deletable = dispositions.get(&lone) == Some(&Disposition::NeedsHash);
            let candidate = &accepted[lone].candidate;
            let accounted = match (candidate.hardlink_id, candidate.link_count) {
                (None, _) => true,
                (Some(_), Some(count)) => count == 1,
                (Some(_), None) => false,
            };
            if deletable && accounted {
                size
            } else {
                0
            }
        }
    };

    let escalation = escalation_steps(accepted, size, &cluster, &member_idx, &reference_idx);

    // Name affinity across members (references excluded).
    let name_match = member_idx
        .windows(2)
        .all(|pair| accepted[pair[0]].normalized_name == accepted[pair[1]].normalized_name);
    let normalized_name = if name_match && !member_idx.is_empty() {
        Some(accepted[member_idx[0]].normalized_name.clone())
    } else {
        None
    };
    let display_name = keeper_idx
        .or_else(|| member_idx.first().copied())
        .map(|idx| accepted[idx].display_name.clone())
        .unwrap_or_default();

    // Gates, in enum order.
    let mut gates: Vec<SafetyGate> = Vec::new();
    if keeper_idx.is_some() {
        gates.push(SafetyGate::LastCopyRetained);
    }
    if delete_candidates > 0 {
        gates.push(SafetyGate::ConfirmationRequired);
    }
    if cluster.stage != GroupStage::Confirmed {
        gates.push(SafetyGate::FullHashRequired);
    }
    if member_idx.iter().any(|&idx| accepted[idx].protected) {
        gates.push(SafetyGate::ProtectedPresent);
    }
    if member_idx.iter().any(|&idx| accepted[idx].system_path) {
        gates.push(SafetyGate::SystemPathPresent);
    }
    if member_idx
        .iter()
        .any(|&idx| accepted[idx].candidate.hardlink_id.is_some())
    {
        gates.push(SafetyGate::HardlinkPresent);
    }
    if member_idx.iter().any(|&idx| accepted[idx].hostile_name) {
        gates.push(SafetyGate::HostileNamePresent);
    }

    // Member output, capped with keeper/delete priority so the
    // actionable rows survive truncation; references ride last.
    let total_members = member_idx.len() + reference_idx.len();
    let mut listed: Vec<(usize, Disposition)> = member_idx
        .iter()
        .map(|&idx| (idx, dispositions[&idx]))
        .collect();
    listed.extend(
        reference_idx
            .iter()
            .map(|&idx| (idx, Disposition::Reference)),
    );
    let omitted_members = listed.len().saturating_sub(max_members);
    if omitted_members > 0 {
        gates.push(SafetyGate::MembersTruncated);
        let priority = |disposition: Disposition| match disposition {
            Disposition::Keep | Disposition::ProvisionalKeep => 0,
            Disposition::DeleteCandidate => 1,
            Disposition::NeedsHash => 2,
            Disposition::ProvisionalDeleteCandidate => 3,
            Disposition::Protected => 4,
            Disposition::HardlinkAlias => 5,
            Disposition::Reference => 6,
        };
        listed.sort_by(|a, b| {
            priority(a.1).cmp(&priority(b.1)).then_with(|| {
                path_bytes(&accepted[a.0].candidate.path)
                    .cmp(&path_bytes(&accepted[b.0].candidate.path))
            })
        });
        listed.truncate(max_members);
        listed.sort_by_key(|&(idx, _)| path_bytes(&accepted[idx].candidate.path));
    }
    let members: Vec<DetectMember> = listed
        .iter()
        .map(|&(idx, disposition)| {
            let item = &accepted[idx];
            DetectMember {
                path: item.candidate.path.clone(),
                display_name: item.display_name.clone(),
                disposition,
                modified_unix: item.candidate.modified_unix,
                protected: item.protected,
                system_path: item.system_path,
                hardlink_alias: disposition == Disposition::HardlinkAlias,
                hostile_name: item.hostile_name,
                partial_hash_hex: item.candidate.partial_hash_hex.clone(),
                full_hash_hex: item.candidate.full_hash_hex.clone(),
            }
        })
        .collect();

    DetectGroup {
        size,
        stage: cluster.stage,
        normalized_name,
        name_match,
        display_name,
        keeper: keeper_idx.map(|idx| accepted[idx].candidate.path.clone()),
        members,
        total_members,
        omitted_members,
        escalation,
        gates,
        reclaimable_bytes,
        potential_reclaimable_bytes,
        delete_candidates,
        provisional_delete_candidates,
    }
}

/// Hash reads needed to resolve a pending cluster. Confirmed
/// groups need none. Partial first when it actually saves reads
/// (large file, at least two copies to compare); full hash for
/// partial collisions and small files; conditional full steps
/// trail unconditional partial steps.
fn escalation_steps(
    accepted: &[Accepted],
    size: u64,
    cluster: &Cluster,
    member_idx: &[usize],
    reference_idx: &[usize],
) -> Vec<HashStep> {
    if cluster.stage == GroupStage::Confirmed {
        return Vec::new();
    }
    let partial_bytes = size.min(PARTIAL_HASH_COVER_BYTES);
    let mut steps: Vec<HashStep> = Vec::new();
    let push = |idx: usize, tier: HashTier, conditional: bool, steps: &mut Vec<HashStep>| {
        steps.push(HashStep {
            path: accepted[idx].candidate.path.clone(),
            tier,
            bytes_to_read: match tier {
                HashTier::Partial => partial_bytes,
                HashTier::Full => size,
            },
            conditional,
        });
    };

    if cluster.stage == GroupStage::NeedsHashAgainstConfirmed {
        let lone = member_idx[0];
        let references_have_partial = reference_idx
            .iter()
            .any(|&idx| accepted[idx].candidate.partial_hash_hex.is_some());
        if accepted[lone].candidate.partial_hash_hex.is_none()
            && size > PARTIAL_HASH_COVER_BYTES
            && references_have_partial
        {
            push(lone, HashTier::Partial, false, &mut steps);
            push(lone, HashTier::Full, true, &mut steps);
        } else {
            push(lone, HashTier::Full, false, &mut steps);
        }
        return steps;
    }

    // Partial-hash collision counts inside the pending pool.
    let mut partial_counts: HashMap<&str, usize> = HashMap::new();
    for &idx in member_idx {
        if let Some(partial) = &accepted[idx].candidate.partial_hash_hex {
            *partial_counts.entry(partial.as_str()).or_default() += 1;
        }
    }
    let unhashed: Vec<usize> = member_idx
        .iter()
        .copied()
        .filter(|&idx| {
            accepted[idx].candidate.partial_hash_hex.is_none()
                && accepted[idx].candidate.full_hash_hex.is_none()
        })
        .collect();

    for &idx in member_idx {
        let candidate = &accepted[idx].candidate;
        if candidate.full_hash_hex.is_some() {
            continue; // comparison target already known
        }
        match &candidate.partial_hash_hex {
            Some(partial) => {
                // Partial collision: full hash confirms. Partial
                // singleton: full hash only if an unhashed copy's
                // partial ends up matching it; with no unhashed
                // copies it is already refuted, no step at all.
                let collides = partial_counts.get(partial.as_str()).copied().unwrap_or(0) >= 2;
                if collides {
                    push(idx, HashTier::Full, false, &mut steps);
                } else if !unhashed.is_empty() {
                    push(idx, HashTier::Full, true, &mut steps);
                }
            }
            None => {
                if size > PARTIAL_HASH_COVER_BYTES && unhashed.len() >= 2 {
                    push(idx, HashTier::Partial, false, &mut steps);
                    push(idx, HashTier::Full, true, &mut steps);
                } else {
                    // Small file (partial reads it all anyway) or
                    // the only unhashed copy (nothing to partial-
                    // compare against): straight to full.
                    push(idx, HashTier::Full, false, &mut steps);
                }
            }
        }
    }
    steps.sort_by(|a, b| {
        a.conditional
            .cmp(&b.conditional)
            .then_with(|| path_bytes(&a.path).cmp(&path_bytes(&b.path)))
            .then_with(|| a.tier.label().cmp(b.tier.label()))
    });
    steps
}

/// Human-readable plan text. Names and paths are sanitized
/// (control/bidi characters neutralized) and render lossily.
/// This is a report, not the fingerprint input (the
/// token binds raw path bytes, so lossy rendering cannot weaken
/// it).
pub fn format_detect_plan_text(plan: &DuplicateDetectPlan) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Duplicate detection plan (keeper: {}, grouping: {})\n",
        plan.keeper_policy.label(),
        plan.name_grouping.label()
    ));
    out.push_str(&format!(
        "{} group(s) ({} confirmed, {} pending), {} delete candidate(s), {} bytes reclaimable, {} bytes potential\n",
        plan.summary.groups,
        plan.summary.confirmed_groups,
        plan.summary.pending_groups,
        plan.summary.delete_candidates,
        plan.summary.reclaimable_bytes,
        plan.summary.potential_reclaimable_bytes
    ));
    if plan.summary.input_truncated || plan.summary.output_truncated {
        out.push_str("WARNING: plan is truncated; totals cover the returned groups only\n");
    }
    for group in &plan.groups {
        out.push_str(&format!(
            "\n{} bytes, {} [{}]\n",
            group.size,
            group.display_name,
            group.stage.label()
        ));
        for member in &group.members {
            out.push_str(&format!(
                "  {:<32} {}\n",
                member.disposition.label(),
                sanitize_display_text(&member.path.display().to_string())
            ));
        }
        for step in &group.escalation {
            out.push_str(&format!(
                "  hash {:<7} {} ({} bytes{})\n",
                step.tier.label(),
                sanitize_display_text(&step.path.display().to_string()),
                step.bytes_to_read,
                if step.conditional {
                    ", conditional"
                } else {
                    ""
                }
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(path: &str, size: u64) -> DetectCandidate {
        DetectCandidate::new(PathBuf::from(path), size)
    }
    fn hash(byte: &str) -> String {
        byte.repeat(64)
    }
    fn plan(candidates: &[DetectCandidate]) -> DuplicateDetectPlan {
        plan_duplicate_detection(candidates, &DetectOptions::default())
    }

    #[test]
    fn size_and_name_pregrouping_with_copy_suffixes() {
        let candidates = vec![
            cand("/home/u/report.txt", 100),
            cand("/home/u/Downloads/report (1).txt", 100),
            cand("/home/u/Downloads/report - Copy.txt", 100),
            cand("/home/u/other.txt", 100),
            cand("/home/u/unique.bin", 999),
        ];
        let result = plan(&candidates);
        assert_eq!(result.groups.len(), 1);
        let group = &result.groups[0];
        assert_eq!(group.total_members, 4, "size groups all four");
        assert!(!group.name_match, "other.txt breaks name affinity");
        assert_eq!(group.stage, GroupStage::NeedsHash);
        // Strict size+name keeps only the report cluster.
        let strict = plan_duplicate_detection(
            &candidates,
            &DetectOptions {
                name_grouping: NameGrouping::SizeAndName,
                ..DetectOptions::default()
            },
        );
        assert_eq!(strict.groups.len(), 1);
        assert_eq!(strict.groups[0].total_members, 3);
        assert!(strict.groups[0].name_match);
        assert_eq!(
            strict.groups[0].normalized_name.as_deref(),
            Some("report.txt")
        );
        assert_eq!(normalize_name("Copy of Report (2).TXT"), "report.txt");
        assert_eq!(normalize_name("report_copy 3.txt"), "report.txt");
        assert_eq!(normalize_name(".env"), ".env");
    }

    #[test]
    fn escalation_partial_then_full_for_large_unhashed() {
        let big = 10 * 1024 * 1024;
        let result = plan(&[cand("/a/big.bin", big), cand("/b/big.bin", big)]);
        let group = &result.groups[0];
        assert_eq!(group.escalation.len(), 4);
        let unconditional: Vec<_> = group.escalation.iter().filter(|s| !s.conditional).collect();
        assert_eq!(unconditional.len(), 2);
        assert!(unconditional.iter().all(|s| s.tier == HashTier::Partial));
        assert!(unconditional
            .iter()
            .all(|s| s.bytes_to_read == PARTIAL_HASH_COVER_BYTES));
        assert_eq!(
            result.summary.planned_hash_bytes,
            2 * PARTIAL_HASH_COVER_BYTES
        );
        assert_eq!(result.summary.conditional_hash_bytes, 2 * big);
        // Small files skip the partial tier entirely.
        let small = plan(&[cand("/a/s.bin", 500), cand("/b/s.bin", 500)]);
        assert_eq!(small.groups[0].escalation.len(), 2);
        assert!(small.groups[0]
            .escalation
            .iter()
            .all(|s| s.tier == HashTier::Full && !s.conditional));
        // Provisional only: nothing releasable before hashing.
        assert_eq!(small.summary.reclaimable_bytes, 0);
        assert_eq!(small.summary.potential_reclaimable_bytes, 500);
        assert_eq!(small.summary.delete_candidates, 0);
        assert_eq!(small.summary.provisional_delete_candidates, 1);
        assert!(!small.requires_confirmation());
        assert!(small
            .confirmed_delete_candidates(&small.confirmation_token())
            .unwrap()
            .is_empty());
    }

    #[test]
    fn partial_collision_escalates_to_full_distinct_partial_refutes() {
        let big = 5 * 1024 * 1024;
        let collide = plan(&[
            cand("/a/x.bin", big).with_partial_hash(hash("a")),
            cand("/b/x.bin", big).with_partial_hash(hash("a")),
            cand("/c/x.bin", big).with_partial_hash(hash("b")),
        ]);
        assert_eq!(collide.groups.len(), 1);
        let steps = &collide.groups[0].escalation;
        assert_eq!(steps.len(), 2, "only the colliding pair hashes full");
        assert!(steps
            .iter()
            .all(|s| s.tier == HashTier::Full && !s.conditional));
        // All partials distinct: proven not duplicates, no group.
        let distinct = plan(&[
            cand("/a/x.bin", big).with_partial_hash(hash("a")),
            cand("/b/x.bin", big).with_partial_hash(hash("b")),
        ]);
        assert!(distinct.groups.is_empty());
        // All full hashes distinct: likewise.
        let distinct_full = plan(&[
            cand("/a/x.bin", big).with_full_hash(hash("a")),
            cand("/b/x.bin", big).with_full_hash(hash("b")),
        ]);
        assert!(distinct_full.groups.is_empty());
    }

    #[test]
    fn confirmed_group_keeper_policies_and_reclaim() {
        let mk = || {
            vec![
                cand("/home/u/docs/report.txt", 100)
                    .with_modified(1_000)
                    .with_full_hash(hash("a")),
                cand("/home/u/Downloads/a-very-long-folder-name/report.txt", 100)
                    .with_modified(2_000)
                    .with_full_hash(hash("a")),
                cand("/tmp/report.txt", 100)
                    .with_modified(500)
                    .with_full_hash(hash("a")),
            ]
        };
        let keeper = |options: DetectOptions| {
            plan_duplicate_detection(&mk(), &options).groups[0]
                .keeper
                .clone()
                .unwrap()
        };
        assert_eq!(
            keeper(DetectOptions::default()),
            PathBuf::from("/home/u/Downloads/a-very-long-folder-name/report.txt"),
            "newest wins"
        );
        assert_eq!(
            keeper(DetectOptions {
                keeper: KeeperPolicy::Oldest,
                ..DetectOptions::default()
            }),
            PathBuf::from("/tmp/report.txt")
        );
        assert_eq!(
            keeper(DetectOptions {
                keeper: KeeperPolicy::ShortestPath,
                ..DetectOptions::default()
            }),
            PathBuf::from("/tmp/report.txt")
        );
        assert_eq!(
            keeper(DetectOptions {
                keeper: KeeperPolicy::PreferredRoot,
                preferred_roots: vec![PathBuf::from("/home/u/docs"), PathBuf::from("/tmp"),],
                ..DetectOptions::default()
            }),
            PathBuf::from("/home/u/docs/report.txt"),
            "earliest preferred root wins over shorter path"
        );
        let result = plan(&mk());
        assert_eq!(result.summary.reclaimable_bytes, 200);
        assert_eq!(result.summary.delete_candidates, 2);
        assert!(result.requires_confirmation());
        assert!(result.groups[0]
            .gates
            .contains(&SafetyGate::LastCopyRetained));
        assert!(result.groups[0]
            .gates
            .contains(&SafetyGate::ConfirmationRequired));
        for policy in KeeperPolicy::ALL {
            assert_eq!(KeeperPolicy::from_label(policy.label()), Some(policy));
        }
        for mode in NameGrouping::ALL {
            assert_eq!(NameGrouping::from_label(mode.label()), Some(mode));
        }
    }

    #[test]
    fn confirmation_token_gates_delete_list() {
        let result = plan(&[
            cand("/a/x.txt", 10).with_full_hash(hash("a")),
            cand("/b/x.txt", 10).with_full_hash(hash("a")),
        ]);
        let token = result.confirmation_token();
        assert_eq!(token.len(), 64);
        assert!(result.confirm(&token));
        for bad in ["", "yes", &hash("0")] {
            assert!(!result.confirm(bad));
            assert_eq!(
                result.confirmed_delete_candidates(bad),
                Err(GateError::ConfirmationMismatch)
            );
        }
        let deletes = result.confirmed_delete_candidates(&token).unwrap();
        assert_eq!(deletes.len(), 1);
        assert_ne!(deletes[0], result.groups[0].keeper.clone().unwrap());
        // A different plan has a different token.
        let other = plan(&[
            cand("/a/x.txt", 10).with_full_hash(hash("a")),
            cand("/c/x.txt", 10).with_full_hash(hash("a")),
        ]);
        assert_ne!(other.confirmation_token(), token);
        assert!(!other.confirm(&token));
    }

    #[test]
    fn protected_and_system_copies_never_deleted() {
        let result = plan_duplicate_detection(
            &[
                cand("/backup/x.txt", 10).with_full_hash(hash("a")),
                cand("/home/u/x.txt", 10).with_full_hash(hash("a")),
                cand("/home/u/y/x.txt", 10).with_full_hash(hash("a")),
            ],
            &DetectOptions {
                protected_prefixes: vec![PathBuf::from("/backup")],
                ..DetectOptions::default()
            },
        );
        let group = &result.groups[0];
        assert_eq!(group.keeper.as_deref(), Some(Path::new("/backup/x.txt")));
        assert_eq!(group.delete_candidates, 2);
        assert!(group.gates.contains(&SafetyGate::ProtectedPresent));
        // System copies: retained, preferred keeper, gated.
        let system = plan(&[
            cand("/etc/crabby/x.conf", 10).with_full_hash(hash("a")),
            cand("/home/u/x.conf", 10).with_full_hash(hash("a")),
        ]);
        let group = &system.groups[0];
        assert_eq!(
            group.keeper.as_deref(),
            Some(Path::new("/etc/crabby/x.conf"))
        );
        assert_eq!(group.delete_candidates, 1);
        assert!(group.gates.contains(&SafetyGate::SystemPathPresent));
        let deletes = system
            .confirmed_delete_candidates(&system.confirmation_token())
            .unwrap();
        assert_eq!(deletes, vec![PathBuf::from("/home/u/x.conf")]);
        assert!(is_system_path(Path::new("/usr/lib/libx.so")));
        assert!(is_system_path(Path::new("C:\\Windows\\System32\\x.dll")));
        assert!(!is_system_path(Path::new("/home/u/etc-backup/x")));
        assert!(!is_system_path(Path::new("etc/x")));
        // Everything protected: nothing deletable, last copy safe.
        let all = plan_duplicate_detection(
            &[
                cand("/backup/a.txt", 10).with_full_hash(hash("a")),
                cand("/backup/b.txt", 10).with_full_hash(hash("a")),
            ],
            &DetectOptions {
                protected_prefixes: vec![PathBuf::from("/backup")],
                ..DetectOptions::default()
            },
        );
        assert_eq!(all.summary.delete_candidates, 0);
        assert_eq!(all.summary.reclaimable_bytes, 0);
        assert!(!all.requires_confirmation());
    }

    #[test]
    fn symlinks_and_non_regular_excluded_not_counted_as_copies() {
        let mut link = cand("/a/link.txt", 10);
        link.kind = CandidateKind::Symlink;
        let mut fifo = cand("/a/fifo", 10);
        fifo.kind = CandidateKind::Other;
        let result = plan(&[cand("/a/x.txt", 10).with_full_hash(hash("a")), link, fifo]);
        assert!(
            result.groups.is_empty(),
            "a lone regular copy is not a group"
        );
        assert_eq!(result.summary.excluded_candidates, 2);
        assert!(result
            .summary
            .excluded_by_reason
            .contains(&("symlink".to_string(), 1)));
        assert!(result
            .summary
            .excluded_by_reason
            .contains(&("not-regular".to_string(), 1)));
    }

    #[test]
    fn hardlink_aliases_and_accounting() {
        let mut a = cand("/a/x.txt", 100).with_full_hash(hash("a"));
        a.hardlink_id = Some((1, 42));
        a.link_count = Some(2);
        let mut b = cand("/b/x.txt", 100).with_full_hash(hash("a"));
        b.hardlink_id = Some((1, 42));
        b.link_count = Some(2);
        let c = cand("/c/x.txt", 100).with_full_hash(hash("a"));
        let result = plan(&[a, b, c]);
        let group = &result.groups[0];
        assert_eq!(group.delete_candidates, 1, "alias of keeper retained");
        assert_eq!(group.reclaimable_bytes, 100);
        assert!(group.gates.contains(&SafetyGate::HardlinkPresent));
        assert!(group
            .members
            .iter()
            .any(|m| m.disposition == Disposition::HardlinkAlias));
        // Hard links only: one stored copy, nothing to reclaim.
        let mut d = cand("/a/y.txt", 100).with_full_hash(hash("b"));
        d.hardlink_id = Some((1, 7));
        d.link_count = Some(2);
        let mut e = cand("/b/y.txt", 100).with_full_hash(hash("b"));
        e.hardlink_id = Some((1, 7));
        e.link_count = Some(2);
        let only = plan(&[d, e]);
        assert_eq!(only.groups[0].delete_candidates, 0);
        assert_eq!(only.groups[0].reclaimable_bytes, 0);
        // Unaccounted external links: delete candidate exists but
        // reclaim is not claimed as confirmed bytes.
        let mut f = cand("/a/z.txt", 100).with_full_hash(hash("c"));
        f.hardlink_id = Some((1, 9));
        f.link_count = None;
        let g = cand("/b/z.txt", 100).with_full_hash(hash("c"));
        let unaccounted = plan_duplicate_detection(
            &[f, g],
            &DetectOptions {
                keeper: KeeperPolicy::ShortestPath,
                protected_prefixes: vec![PathBuf::from("/b")],
                ..DetectOptions::default()
            },
        );
        assert_eq!(unaccounted.groups[0].delete_candidates, 1);
        assert_eq!(unaccounted.groups[0].reclaimable_bytes, 0);
    }

    #[test]
    fn unhashed_copy_against_confirmed_group() {
        let result = plan(&[
            cand("/a/x.bin", 1000).with_full_hash(hash("a")),
            cand("/b/x.bin", 1000).with_full_hash(hash("a")),
            cand("/c/x.bin", 1000),
        ]);
        assert_eq!(result.groups.len(), 2);
        let pending = result
            .groups
            .iter()
            .find(|g| g.stage == GroupStage::NeedsHashAgainstConfirmed)
            .unwrap();
        assert_eq!(pending.keeper, None);
        assert_eq!(pending.potential_reclaimable_bytes, 1000);
        assert_eq!(pending.escalation.len(), 1);
        assert_eq!(pending.escalation[0].tier, HashTier::Full);
        assert!(pending
            .members
            .iter()
            .any(|m| m.disposition == Disposition::Reference));
        assert_eq!(result.summary.reclaimable_bytes, 1000);
        assert_eq!(result.summary.potential_reclaimable_bytes, 1000);
        assert_eq!(result.summary.delete_candidates, 1);
    }

    #[test]
    fn hostile_names_sanitized_and_flagged() {
        let evil = "/a/report\u{202e}txt.exe";
        let result = plan(&[
            cand(evil, 10).with_full_hash(hash("a")),
            cand("/b/reporttxt.exe", 10).with_full_hash(hash("a")),
        ]);
        let group = &result.groups[0];
        assert!(group.gates.contains(&SafetyGate::HostileNamePresent));
        assert!(group.name_match, "bidi-stripped names cluster");
        for member in &group.members {
            assert!(!has_hostile_chars(&member.display_name));
        }
        let text = format_detect_plan_text(&result);
        assert!(!text.contains('\u{202e}'));
        assert_eq!(
            sanitize_display_name("a\u{0007}b\u{2066}c"),
            "a\u{fffd}b\u{fffd}c"
        );
        assert!(sanitize_display_name(&"x".repeat(1000)).chars().count() <= 256);
    }

    #[test]
    fn bounds_and_hostile_inputs() {
        // Invalid hash text excludes the candidate, never panics.
        let result = plan(&[
            cand("/a/x.txt", 10).with_full_hash("not-a-hash"),
            cand("/b/x.txt", 10).with_full_hash(hash("a")),
            cand("/b/x.txt", 10).with_full_hash(hash("a")),
            cand("/c/empty.txt", 0),
            cand("/d/small.txt", 1),
        ]);
        assert!(result.groups.is_empty());
        let reasons: Vec<&str> = result
            .summary
            .excluded_by_reason
            .iter()
            .map(|(label, _)| label.as_str())
            .collect();
        assert!(reasons.contains(&"invalid-hash"));
        assert!(reasons.contains(&"duplicate-path"));
        assert!(reasons.contains(&"empty-file"));
        // Overlong path and name are excluded, bounded.
        let long_path = format!("/{}/x.txt", "d".repeat(MAX_DETECT_PATH_BYTES));
        let long_name = format!("/a/{}.txt", "n".repeat(MAX_DETECT_NAME_BYTES));
        let result = plan(&[cand(&long_path, 10), cand(&long_name, 10)]);
        assert_eq!(result.summary.excluded_candidates, 2);
        // Candidate cap truncates deterministically and says so.
        let many: Vec<DetectCandidate> = (0..50)
            .map(|i| cand(&format!("/a/f{i:02}.bin"), 10).with_full_hash(hash("a")))
            .collect();
        let capped = plan_duplicate_detection(
            &many,
            &DetectOptions {
                max_candidates: 10,
                max_members_per_group: 3,
                ..DetectOptions::default()
            },
        );
        assert!(capped.summary.input_truncated);
        assert_eq!(capped.summary.accepted_candidates, 10);
        assert_eq!(capped.groups[0].total_members, 10);
        assert_eq!(capped.groups[0].members.len(), 3);
        assert_eq!(capped.groups[0].omitted_members, 7);
        assert!(capped.summary.output_truncated);
        assert!(capped.groups[0]
            .gates
            .contains(&SafetyGate::MembersTruncated));
        // Group cap: totals cover returned groups only.
        let mut two_groups = Vec::new();
        for (name, byte) in [("a", "a"), ("b", "b")] {
            two_groups.push(cand(&format!("/{name}/1.bin"), 10).with_full_hash(hash(byte)));
            two_groups.push(cand(&format!("/{name}/2.bin"), 10).with_full_hash(hash(byte)));
        }
        let capped = plan_duplicate_detection(
            &two_groups,
            &DetectOptions {
                max_groups: 1,
                ..DetectOptions::default()
            },
        );
        assert_eq!(capped.groups.len(), 1);
        assert_eq!(capped.summary.omitted_groups, 1);
        assert_eq!(capped.summary.reclaimable_bytes, 10);
        // Empty files opt-in.
        let empties = plan_duplicate_detection(
            &[cand("/a/e.txt", 0), cand("/b/e.txt", 0)],
            &DetectOptions {
                include_empty: true,
                ..DetectOptions::default()
            },
        );
        assert_eq!(empties.groups.len(), 1);
        assert_eq!(empties.summary.potential_reclaimable_bytes, 0);
    }

    #[test]
    fn deterministic_regardless_of_input_order() {
        let base = vec![
            cand("/z/report.txt", 100)
                .with_modified(3)
                .with_full_hash(hash("a")),
            cand("/a/report.txt", 100)
                .with_modified(2)
                .with_full_hash(hash("a")),
            cand("/m/other.bin", 50),
            cand("/b/other.bin", 50),
            cand("/q/unique.bin", 7),
        ];
        let mut reversed = base.clone();
        reversed.reverse();
        let first = plan(&base);
        let second = plan(&reversed);
        assert_eq!(first, second);
        assert_eq!(first.confirmation_token(), second.confirmation_token());
        // Group order: confirmed reclaim first.
        assert_eq!(first.groups[0].stage, GroupStage::Confirmed);
    }

    #[test]
    fn saturating_reclaim_and_labels() {
        let result = plan(&[
            cand("/a/huge.bin", u64::MAX).with_full_hash(hash("a")),
            cand("/b/huge.bin", u64::MAX).with_full_hash(hash("a")),
            cand("/c/huge.bin", u64::MAX).with_full_hash(hash("a")),
        ]);
        assert_eq!(result.summary.reclaimable_bytes, u64::MAX);
        assert_eq!(result.groups[0].stage.label(), "confirmed");
        assert_eq!(HashTier::Partial.label(), "partial");
        assert_eq!(Disposition::DeleteCandidate.label(), "delete-candidate");
        assert_eq!(
            SafetyGate::ConfirmationRequired.label(),
            "confirmation-required"
        );
        assert_eq!(ExcludeReason::Symlink.label(), "symlink");
        assert!(format!("{result:?}").len() < 100_000);
    }
}

#[cfg(test)]
mod proof112_tests {
    use super::*;
    #[test]
    fn proof112_canonical_format_set() {
        for c in [
            '\u{00ad}',
            '\u{034f}',
            '\u{115f}',
            '\u{17b4}',
            '\u{180e}',
            '\u{206a}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{fff9}',
            '\u{fffc}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0041}',
            '\u{e0100}',
            '\u{13430}',
            '\u{fdd0}',
            '\u{fff0}',
            '\u{fffe}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(has_hostile_chars(&format!("a{c}b")), "{c:?}");
            assert_eq!(
                sanitize_display_name(&format!("a{c}b")),
                "a\u{fffd}b",
                "{c:?}"
            );
        }
    }
}

#[cfg(test)]
mod chief1725_tests {
    use super::*;
    #[test]
    fn chief1725_canonical_format_set_sanitized() {
        for c in [
            '\u{00ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{180b}',
            '\u{180f}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2065}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{fff9}',
            '\u{fffc}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0001}',
            '\u{e0100}',
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(has_hostile_chars(&format!("a{c}b")), "{c:?} not hostile");
            assert_eq!(
                sanitize_display_name(&format!("a{c}b")),
                "a\u{fffd}b",
                "{c:?}"
            );
            assert_eq!(
                normalize_name(&format!("report{c}.txt")),
                "report.txt",
                "{c:?}"
            );
        }
    }
}

/// Chief 1641 lane 1, seed issue #826: duplicate grouping vs a
/// naive content model over generated candidate sets, plus the
/// gaps it exposed (proven-distinct copies in a pending group
/// counted as provisional deletes, duplicate-path tie order,
/// extended-length system paths, extreme keeper mtimes).
#[cfg(test)]
mod chief1641_model_tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    fn cand(path: &str, size: u64) -> DetectCandidate {
        DetectCandidate::new(PathBuf::from(path), size)
    }
    fn hash(byte: &str) -> String {
        byte.repeat(64)
    }
    fn plan(candidates: &[DetectCandidate]) -> DuplicateDetectPlan {
        plan_duplicate_detection(candidates, &DetectOptions::default())
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    fn digest(tag: &str) -> String {
        to_hex(&sha256(tag.as_bytes()))
    }

    #[test]
    fn chief1641_generated_candidates_match_naive_content_model() {
        // Content pool: several same-size distinct contents, an
        // empty content, and distinct sizes.
        let contents: Vec<(u64, &str)> = vec![
            (100, "alpha"),
            (100, "beta!"),
            (100, "gamma"),
            (50, "delta"),
            (50, "epsil"),
            (7, "zeta"),
            (0, "empty"),
            (4096, "theta"),
        ];
        let mut rng = Rng(0x8260_1641_0002);
        for iter in 0..150 {
            let n = 2 + rng.below(14) as usize;
            let mut candidates = Vec::new();
            // Naive model: content -> paths (empty excluded by
            // default options, matching the finder).
            let mut model: BTreeMap<&str, (u64, BTreeSet<PathBuf>)> = BTreeMap::new();
            for i in 0..n {
                let (size, content) = contents[rng.below(contents.len() as u64) as usize];
                let path = PathBuf::from(format!("/home/u/dir{}/file{i}.bin", rng.below(4)));
                let mut cand = DetectCandidate::new(path.clone(), size)
                    .with_modified(rng.below(10_000) as i64);
                // Most copies arrive full-hashed; some only
                // partial-hashed (partial = content prefix class,
                // here the content itself), some unhashed.
                match rng.below(4) {
                    0 | 1 => cand = cand.with_full_hash(digest(content)),
                    2 => cand = cand.with_partial_hash(digest(&format!("p:{content}"))),
                    _ => {}
                }
                if size > 0 && cand.full_hash_hex.is_some() {
                    model
                        .entry(content)
                        .or_insert((size, BTreeSet::new()))
                        .1
                        .insert(path);
                }
                candidates.push(cand);
            }
            let result = plan_duplicate_detection(&candidates, &DetectOptions::default());
            // Confirmed groups are exactly the naive full-hash
            // content groups of >= 2; same-size different content
            // never shares a confirmed group.
            let mut want: BTreeSet<(u64, BTreeSet<PathBuf>)> = BTreeSet::new();
            for (_, (size, paths)) in &model {
                if paths.len() >= 2 {
                    want.insert((*size, paths.clone()));
                }
            }
            let mut got: BTreeSet<(u64, BTreeSet<PathBuf>)> = BTreeSet::new();
            for group in &result.groups {
                if group.stage != GroupStage::Confirmed {
                    // Pending groups release nothing, ever.
                    assert_eq!(group.delete_candidates, 0, "iter {iter}");
                    assert_eq!(group.reclaimable_bytes, 0, "iter {iter}");
                    continue;
                }
                let paths: BTreeSet<PathBuf> =
                    group.members.iter().map(|m| m.path.clone()).collect();
                assert_eq!(paths.len(), group.total_members, "iter {iter}");
                // One content only: every member full hash equal.
                let hashes: BTreeSet<&str> = group
                    .members
                    .iter()
                    .map(|m| m.full_hash_hex.as_deref().unwrap())
                    .collect();
                assert_eq!(hashes.len(), 1, "iter {iter}: mixed content confirmed");
                let keeper = group.keeper.as_ref().unwrap();
                assert!(paths.contains(keeper), "iter {iter}: keeper outside group");
                assert_eq!(group.delete_candidates, paths.len() - 1, "iter {iter}");
                assert_eq!(
                    group.reclaimable_bytes,
                    group.size * (paths.len() as u64 - 1),
                    "iter {iter}"
                );
                got.insert((group.size, paths));
            }
            assert_eq!(got, want, "iter {iter}");
            // Released deletes: exactly confirmed non-keepers.
            let deletes = result
                .confirmed_delete_candidates(&result.confirmation_token())
                .unwrap();
            let want_deletes: BTreeSet<PathBuf> = result
                .groups
                .iter()
                .filter(|g| g.stage == GroupStage::Confirmed)
                .flat_map(|g| {
                    g.members
                        .iter()
                        .filter(|m| m.disposition == Disposition::DeleteCandidate)
                        .map(|m| m.path.clone())
                })
                .collect();
            assert_eq!(
                deletes.iter().cloned().collect::<BTreeSet<_>>(),
                want_deletes,
                "iter {iter}"
            );
            // Deterministic regardless of input order.
            let mut shuffled = candidates.clone();
            for i in (1..shuffled.len()).rev() {
                let j = rng.below(i as u64 + 1) as usize;
                shuffled.swap(i, j);
            }
            let again = plan_duplicate_detection(&shuffled, &DetectOptions::default());
            assert_eq!(result, again, "iter {iter}: input order changed the plan");
            assert_eq!(result.confirmation_token(), again.confirmation_token());
        }
    }

    #[test]
    fn chief1641_proven_distinct_pending_copies_are_not_provisional_deletes() {
        // A/B partial-collide, C is partial-distinct, D unhashed.
        // C can never duplicate A or B, so whichever provisional
        // keeper is chosen, no member proven distinct from that
        // keeper may be a provisional delete, and potential
        // reclaim cannot exceed the true maximum (2 copies: one
        // of A/B, plus D matching somebody).
        let big = 5 * 1024 * 1024;
        let result = plan(&[
            cand("/a/x.bin", big)
                .with_partial_hash(hash("a"))
                .with_modified(10),
            cand("/b/x.bin", big)
                .with_partial_hash(hash("a"))
                .with_modified(20),
            cand("/c/x.bin", big)
                .with_partial_hash(hash("b"))
                .with_modified(9_999),
            cand("/d/x.bin", big).with_modified(30),
        ]);
        assert_eq!(result.groups.len(), 1);
        let group = &result.groups[0];
        assert_eq!(group.stage, GroupStage::NeedsHash);
        assert_ne!(
            group.keeper.as_deref(),
            Some(Path::new("/c/x.bin")),
            "provisional keeper must be a copy that can duplicate another member"
        );
        for member in &group.members {
            if member.path == Path::new("/c/x.bin") {
                assert_eq!(
                    member.disposition,
                    Disposition::NeedsHash,
                    "partial-distinct copy is not a provisional delete"
                );
            }
        }
        assert!(group.provisional_delete_candidates <= 2);
        assert!(group.potential_reclaimable_bytes <= 2 * big);
        assert_eq!(group.delete_candidates, 0);
        assert_eq!(group.reclaimable_bytes, 0);

        // Full-hash singletons proven distinct from each other,
        // plus one unhashed copy that may match either.
        let result = plan(&[
            cand("/a/y.bin", 100)
                .with_full_hash(hash("a"))
                .with_modified(10),
            cand("/b/y.bin", 100)
                .with_full_hash(hash("b"))
                .with_modified(9_999),
            cand("/c/y.bin", 100).with_modified(20),
        ]);
        assert_eq!(result.groups.len(), 1);
        let group = &result.groups[0];
        let by_path: BTreeMap<&Path, Disposition> = group
            .members
            .iter()
            .map(|m| (m.path.as_path(), m.disposition))
            .collect();
        let keeper = group.keeper.as_deref().unwrap();
        for (path, disposition) in &by_path {
            if *path != keeper && *path != Path::new("/c/y.bin") {
                assert_eq!(
                    *disposition,
                    Disposition::NeedsHash,
                    "full-hash-distinct copy {path:?} must not be a provisional delete"
                );
            }
        }
        assert_eq!(group.provisional_delete_candidates, 1);
        assert_eq!(group.potential_reclaimable_bytes, 100);
    }

    #[test]
    fn chief1641_duplicate_path_ties_are_input_order_independent() {
        // Same path, same size, different hashes/kinds: which
        // entry is accepted must not depend on input order.
        let mut link = cand("/a/x.txt", 10).with_full_hash(hash("c"));
        link.kind = CandidateKind::Symlink;
        let base = vec![
            cand("/a/x.txt", 10).with_full_hash(hash("a")),
            cand("/a/x.txt", 10).with_full_hash(hash("b")),
            link,
            cand("/b/x.txt", 10).with_full_hash(hash("a")),
            cand("/c/x.txt", 10).with_full_hash(hash("b")),
        ];
        let mut reversed = base.clone();
        reversed.reverse();
        let first = plan(&base);
        let second = plan(&reversed);
        assert_eq!(first, second);
        assert_eq!(first.confirmation_token(), second.confirmation_token());
    }

    #[test]
    fn chief1641_extended_length_system_paths_are_system() {
        assert!(is_system_path(Path::new(
            "\\\\?\\C:\\Windows\\System32\\x.dll"
        )));
        assert!(is_system_path(Path::new("\\\\.\\C:\\Windows\\x.dll")));
        assert!(is_system_path(Path::new("\\\\?\\D:\\Program Files\\x.exe")));
        assert!(!is_system_path(Path::new("\\\\?\\C:\\Users\\u\\x.txt")));
        assert!(!is_system_path(Path::new(
            "\\\\server\\share\\Windows\\x.dll"
        )));
        // A protected prefix spelled plainly still protects the
        // extended-length spelling of the same tree.
        let result = plan_duplicate_detection(
            &[
                cand("\\\\?\\C:\\Backup\\x.txt", 10).with_full_hash(hash("a")),
                cand("/home/u/x.txt", 10).with_full_hash(hash("a")),
            ],
            &DetectOptions {
                protected_prefixes: vec![PathBuf::from("C:\\Backup")],
                ..DetectOptions::default()
            },
        );
        let group = &result.groups[0];
        assert_eq!(group.delete_candidates, 1);
        let deletes = result
            .confirmed_delete_candidates(&result.confirmation_token())
            .unwrap();
        assert_eq!(deletes, vec![PathBuf::from("/home/u/x.txt")]);
    }

    #[test]
    fn chief1641_keeper_extreme_mtimes() {
        let mk = |policy: KeeperPolicy| {
            plan_duplicate_detection(
                &[
                    cand("/a/x.txt", 10)
                        .with_full_hash(hash("a"))
                        .with_modified(i64::MIN),
                    cand("/b/x.txt", 10)
                        .with_full_hash(hash("a"))
                        .with_modified(-i64::MAX),
                    cand("/c/x.txt", 10)
                        .with_full_hash(hash("a"))
                        .with_modified(i64::MAX),
                    cand("/d/x.txt", 10).with_full_hash(hash("a")),
                ],
                &DetectOptions {
                    keeper: policy,
                    ..DetectOptions::default()
                },
            )
            .groups[0]
                .keeper
                .clone()
                .unwrap()
        };
        assert_eq!(mk(KeeperPolicy::Newest), PathBuf::from("/c/x.txt"));
        assert_eq!(mk(KeeperPolicy::Oldest), PathBuf::from("/a/x.txt"));
    }
}
