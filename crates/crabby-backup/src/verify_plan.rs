//! Restore-point verification planner (Leap-12): the dry-run
//! layer that decides *what to verify, how deeply, and when*
//! before any bytes are re-hashed, and which restore points must
//! never be pruned because they are the last known-good copy.
//!
//! [`crate::verify_snapshot`] proves one snapshot matches its own
//! manifest and [`crate::integrity`] checks the parent chain on
//! disk; [`crate::retention`] plans GFS pruning with safety
//! gates. This module is the missing planner between them, in
//! the same pure-function shape:
//!
//! * **Manifest completeness** — declared file-count / byte
//!   totals against the entries actually listed, missing or
//!   digest-mismatched manifests, duplicate paths, missing or
//!   malformed checksums, the same checksum recorded at two
//!   sizes, and hard-link secondaries whose primary is absent.
//! * **Hostile-manifest hardening** — path traversal (`..`,
//!   absolute paths, drive prefixes, backslash separators,
//!   empty / `.` components), control / bidi-override
//!   characters in ids, paths and link targets, symlink entries
//!   shadowing a file/dir, empty or escaping symlink targets,
//!   oversized ids/paths/targets. A hostile entry quarantines
//!   its restore point; it is never planned as restorable.
//! * **Checksum tiers** — manifest-only, deterministic sample
//!   (FNV-1a over point id + path + checksum, so the same point
//!   always samples the same files and a re-plan is stable), or
//!   full re-hash, chosen from verification age, with a
//!   per-window byte budget that downgrades or splits work
//!   instead of pretending it fits.
//! * **Chain integrity** — an incremental must reach a full
//!   through present, older, acyclic parents; a quarantined or
//!   missing ancestor blocks every dependent (restoring it
//!   would silently produce a partial tree).
//! * **Corruption quarantine** — a point that failed its last
//!   verification, or carries a severe finding, is quarantined:
//!   excluded from restore candidates, kept as evidence (never
//!   auto-pruned), and its dependents are blocked.
//! * **Scheduling windows** — verification only starts inside
//!   a daily local window (which may wrap midnight); outside it
//!   the plan defers to the next window start, computed from
//!   the caller-supplied `now`, never a hidden clock.
//! * **Safety gates** — no verified restore point at all, the
//!   newest point quarantined, every point quarantined, a
//!   broken chain, clock-skewed future points. And the hard
//!   rule, enforced by [`prune_guard`]: **the last verified
//!   restore point (and the chain ancestors it depends on, the
//!   newest point, and quarantined evidence) is never pruned**,
//!   whatever a retention policy says.
//!
//! Everything is a pure function over caller-supplied metadata:
//! no filesystem, no clock, no hashing, no deletion. Executing
//! verification stays with `verify_snapshot` behind its own
//! grants; this module only decides and explains. Manifests are
//! unsigned (crate-wide honest limit): this catches bit-rot,
//! partial copies, spliced manifests and hostile entries, not a
//! writer who can rewrite every manifest consistently.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::retention::GateSeverity;

/// Most restore points one verification plan will consider.
pub const MAX_VERIFY_POINTS: usize = 100_000;
/// Most manifest entries across all points in one plan. A
/// spliced input past it is refused, not planned into
/// unbounded memory.
pub const MAX_VERIFY_ENTRIES: usize = 2_000_000;
/// Findings kept per restore point; the exact total is still
/// reported (`findings_total`), truncation is never silent.
pub const MAX_FINDINGS_PER_POINT: usize = 256;
/// Sample paths listed per decision (the count/bytes are exact
/// even when the listing is capped).
pub const MAX_SAMPLE_PATHS_LISTED: usize = 1_000;
/// Longest restore-point id / entry path / link target treated
/// as legitimate; longer is splicing and quarantines the point.
pub const MAX_VERIFY_ID_LEN: usize = 256;
pub const MAX_VERIFY_PATH_LEN: usize = 4_096;
pub const MAX_VERIFY_TARGET_LEN: usize = 8_192;
/// Deepest incremental chain the planner will walk.
pub const MAX_CHAIN_DEPTH: usize = 1_024;
/// Longest policy text [`VerifyPolicy::from_text`] will parse.
pub const MAX_VERIFY_POLICY_TEXT_BYTES: usize = 4_096;

const DAY: u64 = 86_400;
const MINUTE: u64 = 60;

/// Whether a restore point stands alone or depends on a parent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestorePointKind {
    Full,
    Incremental,
}

impl RestorePointKind {
    pub fn label(self) -> &'static str {
        match self {
            RestorePointKind::Full => "full",
            RestorePointKind::Incremental => "incremental",
        }
    }
}

/// One manifest entry as the planner sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyEntryKind {
    File,
    Dir,
    /// Preserved symlink; `target` is the verbatim recorded
    /// target (never resolved by this planner).
    Symlink {
        target: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyEntry {
    pub path: String,
    pub size: u64,
    /// Recorded checksum hex; `None` for dirs/symlinks and for
    /// files whose manifest row carries none (a finding).
    pub sha256_hex: Option<String>,
    pub kind: VerifyEntryKind,
    /// Primary path for a hard-link secondary, when recorded.
    pub hardlink_of: Option<String>,
}

impl VerifyEntry {
    pub fn file(path: impl Into<String>, size: u64, sha256_hex: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            size,
            sha256_hex: Some(sha256_hex.into()),
            kind: VerifyEntryKind::File,
            hardlink_of: None,
        }
    }
    pub fn dir(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            size: 0,
            sha256_hex: None,
            kind: VerifyEntryKind::Dir,
            hardlink_of: None,
        }
    }
    pub fn symlink(path: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            size: 0,
            sha256_hex: None,
            kind: VerifyEntryKind::Symlink {
                target: target.into(),
            },
            hardlink_of: None,
        }
    }
}

/// Caller-supplied facts about one restore point. Unknowns stay
/// `None` and are reported as unknown, never assumed good: a
/// point with no verification record is *due*, not verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestorePointMeta {
    pub id: String,
    pub created_unix: u64,
    pub kind: RestorePointKind,
    pub parent_id: Option<String>,
    /// False when the manifest file itself is absent/unreadable.
    pub manifest_present: bool,
    /// `Some(false)` = manifest digest does not match the digest
    /// its child recorded (rewritten/spliced); `None` = unknown.
    pub manifest_digest_ok: Option<bool>,
    pub entries: Vec<VerifyEntry>,
    /// File count / total bytes the manifest header declares,
    /// when it declares them; checked against `entries`.
    pub declared_file_count: Option<usize>,
    pub declared_total_bytes: Option<u64>,
    /// Last verification of any tier, and whether it passed.
    pub last_verified_unix: Option<u64>,
    pub last_verify_ok: Option<bool>,
    /// Last *full* re-hash that passed; drives the full tier.
    pub last_full_verified_unix: Option<u64>,
    /// User pinned / hold-locked: prune-protected like retention.
    pub pinned: bool,
    pub locked: bool,
}

impl RestorePointMeta {
    pub fn new(id: impl Into<String>, created_unix: u64, kind: RestorePointKind) -> Self {
        Self {
            id: id.into(),
            created_unix,
            kind,
            parent_id: None,
            manifest_present: true,
            manifest_digest_ok: None,
            entries: Vec::new(),
            declared_file_count: None,
            declared_total_bytes: None,
            last_verified_unix: None,
            last_verify_ok: None,
            last_full_verified_unix: None,
            pinned: false,
            locked: false,
        }
    }
    fn file_entries(&self) -> impl Iterator<Item = &VerifyEntry> {
        self.entries
            .iter()
            .filter(|e| e.kind == VerifyEntryKind::File)
    }
    fn total_file_bytes(&self) -> u64 {
        self.file_entries()
            .fold(0u64, |a, e| a.saturating_add(e.size))
    }
}

/// Verification policy for [`plan_verification`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyPolicy {
    /// Sample tier size as a percentage of file entries, 1..=100.
    pub sample_percent: u32,
    /// Sample at least this many files (bounded by what exists).
    pub sample_min_files: usize,
    /// Sample at most this many files in one run.
    pub sample_max_files: usize,
    /// A point whose last passed full verification is older than
    /// this (or absent) is due a full re-hash.
    pub full_every_days: u64,
    /// A point verified (any tier) within this many days is
    /// skipped as recently verified.
    pub sample_every_days: u64,
    /// Daily window start, minute of day in the caller's local
    /// frame (0..=1439). The planner does no timezone math: the
    /// caller passes `now` already shifted to that frame.
    pub window_start_minute: u32,
    /// Window length in minutes, 1..=1440 (1440 = always open).
    /// May wrap past midnight.
    pub window_minutes: u32,
    /// Byte budget for one window; work past it is split across
    /// windows (full) or deferred, never silently dropped.
    /// `None` = unbounded.
    pub max_bytes_per_window: Option<u64>,
    /// Quarantine points with severe findings / failed verify.
    /// Disabling is allowed for report-only hosts, but the plan
    /// then carries a warning gate saying so.
    pub quarantine_on_corruption: bool,
}

impl Default for VerifyPolicy {
    fn default() -> Self {
        Self {
            sample_percent: 5,
            sample_min_files: 16,
            sample_max_files: 10_000,
            full_every_days: 30,
            sample_every_days: 7,
            window_start_minute: 2 * 60,
            window_minutes: 240,
            max_bytes_per_window: None,
            quarantine_on_corruption: true,
        }
    }
}

/// Canonical policy number: digits only, no sign, no leading
/// zeros. `+5`/`05` parse in Rust but are not spellings the
/// policy writers emit; accepting them lets a spliced file
/// smuggle values past a reader that compares text.
fn parse_policy_u64(v: &str) -> Option<u64> {
    if v.is_empty()
        || v.len() > 20
        || !v.bytes().all(|b| b.is_ascii_digit())
        || (v.len() > 1 && v.starts_with('0'))
    {
        return None;
    }
    v.parse().ok()
}

impl VerifyPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=100).contains(&self.sample_percent) {
            return Err(format!(
                "sample_percent {} outside 1..=100",
                self.sample_percent
            ));
        }
        if self.sample_min_files > MAX_VERIFY_ENTRIES {
            return Err(format!(
                "sample_min_files {} over the {MAX_VERIFY_ENTRIES} limit",
                self.sample_min_files
            ));
        }
        if self.sample_max_files == 0 || self.sample_max_files > MAX_VERIFY_ENTRIES {
            return Err(format!(
                "sample_max_files {} outside 1..={MAX_VERIFY_ENTRIES}",
                self.sample_max_files
            ));
        }
        if self.sample_min_files > self.sample_max_files {
            return Err("sample_min_files exceeds sample_max_files".into());
        }
        for (name, v) in [
            ("full_every_days", self.full_every_days),
            ("sample_every_days", self.sample_every_days),
        ] {
            if v == 0 || v > 36_500 {
                return Err(format!("{name} {v} outside 1..=36500"));
            }
        }
        if self.window_start_minute > 1_439 {
            return Err(format!(
                "window_start_minute {} outside 0..=1439",
                self.window_start_minute
            ));
        }
        if self.window_minutes == 0 || self.window_minutes > 1_440 {
            return Err(format!(
                "window_minutes {} outside 1..=1440",
                self.window_minutes
            ));
        }
        if self.max_bytes_per_window == Some(0) {
            return Err("max_bytes_per_window must be positive or none".into());
        }
        Ok(())
    }

    /// Strict `key=value` text form, mirroring the retention
    /// policy codec: unknown/duplicate keys and oversized input
    /// are refused instead of guessed at.
    pub fn to_text(&self) -> String {
        let budget = match self.max_bytes_per_window {
            Some(n) => n.to_string(),
            None => "none".into(),
        };
        format!(
            "sample_percent={} sample_min_files={} sample_max_files={} \
             full_every_days={} sample_every_days={} window_start_minute={} \
             window_minutes={} max_bytes_per_window={budget} \
             quarantine_on_corruption={}",
            self.sample_percent,
            self.sample_min_files,
            self.sample_max_files,
            self.full_every_days,
            self.sample_every_days,
            self.window_start_minute,
            self.window_minutes,
            self.quarantine_on_corruption,
        )
    }

    pub fn from_text(text: &str) -> Result<Self, String> {
        if text.len() > MAX_VERIFY_POLICY_TEXT_BYTES {
            return Err(format!(
                "verify policy text over the {MAX_VERIFY_POLICY_TEXT_BYTES}-byte limit"
            ));
        }
        let mut policy = Self::default();
        let mut seen: HashSet<&str> = HashSet::new();
        for token in text.split_whitespace() {
            let (key, value) = token
                .split_once('=')
                .ok_or_else(|| format!("malformed verify policy token {token:?}"))?;
            if !seen.insert(key) {
                return Err(format!("duplicate verify policy key {key:?}"));
            }
            let num = |v: &str| -> Result<u64, String> {
                parse_policy_u64(v)
                    .ok_or(())
                    .map_err(|_| format!("verify policy {key}={v:?} is not a number"))
            };
            match key {
                "sample_percent" => {
                    policy.sample_percent = u32::try_from(num(value)?)
                        .map_err(|_| "sample_percent out of range".to_string())?
                }
                "sample_min_files" => {
                    policy.sample_min_files = usize::try_from(num(value)?)
                        .map_err(|_| "sample_min_files out of range".to_string())?
                }
                "sample_max_files" => {
                    policy.sample_max_files = usize::try_from(num(value)?)
                        .map_err(|_| "sample_max_files out of range".to_string())?
                }
                "full_every_days" => policy.full_every_days = num(value)?,
                "sample_every_days" => policy.sample_every_days = num(value)?,
                "window_start_minute" => {
                    policy.window_start_minute = u32::try_from(num(value)?)
                        .map_err(|_| "window_start_minute out of range".to_string())?
                }
                "window_minutes" => {
                    policy.window_minutes = u32::try_from(num(value)?)
                        .map_err(|_| "window_minutes out of range".to_string())?
                }
                "max_bytes_per_window" => {
                    policy.max_bytes_per_window = if value == "none" {
                        None
                    } else {
                        Some(num(value)?)
                    }
                }
                "quarantine_on_corruption" => {
                    policy.quarantine_on_corruption = match value {
                        "true" => true,
                        "false" => false,
                        _ => {
                            return Err(format!(
                                "quarantine_on_corruption={value:?} is not true/false"
                            ))
                        }
                    }
                }
                other => return Err(format!("unknown verify policy key {other:?}")),
            }
        }
        if seen.is_empty() {
            // An empty/comment-only file is a truncated policy,
            // not a request for defaults.
            return Err("empty verify policy text".into());
        }
        policy.validate()?;
        Ok(policy)
    }

    /// Is `now` (caller-local frame) inside the daily window?
    pub fn in_window(&self, now_unix: u64) -> bool {
        if self.window_minutes >= 1_440 {
            return true;
        }
        let minute = ((now_unix % DAY) / MINUTE) as u32;
        // u64 math: a directly-constructed (unvalidated) policy
        // with huge fields must not overflow-panic here.
        let start = u64::from(self.window_start_minute);
        let end = start + u64::from(self.window_minutes);
        let minute = u64::from(minute);
        if end <= 1_440 {
            minute >= start && minute < end
        } else {
            // Wraps midnight.
            minute >= start || minute < end - 1_440
        }
    }

    /// Next window start strictly after the current window (or
    /// the upcoming one when outside): the earliest time >= now
    /// at which a window opens. `now` itself when always open.
    pub fn next_window_start(&self, now_unix: u64) -> u64 {
        if self.window_minutes >= 1_440 {
            return now_unix;
        }
        let day_start = now_unix - (now_unix % DAY);
        let today = day_start.saturating_add(u64::from(self.window_start_minute) * MINUTE);
        if today > now_unix {
            today
        } else {
            today.saturating_add(DAY)
        }
    }
}

/// How deeply a point will be checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChecksumTier {
    /// Manifest structure/completeness only; no file bytes read.
    ManifestOnly,
    /// Deterministic subset of files re-hashed.
    Sample,
    /// Every file re-hashed.
    Full,
}

impl ChecksumTier {
    pub fn label(self) -> &'static str {
        match self {
            ChecksumTier::ManifestOnly => "manifest-only",
            ChecksumTier::Sample => "sample",
            ChecksumTier::Full => "full",
        }
    }
}

/// One manifest/chain problem. `severe` findings quarantine the
/// point (when the policy enables quarantine); warnings do not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindingKind {
    MissingManifest,
    ManifestDigestMismatch,
    DeclaredCountMismatch,
    DeclaredBytesMismatch,
    DuplicateId,
    DuplicatePath,
    EmptyPath,
    PathTraversal,
    AbsolutePath,
    BackslashSeparator,
    ControlCharacters,
    OversizedId,
    OversizedPath,
    OversizedLinkTarget,
    MissingChecksum,
    MalformedChecksum,
    ChecksumSizeConflict,
    HardlinkPrimaryMissing,
    HardlinkSelfReference,
    SymlinkShadowsEntry,
    SymlinkEmptyTarget,
    SymlinkEscapesRoot,
    SymlinkAbsoluteTarget,
    IncrementalWithoutParent,
    ParentMissing,
    ParentIsSelf,
    ParentNotOlder,
    ChainCycle,
    ChainTooDeep,
    ChainNoFullRoot,
    FullWithParent,
    FutureDated,
    LastVerifyFailed,
}

impl FindingKind {
    pub fn label(self) -> &'static str {
        use FindingKind::*;
        match self {
            MissingManifest => "manifest missing",
            ManifestDigestMismatch => "manifest digest mismatch",
            DeclaredCountMismatch => "declared file count mismatch",
            DeclaredBytesMismatch => "declared byte total mismatch",
            DuplicateId => "duplicate restore point id",
            DuplicatePath => "duplicate entry path",
            EmptyPath => "empty entry path",
            PathTraversal => "path traversal component",
            AbsolutePath => "absolute entry path",
            BackslashSeparator => "backslash path separator",
            ControlCharacters => "control characters",
            OversizedId => "oversized restore point id",
            OversizedPath => "oversized entry path",
            OversizedLinkTarget => "oversized symlink target",
            MissingChecksum => "file without checksum",
            MalformedChecksum => "malformed checksum",
            ChecksumSizeConflict => "same checksum, different sizes",
            HardlinkPrimaryMissing => "hard-link primary missing",
            HardlinkSelfReference => "hard-link references itself",
            SymlinkShadowsEntry => "symlink shadows another entry",
            SymlinkEmptyTarget => "symlink with empty target",
            SymlinkEscapesRoot => "symlink target escapes snapshot root",
            SymlinkAbsoluteTarget => "symlink with absolute target",
            IncrementalWithoutParent => "incremental without parent",
            ParentMissing => "parent restore point missing",
            ParentIsSelf => "restore point is its own parent",
            ParentNotOlder => "parent not older than child",
            ChainCycle => "parent chain cycle",
            ChainTooDeep => "parent chain too deep",
            ChainNoFullRoot => "chain does not end in a full",
            FullWithParent => "full restore point records a parent",
            FutureDated => "future-dated (clock skew)",
            LastVerifyFailed => "last verification failed",
        }
    }
    /// Severe = the point cannot be trusted as restorable.
    pub fn is_severe(self) -> bool {
        use FindingKind::*;
        !matches!(
            self,
            FullWithParent | FutureDated | SymlinkAbsoluteTarget | DeclaredBytesMismatch
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyFinding {
    pub point_id: String,
    pub kind: FindingKind,
    pub detail: String,
}

/// What the plan says to do with one restore point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyAction {
    /// Verify now (inside the window) at this tier. `paths` is
    /// the bounded sample listing for the sample tier; counts
    /// and bytes are exact for every tier.
    VerifyNow {
        tier: ChecksumTier,
        files_to_hash: usize,
        bytes_to_hash: u64,
        paths: Vec<String>,
        /// Windows the byte budget needs for this work (>1 when
        /// a full check is split); 1 when it fits.
        windows_needed: u64,
    },
    /// Due, but outside the scheduling window.
    DeferOutsideWindow {
        tier: ChecksumTier,
        next_window_start_unix: u64,
    },
    /// Verified recently enough; nothing due.
    SkipRecentlyVerified { next_due_unix: u64 },
    /// Corrupt/hostile: excluded from restore candidates, kept
    /// as evidence, never auto-pruned.
    Quarantine { reasons: Vec<String> },
    /// An ancestor is quarantined/missing, so this point cannot
    /// be restored whole even if its own entries check out.
    BlockedByChain { ancestor_id: String },
}

impl VerifyAction {
    pub fn label(&self) -> &'static str {
        match self {
            VerifyAction::VerifyNow { .. } => "verify now",
            VerifyAction::DeferOutsideWindow { .. } => "deferred (outside window)",
            VerifyAction::SkipRecentlyVerified { .. } => "recently verified",
            VerifyAction::Quarantine { .. } => "quarantined",
            VerifyAction::BlockedByChain { .. } => "blocked by chain",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyDecision {
    pub point_id: String,
    pub kind: RestorePointKind,
    pub created_unix: u64,
    pub action: VerifyAction,
    /// Bounded finding list; `findings_total` is exact.
    pub findings: Vec<VerifyFinding>,
    pub findings_total: usize,
    /// True when this point is prune-protected (last verified,
    /// its chain ancestors, newest, pinned/locked, quarantined
    /// evidence). See [`prune_guard`].
    pub prune_protected: bool,
    pub explanation: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyGate {
    pub severity: GateSeverity,
    pub code: &'static str,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationPlan {
    pub decisions: Vec<VerifyDecision>,
    pub gates: Vec<VerifyGate>,
    /// Newest point known verified-good and not quarantined.
    pub last_verified_id: Option<String>,
    pub quarantined_ids: Vec<String>,
    pub total_bytes_to_hash: u64,
    pub in_window: bool,
}

impl VerificationPlan {
    pub fn is_blocked(&self) -> bool {
        self.gates.iter().any(|g| g.severity == GateSeverity::Block)
    }
    pub fn summary(&self) -> String {
        let count = |pred: &dyn Fn(&VerifyAction) -> bool| {
            self.decisions.iter().filter(|d| pred(&d.action)).count()
        };
        format!(
            "{} restore point(s): {} verify now, {} deferred, {} recently verified, \
             {} quarantined, {} chain-blocked; last verified {}; {} gate(s)",
            self.decisions.len(),
            count(&|a| matches!(a, VerifyAction::VerifyNow { .. })),
            count(&|a| matches!(a, VerifyAction::DeferOutsideWindow { .. })),
            count(&|a| matches!(a, VerifyAction::SkipRecentlyVerified { .. })),
            count(&|a| matches!(a, VerifyAction::Quarantine { .. })),
            count(&|a| matches!(a, VerifyAction::BlockedByChain { .. })),
            self.last_verified_id.as_deref().unwrap_or("none"),
            self.gates.len(),
        )
    }
    pub fn explain_lines(&self) -> Vec<String> {
        let mut lines = vec![self.summary()];
        for d in &self.decisions {
            lines.push(format!(
                "{} [{}] {}: {}",
                d.point_id,
                d.kind.label(),
                d.action.label(),
                d.explanation
            ));
        }
        for g in &self.gates {
            lines.push(format!("gate {}: {}", g.code, g.message));
        }
        lines
    }
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(|c| c.is_control()) || crate::has_invisible_format(s)
}

/// Validate one manifest-relative path. Returns the finding
/// kind when hostile/malformed. Legitimate paths are POSIX-style
/// relative paths with non-empty, non-dot components.
fn path_finding(path: &str) -> Option<FindingKind> {
    if path.is_empty() {
        return Some(FindingKind::EmptyPath);
    }
    if path.len() > MAX_VERIFY_PATH_LEN {
        return Some(FindingKind::OversizedPath);
    }
    if has_control_chars(path) {
        return Some(FindingKind::ControlCharacters);
    }
    if path.contains('\\') {
        return Some(FindingKind::BackslashSeparator);
    }
    if path.starts_with('/') {
        return Some(FindingKind::AbsolutePath);
    }
    // Windows drive prefix "C:" / "C:/..." smuggled into a
    // POSIX-style manifest.
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Some(FindingKind::AbsolutePath);
    }
    for component in path.split('/') {
        match component {
            "" | "." => return Some(FindingKind::PathTraversal),
            ".." => return Some(FindingKind::PathTraversal),
            _ => {}
        }
    }
    None
}

/// Does a relative symlink target, resolved lexically from the
/// link's directory, escape the snapshot root?
fn symlink_escapes(link_path: &str, target: &str) -> bool {
    let mut depth: i64 = link_path.matches('/').count() as i64;
    for component in target.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return true;
                }
            }
            _ => depth += 1,
        }
    }
    false
}

fn valid_checksum(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Deterministic sample rank: FNV-1a over point id + path +
/// checksum. Same inputs, same sample, on every machine; no
/// RNG state and nothing transmitted.
fn sample_rank(point_id: &str, entry: &VerifyEntry) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    mix(point_id.as_bytes());
    mix(&[0]);
    mix(entry.path.as_bytes());
    mix(&[0]);
    if let Some(sum) = &entry.sha256_hex {
        mix(sum.as_bytes());
    }
    hash
}

/// Plan verification for a set of restore points at `now_unix`
/// (caller-local frame for the scheduling window).
pub fn plan_verification(
    points: &[RestorePointMeta],
    policy: &VerifyPolicy,
    now_unix: u64,
) -> Result<VerificationPlan, String> {
    policy.validate()?;
    if points.len() > MAX_VERIFY_POINTS {
        return Err(format!(
            "{} restore points over the {MAX_VERIFY_POINTS} limit",
            points.len()
        ));
    }
    let total_entries: usize = points
        .iter()
        .fold(0usize, |a, p| a.saturating_add(p.entries.len()));
    if total_entries > MAX_VERIFY_ENTRIES {
        return Err(format!(
            "{total_entries} manifest entries over the {MAX_VERIFY_ENTRIES} limit"
        ));
    }

    // Deterministic order: oldest first, id tiebreak (duplicate
    // timestamps must not make plans flap between runs).
    let mut order: Vec<usize> = (0..points.len()).collect();
    order.sort_by(|&a, &b| {
        (points[a].created_unix, &points[a].id).cmp(&(points[b].created_unix, &points[b].id))
    });
    let by_id: HashMap<&str, usize> = {
        let mut map = HashMap::new();
        for &i in &order {
            map.entry(points[i].id.as_str()).or_insert(i);
        }
        map
    };
    let mut id_counts: HashMap<&str, usize> = HashMap::new();
    for p in points {
        *id_counts.entry(p.id.as_str()).or_insert(0) += 1;
    }

    // ---- per-point manifest findings --------------------------
    let mut findings: Vec<Vec<VerifyFinding>> = vec![Vec::new(); points.len()];
    let mut findings_total = vec![0usize; points.len()];
    let push = |findings: &mut Vec<Vec<VerifyFinding>>,
                totals: &mut Vec<usize>,
                idx: usize,
                kind: FindingKind,
                detail: String| {
        totals[idx] += 1;
        if findings[idx].len() < MAX_FINDINGS_PER_POINT {
            findings[idx].push(VerifyFinding {
                point_id: points[idx].id.clone(),
                kind,
                detail,
            });
        }
    };

    for (idx, point) in points.iter().enumerate() {
        if point.id.is_empty() || point.id.len() > MAX_VERIFY_ID_LEN {
            push(
                &mut findings,
                &mut findings_total,
                idx,
                FindingKind::OversizedId,
                format!("restore point id length {}", point.id.len()),
            );
        }
        if has_control_chars(&point.id) {
            push(
                &mut findings,
                &mut findings_total,
                idx,
                FindingKind::ControlCharacters,
                "restore point id contains control characters".into(),
            );
        }
        if id_counts.get(point.id.as_str()).copied().unwrap_or(0) > 1 {
            push(
                &mut findings,
                &mut findings_total,
                idx,
                FindingKind::DuplicateId,
                format!("restore point id {:?} appears more than once", point.id),
            );
        }
        if point.created_unix > now_unix {
            push(
                &mut findings,
                &mut findings_total,
                idx,
                FindingKind::FutureDated,
                format!(
                    "created {}s in the future (clock skew)",
                    point.created_unix - now_unix
                ),
            );
        }
        if !point.manifest_present {
            push(
                &mut findings,
                &mut findings_total,
                idx,
                FindingKind::MissingManifest,
                "manifest file absent or unreadable".into(),
            );
        }
        if point.manifest_digest_ok == Some(false) {
            push(
                &mut findings,
                &mut findings_total,
                idx,
                FindingKind::ManifestDigestMismatch,
                "manifest digest does not match the digest its child recorded".into(),
            );
        }
        if point.last_verify_ok == Some(false) {
            push(
                &mut findings,
                &mut findings_total,
                idx,
                FindingKind::LastVerifyFailed,
                "last verification failed".into(),
            );
        }
        // Declared totals vs listed entries (completeness).
        let file_count = point.file_entries().count();
        if let Some(declared) = point.declared_file_count {
            if declared != file_count {
                push(
                    &mut findings,
                    &mut findings_total,
                    idx,
                    FindingKind::DeclaredCountMismatch,
                    format!("manifest declares {declared} file(s), lists {file_count}"),
                );
            }
        }
        if let Some(declared) = point.declared_total_bytes {
            let actual = point.total_file_bytes();
            if declared != actual {
                push(
                    &mut findings,
                    &mut findings_total,
                    idx,
                    FindingKind::DeclaredBytesMismatch,
                    format!("manifest declares {declared} byte(s), entries sum to {actual}"),
                );
            }
        }
        // Entry-level checks.
        let mut seen_paths: HashSet<&str> = HashSet::new();
        let mut file_paths: HashSet<&str> = HashSet::new();
        let mut checksum_sizes: HashMap<&str, u64> = HashMap::new();
        for entry in &point.entries {
            if !seen_paths.insert(entry.path.as_str()) {
                push(
                    &mut findings,
                    &mut findings_total,
                    idx,
                    FindingKind::DuplicatePath,
                    format!("path {:?} listed more than once", entry.path),
                );
            }
            if let Some(kind) = path_finding(&entry.path) {
                push(
                    &mut findings,
                    &mut findings_total,
                    idx,
                    kind,
                    format!("entry path {:?}", entry.path),
                );
            }
            match &entry.kind {
                VerifyEntryKind::File => {
                    file_paths.insert(entry.path.as_str());
                    match &entry.sha256_hex {
                        None => push(
                            &mut findings,
                            &mut findings_total,
                            idx,
                            FindingKind::MissingChecksum,
                            format!("file {:?} has no checksum", entry.path),
                        ),
                        Some(sum) if !valid_checksum(sum) => push(
                            &mut findings,
                            &mut findings_total,
                            idx,
                            FindingKind::MalformedChecksum,
                            format!("file {:?} checksum is not 64 hex chars", entry.path),
                        ),
                        Some(sum) => {
                            if let Some(&size) = checksum_sizes.get(sum.as_str()) {
                                if size != entry.size {
                                    push(
                                        &mut findings,
                                        &mut findings_total,
                                        idx,
                                        FindingKind::ChecksumSizeConflict,
                                        format!(
                                            "checksum of {:?} also recorded at {size} byte(s), here {}",
                                            entry.path, entry.size
                                        ),
                                    );
                                }
                            } else {
                                checksum_sizes.insert(sum.as_str(), entry.size);
                            }
                        }
                    }
                }
                VerifyEntryKind::Dir => {}
                VerifyEntryKind::Symlink { target } => {
                    if target.is_empty() {
                        push(
                            &mut findings,
                            &mut findings_total,
                            idx,
                            FindingKind::SymlinkEmptyTarget,
                            format!("symlink {:?} has an empty target", entry.path),
                        );
                    } else if target.len() > MAX_VERIFY_TARGET_LEN {
                        push(
                            &mut findings,
                            &mut findings_total,
                            idx,
                            FindingKind::OversizedLinkTarget,
                            format!("symlink {:?} target length {}", entry.path, target.len()),
                        );
                    } else if has_control_chars(target) {
                        push(
                            &mut findings,
                            &mut findings_total,
                            idx,
                            FindingKind::ControlCharacters,
                            format!(
                                "symlink {:?} target contains control characters",
                                entry.path
                            ),
                        );
                    } else if target.starts_with('/') {
                        // Absolute targets are legitimate records of
                        // the source system; warn, never quarantine
                        // on this alone, and restore must not follow
                        // them blindly (executor's job).
                        push(
                            &mut findings,
                            &mut findings_total,
                            idx,
                            FindingKind::SymlinkAbsoluteTarget,
                            format!("symlink {:?} target is absolute", entry.path),
                        );
                    } else if symlink_escapes(&entry.path, target) {
                        push(
                            &mut findings,
                            &mut findings_total,
                            idx,
                            FindingKind::SymlinkEscapesRoot,
                            format!(
                                "symlink {:?} target {:?} escapes the snapshot root",
                                entry.path, target
                            ),
                        );
                    }
                }
            }
        }
        // Second pass: shadowing + hard-link primaries need the
        // full path set first.
        for entry in &point.entries {
            if matches!(entry.kind, VerifyEntryKind::Symlink { .. })
                && file_paths.contains(entry.path.as_str())
            {
                push(
                    &mut findings,
                    &mut findings_total,
                    idx,
                    FindingKind::SymlinkShadowsEntry,
                    format!("symlink {:?} shadows a file entry", entry.path),
                );
            }
            if let Some(primary) = &entry.hardlink_of {
                if primary == &entry.path {
                    push(
                        &mut findings,
                        &mut findings_total,
                        idx,
                        FindingKind::HardlinkSelfReference,
                        format!("{:?} is its own hard-link primary", entry.path),
                    );
                } else if !file_paths.contains(primary.as_str()) {
                    push(
                        &mut findings,
                        &mut findings_total,
                        idx,
                        FindingKind::HardlinkPrimaryMissing,
                        format!(
                            "{:?} hard-links to missing primary {:?}",
                            entry.path, primary
                        ),
                    );
                }
            }
        }
        // Kind/parent shape (chain walk below checks the rest).
        match (point.kind, &point.parent_id) {
            (RestorePointKind::Incremental, None) => push(
                &mut findings,
                &mut findings_total,
                idx,
                FindingKind::IncrementalWithoutParent,
                "incremental restore point records no parent".into(),
            ),
            (RestorePointKind::Full, Some(parent)) => push(
                &mut findings,
                &mut findings_total,
                idx,
                FindingKind::FullWithParent,
                format!("full restore point records parent {parent:?}"),
            ),
            _ => {}
        }
        if point.parent_id.as_deref() == Some(point.id.as_str()) {
            push(
                &mut findings,
                &mut findings_total,
                idx,
                FindingKind::ParentIsSelf,
                "restore point is its own parent".into(),
            );
        }
    }

    // ---- chain walk -------------------------------------------
    // ancestors[idx] = chain of parent indices, nearest first,
    // when the walk terminates cleanly at a full.
    let mut ancestors: Vec<Vec<usize>> = vec![Vec::new(); points.len()];
    let mut chain_broken: Vec<bool> = vec![false; points.len()];
    for idx in 0..points.len() {
        let mut visited: HashSet<usize> = HashSet::from([idx]);
        let mut current = idx;
        loop {
            let point = &points[current];
            let Some(parent_id) = &point.parent_id else {
                if point.kind == RestorePointKind::Incremental && current != idx {
                    push(
                        &mut findings,
                        &mut findings_total,
                        idx,
                        FindingKind::ChainNoFullRoot,
                        format!("chain reaches incremental {:?} with no parent", point.id),
                    );
                    chain_broken[idx] = true;
                }
                break;
            };
            if ancestors[idx].len() >= MAX_CHAIN_DEPTH {
                push(
                    &mut findings,
                    &mut findings_total,
                    idx,
                    FindingKind::ChainTooDeep,
                    format!("parent chain deeper than {MAX_CHAIN_DEPTH}"),
                );
                chain_broken[idx] = true;
                break;
            }
            let Some(&parent_idx) = by_id.get(parent_id.as_str()) else {
                push(
                    &mut findings,
                    &mut findings_total,
                    idx,
                    FindingKind::ParentMissing,
                    format!("parent {parent_id:?} is not among the restore points"),
                );
                chain_broken[idx] = true;
                break;
            };
            if !visited.insert(parent_idx) {
                push(
                    &mut findings,
                    &mut findings_total,
                    idx,
                    FindingKind::ChainCycle,
                    format!("parent chain cycles back to {:?}", points[parent_idx].id),
                );
                chain_broken[idx] = true;
                break;
            }
            if points[parent_idx].created_unix >= point.created_unix {
                push(
                    &mut findings,
                    &mut findings_total,
                    idx,
                    FindingKind::ParentNotOlder,
                    format!(
                        "parent {:?} created at/after its child",
                        points[parent_idx].id
                    ),
                );
                chain_broken[idx] = true;
            }
            ancestors[idx].push(parent_idx);
            current = parent_idx;
            if points[current].kind == RestorePointKind::Full {
                break;
            }
        }
        if points[idx].kind == RestorePointKind::Incremental
            && !chain_broken[idx]
            && !ancestors[idx]
                .iter()
                .any(|&a| points[a].kind == RestorePointKind::Full)
        {
            // Walk ended without a full and without another
            // finding explaining it (e.g. parentless incremental
            // already flagged above; this covers the rest).
            if points[idx].parent_id.is_some() {
                push(
                    &mut findings,
                    &mut findings_total,
                    idx,
                    FindingKind::ChainNoFullRoot,
                    "chain does not end in a full restore point".into(),
                );
            }
            chain_broken[idx] = true;
        }
    }

    // ---- quarantine set ---------------------------------------
    let severe: Vec<bool> = findings
        .iter()
        .map(|fs| fs.iter().any(|f| f.kind.is_severe()))
        .collect();
    // A point whose findings were truncated could hide a severe
    // one past the cap only if every kept finding is a warning;
    // totals past the cap with all-warning kept findings still
    // quarantine conservatively.
    let quarantined: Vec<bool> = (0..points.len())
        .map(|i| {
            policy.quarantine_on_corruption
                && (severe[i] || findings_total[i] > MAX_FINDINGS_PER_POINT)
        })
        .collect();

    // Last verified: newest passed verification, not quarantined,
    // chain intact. This is the point prune must never take.
    let last_verified_idx =
        order.iter().rev().copied().find(|&i| {
            points[i].last_verify_ok == Some(true) && !quarantined[i] && !chain_broken[i]
        });
    let newest_idx = order.last().copied();

    // Prune protection: last verified + its ancestors, newest,
    // pinned/locked, quarantined evidence.
    let mut protected: BTreeSet<usize> = BTreeSet::new();
    if let Some(i) = last_verified_idx {
        protected.insert(i);
        protected.extend(ancestors[i].iter().copied());
    }
    if let Some(i) = newest_idx {
        protected.insert(i);
    }
    for (i, p) in points.iter().enumerate() {
        if p.pinned || p.locked || quarantined[i] {
            protected.insert(i);
        }
    }

    // ---- decisions --------------------------------------------
    let in_window = policy.in_window(now_unix);
    let mut decisions = Vec::with_capacity(points.len());
    let mut total_bytes_to_hash: u64 = 0;
    for &idx in &order {
        let point = &points[idx];
        let (action, explanation) = if quarantined[idx] {
            let reasons: Vec<String> = findings[idx]
                .iter()
                .filter(|f| f.kind.is_severe())
                .take(8)
                .map(|f| f.kind.label().to_string())
                .collect();
            (
                VerifyAction::Quarantine {
                    reasons: reasons.clone(),
                },
                format!(
                    "quarantined ({}); excluded from restore, kept as evidence",
                    if reasons.is_empty() {
                        "findings over cap".to_string()
                    } else {
                        reasons.join(", ")
                    }
                ),
            )
        } else if let Some(&bad) = ancestors[idx]
            .iter()
            .find(|&&a| quarantined[a] || chain_broken[a])
        {
            (
                VerifyAction::BlockedByChain {
                    ancestor_id: points[bad].id.clone(),
                },
                format!(
                    "ancestor {:?} is quarantined or chain-broken; restoring would be partial",
                    points[bad].id
                ),
            )
        } else if chain_broken[idx] {
            // Broken chain without a quarantined ancestor (missing
            // parent, cycle, no full root): quarantine policy off
            // still must not plan a restore-shaped verify.
            (
                VerifyAction::BlockedByChain {
                    ancestor_id: point.parent_id.clone().unwrap_or_else(|| point.id.clone()),
                },
                "parent chain is broken; fix the chain before verifying".into(),
            )
        } else {
            // Due tier from verification age.
            let full_due = match point.last_full_verified_unix {
                None => true,
                Some(t) => now_unix.saturating_sub(t) >= policy.full_every_days.saturating_mul(DAY),
            };
            let recently = match (point.last_verified_unix, point.last_verify_ok) {
                (Some(t), Some(true)) => {
                    now_unix.saturating_sub(t) < policy.sample_every_days.saturating_mul(DAY)
                }
                _ => false,
            };
            if recently && !full_due {
                let next_due = point
                    .last_verified_unix
                    .unwrap_or(now_unix)
                    .saturating_add(policy.sample_every_days.saturating_mul(DAY));
                (
                    VerifyAction::SkipRecentlyVerified {
                        next_due_unix: next_due,
                    },
                    format!("verified within {} day(s)", policy.sample_every_days),
                )
            } else {
                let tier = if full_due {
                    ChecksumTier::Full
                } else {
                    ChecksumTier::Sample
                };
                if !in_window {
                    (
                        VerifyAction::DeferOutsideWindow {
                            tier,
                            next_window_start_unix: policy.next_window_start(now_unix),
                        },
                        format!(
                            "{} verification due; outside the daily window",
                            tier.label()
                        ),
                    )
                } else {
                    let (files, bytes, paths, windows) = tier_work(point, tier, policy);
                    total_bytes_to_hash = total_bytes_to_hash.saturating_add(bytes);
                    (
                        VerifyAction::VerifyNow {
                            tier,
                            files_to_hash: files,
                            bytes_to_hash: bytes,
                            paths,
                            windows_needed: windows,
                        },
                        format!(
                            "{} verification due ({} file(s), {} byte(s){})",
                            tier.label(),
                            files,
                            bytes,
                            if windows > 1 {
                                format!(", split over {windows} window(s) by byte budget")
                            } else {
                                String::new()
                            }
                        ),
                    )
                }
            }
        };
        decisions.push(VerifyDecision {
            point_id: point.id.clone(),
            kind: point.kind,
            created_unix: point.created_unix,
            action,
            findings: std::mem::take(&mut findings[idx]),
            findings_total: findings_total[idx],
            prune_protected: protected.contains(&idx),
            explanation,
        });
    }

    // ---- gates -------------------------------------------------
    let mut gates = Vec::new();
    if !points.is_empty() && last_verified_idx.is_none() {
        gates.push(VerifyGate {
            severity: GateSeverity::Block,
            code: "no-verified-restore-point",
            message: "no restore point is known verified-good; verify before pruning anything"
                .into(),
        });
    }
    if !points.is_empty() && quarantined.iter().all(|&q| q) {
        gates.push(VerifyGate {
            severity: GateSeverity::Block,
            code: "all-restore-points-quarantined",
            message: "every restore point is quarantined; no restorable copy is known".into(),
        });
    }
    if let Some(i) = newest_idx {
        if quarantined[i] {
            gates.push(VerifyGate {
                severity: GateSeverity::Warn,
                code: "newest-restore-point-quarantined",
                message: format!(
                    "newest restore point {:?} is quarantined; the newest restorable copy is older",
                    points[i].id
                ),
            });
        }
    }
    if chain_broken.iter().any(|&b| b) {
        gates.push(VerifyGate {
            severity: GateSeverity::Warn,
            code: "broken-restore-chain",
            message: "at least one restore point has a broken parent chain".into(),
        });
    }
    if points.iter().any(|p| p.created_unix > now_unix) {
        gates.push(VerifyGate {
            severity: GateSeverity::Warn,
            code: "future-dated-restore-point",
            message: "at least one restore point is future-dated (clock skew)".into(),
        });
    }
    if !policy.quarantine_on_corruption && severe.iter().any(|&s| s) {
        gates.push(VerifyGate {
            severity: GateSeverity::Warn,
            code: "quarantine-disabled",
            message: "severe findings exist but quarantine_on_corruption is off; \
                      corrupt points are not being quarantined"
                .into(),
        });
    }

    Ok(VerificationPlan {
        decisions,
        gates,
        last_verified_id: last_verified_idx.map(|i| points[i].id.clone()),
        quarantined_ids: order
            .iter()
            .filter(|&&i| quarantined[i])
            .map(|&i| points[i].id.clone())
            .collect(),
        total_bytes_to_hash,
        in_window,
    })
}

/// Files/bytes/paths/windows for one tier. Sample selection is
/// deterministic (see [`sample_rank`]); a sample that would
/// cover every file is reported with every file, honestly.
fn tier_work(
    point: &RestorePointMeta,
    tier: ChecksumTier,
    policy: &VerifyPolicy,
) -> (usize, u64, Vec<String>, u64) {
    let files: Vec<&VerifyEntry> = point.file_entries().collect();
    match tier {
        ChecksumTier::ManifestOnly => (0, 0, Vec::new(), 1),
        ChecksumTier::Full => {
            let bytes = point.total_file_bytes();
            let windows = match policy.max_bytes_per_window {
                Some(budget) if bytes > budget => bytes.div_ceil(budget),
                _ => 1,
            };
            (files.len(), bytes, Vec::new(), windows)
        }
        ChecksumTier::Sample => {
            if files.is_empty() {
                return (0, 0, Vec::new(), 1);
            }
            let percent_count =
                (files.len() as u64 * u64::from(policy.sample_percent)).div_ceil(100) as usize;
            let wanted = percent_count
                .max(policy.sample_min_files)
                .min(policy.sample_max_files)
                .min(files.len());
            let mut ranked: Vec<(u64, &VerifyEntry)> = files
                .iter()
                .map(|e| (sample_rank(&point.id, e), *e))
                .collect();
            ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.path.cmp(&b.1.path)));
            let chosen = &ranked[..wanted];
            let bytes = chosen
                .iter()
                .fold(0u64, |a, (_, e)| a.saturating_add(e.size));
            let windows = match policy.max_bytes_per_window {
                Some(budget) if bytes > budget => bytes.div_ceil(budget),
                _ => 1,
            };
            let mut paths: Vec<String> = chosen
                .iter()
                .take(MAX_SAMPLE_PATHS_LISTED)
                .map(|(_, e)| e.path.clone())
                .collect();
            paths.sort();
            (wanted, bytes, paths, windows)
        }
    }
}

/// One prune candidate the guard refused, with the reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PruneRefusal {
    pub point_id: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PruneGuardReport {
    /// Candidates the guard allows a retention executor to prune
    /// (still subject to the retention plan's own gates).
    pub allowed: Vec<String>,
    pub refused: Vec<PruneRefusal>,
    /// Candidate ids not among the restore points at all.
    pub unknown: Vec<String>,
}

/// The hard safety gate between a retention prune plan and the
/// executor: refuse to prune the last verified restore point,
/// the ancestors it depends on, the newest point, pinned/locked
/// points, and quarantined evidence. Unknown ids are reported,
/// never silently allowed. Bounded candidate list.
pub fn prune_guard(
    points: &[RestorePointMeta],
    plan: &VerificationPlan,
    candidate_ids: &[String],
) -> Result<PruneGuardReport, String> {
    if candidate_ids.len() > MAX_VERIFY_POINTS {
        return Err(format!(
            "{} prune candidates over the {MAX_VERIFY_POINTS} limit",
            candidate_ids.len()
        ));
    }
    let protected: BTreeMap<&str, &VerifyDecision> = plan
        .decisions
        .iter()
        .filter(|d| d.prune_protected)
        .map(|d| (d.point_id.as_str(), d))
        .collect();
    let known: BTreeSet<&str> = points.iter().map(|p| p.id.as_str()).collect();
    let mut report = PruneGuardReport::default();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for id in candidate_ids {
        if !seen.insert(id.as_str()) {
            continue; // duplicate candidate: decide once
        }
        if !known.contains(id.as_str()) {
            report.unknown.push(id.clone());
        } else if let Some(decision) = protected.get(id.as_str()) {
            let reason = if plan.last_verified_id.as_deref() == Some(id.as_str()) {
                "last verified restore point; never pruned".to_string()
            } else if matches!(decision.action, VerifyAction::Quarantine { .. }) {
                "quarantined evidence; kept until a human dispositions it".to_string()
            } else {
                "prune-protected (chain ancestor of last verified, newest, or pinned/locked)"
                    .to_string()
            };
            report.refused.push(PruneRefusal {
                point_id: id.clone(),
                reason,
            });
        } else {
            report.allowed.push(id.clone());
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sum(seed: u8) -> String {
        format!("{:02x}", seed).repeat(32)
    }
    fn point(id: &str, created: u64) -> RestorePointMeta {
        let mut p = RestorePointMeta::new(id, created, RestorePointKind::Full);
        p.entries = vec![
            VerifyEntry::file("0-docs/a.txt", 100, sum(1)),
            VerifyEntry::file("0-docs/b.txt", 200, sum(2)),
        ];
        p.declared_file_count = Some(2);
        p.declared_total_bytes = Some(300);
        p
    }
    fn always_open() -> VerifyPolicy {
        VerifyPolicy {
            window_minutes: 1_440,
            ..VerifyPolicy::default()
        }
    }
    const NOW: u64 = 1_800_000_000;

    #[test]
    fn never_verified_point_is_due_full_and_no_verified_gate_blocks() {
        let plan = plan_verification(&[point("p1", NOW - DAY)], &always_open(), NOW).unwrap();
        assert!(matches!(
            plan.decisions[0].action,
            VerifyAction::VerifyNow {
                tier: ChecksumTier::Full,
                files_to_hash: 2,
                bytes_to_hash: 300,
                ..
            }
        ));
        assert!(plan.is_blocked());
        assert_eq!(plan.last_verified_id, None);
    }

    #[test]
    fn recently_verified_skips_and_is_last_verified() {
        let mut p = point("p1", NOW - 10 * DAY);
        p.last_verified_unix = Some(NOW - DAY);
        p.last_verify_ok = Some(true);
        p.last_full_verified_unix = Some(NOW - DAY);
        let plan = plan_verification(&[p], &always_open(), NOW).unwrap();
        assert!(matches!(
            plan.decisions[0].action,
            VerifyAction::SkipRecentlyVerified { .. }
        ));
        assert_eq!(plan.last_verified_id.as_deref(), Some("p1"));
        assert!(!plan.is_blocked());
        assert!(plan.decisions[0].prune_protected);
    }

    #[test]
    fn sample_tier_is_deterministic_and_bounded() {
        let mut p = point("p1", NOW - 10 * DAY);
        p.entries = (0..200)
            .map(|i| VerifyEntry::file(format!("0-f/{i:03}.bin"), 10, sum((i % 250) as u8)))
            .collect();
        p.declared_file_count = Some(200);
        p.declared_total_bytes = Some(2_000);
        p.last_full_verified_unix = Some(NOW - DAY);
        p.last_verified_unix = Some(NOW - 20 * DAY);
        p.last_verify_ok = Some(true);
        let policy = VerifyPolicy {
            sample_percent: 5,
            sample_min_files: 16,
            ..always_open()
        };
        let a = plan_verification(&[p.clone()], &policy, NOW).unwrap();
        let b = plan_verification(&[p], &policy, NOW).unwrap();
        assert_eq!(a.decisions[0].action, b.decisions[0].action);
        match &a.decisions[0].action {
            VerifyAction::VerifyNow {
                tier: ChecksumTier::Sample,
                files_to_hash,
                paths,
                ..
            } => {
                assert_eq!(*files_to_hash, 16); // min beats 5% of 200
                assert_eq!(paths.len(), 16);
            }
            other => panic!("expected sample, got {other:?}"),
        }
    }

    #[test]
    fn outside_window_defers_to_next_start_including_wrap() {
        let policy = VerifyPolicy {
            window_start_minute: 23 * 60,
            window_minutes: 120, // 23:00-01:00 wraps
            ..VerifyPolicy::default()
        };
        assert!(policy.in_window(23 * 3600));
        assert!(policy.in_window(30 * 60));
        assert!(!policy.in_window(12 * 3600));
        assert_eq!(policy.next_window_start(12 * 3600), 23 * 3600);
        let plan = plan_verification(&[point("p1", 0)], &policy, 12 * 3600).unwrap();
        assert!(matches!(
            plan.decisions[0].action,
            VerifyAction::DeferOutsideWindow {
                next_window_start_unix: 82800,
                ..
            }
        ));
    }

    #[test]
    fn byte_budget_splits_full_check_across_windows() {
        let policy = VerifyPolicy {
            max_bytes_per_window: Some(100),
            ..always_open()
        };
        let plan = plan_verification(&[point("p1", NOW - DAY)], &policy, NOW).unwrap();
        match &plan.decisions[0].action {
            VerifyAction::VerifyNow { windows_needed, .. } => assert_eq!(*windows_needed, 3),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn hostile_manifest_entries_quarantine() {
        for bad in [
            "../escape.txt",
            "/abs.txt",
            "C:/win.txt",
            "a\\b.txt",
            "a//b.txt",
            "a/./b.txt",
            "",
            "a/\u{202e}evil.txt",
            "a/\u{7}bell.txt",
        ] {
            let mut p = point("p1", NOW - DAY);
            p.entries.push(VerifyEntry::file(bad, 1, sum(9)));
            p.declared_file_count = Some(3);
            p.declared_total_bytes = Some(301);
            let plan = plan_verification(&[p], &always_open(), NOW).unwrap();
            assert!(
                matches!(plan.decisions[0].action, VerifyAction::Quarantine { .. }),
                "path {bad:?} must quarantine"
            );
        }
    }

    #[test]
    fn symlink_hostility_and_legitimate_absolute_target() {
        let mut p = point("p1", NOW - DAY);
        p.entries
            .push(VerifyEntry::symlink("0-docs/link", "../../etc/passwd"));
        let plan = plan_verification(&[p.clone()], &always_open(), NOW).unwrap();
        assert!(matches!(
            plan.decisions[0].action,
            VerifyAction::Quarantine { .. }
        ));
        // Absolute target: warning only, still verifiable.
        p.entries[2] = VerifyEntry::symlink("0-docs/link", "/usr/share/doc");
        let plan = plan_verification(&[p.clone()], &always_open(), NOW).unwrap();
        assert!(!matches!(
            plan.decisions[0].action,
            VerifyAction::Quarantine { .. }
        ));
        assert!(plan.decisions[0]
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::SymlinkAbsoluteTarget));
        // Shadowing a file entry quarantines.
        p.entries[2] = VerifyEntry::symlink("0-docs/a.txt", "b.txt");
        let plan = plan_verification(&[p], &always_open(), NOW).unwrap();
        assert!(matches!(
            plan.decisions[0].action,
            VerifyAction::Quarantine { .. }
        ));
    }

    #[test]
    fn completeness_and_checksum_findings() {
        let mut p = point("p1", NOW - DAY);
        p.declared_file_count = Some(5);
        p.entries[0].sha256_hex = None;
        p.entries[1].sha256_hex = Some("zz".into());
        let plan = plan_verification(&[p], &always_open(), NOW).unwrap();
        let kinds: Vec<_> = plan.decisions[0].findings.iter().map(|f| f.kind).collect();
        assert!(kinds.contains(&FindingKind::DeclaredCountMismatch));
        assert!(kinds.contains(&FindingKind::MissingChecksum));
        assert!(kinds.contains(&FindingKind::MalformedChecksum));
        assert!(matches!(
            plan.decisions[0].action,
            VerifyAction::Quarantine { .. }
        ));
    }

    #[test]
    fn chain_incremental_depends_on_full_and_quarantine_blocks_dependents() {
        let mut full = point("full", NOW - 3 * DAY);
        full.last_verify_ok = Some(false); // corrupt ancestor
        let mut inc = RestorePointMeta::new("inc", NOW - DAY, RestorePointKind::Incremental);
        inc.parent_id = Some("full".into());
        inc.entries = vec![VerifyEntry::file("0-docs/c.txt", 10, sum(3))];
        let plan = plan_verification(&[full, inc], &always_open(), NOW).unwrap();
        assert!(matches!(
            plan.decisions[0].action,
            VerifyAction::Quarantine { .. }
        ));
        assert!(matches!(
            plan.decisions[1].action,
            VerifyAction::BlockedByChain { .. }
        ));
    }

    #[test]
    fn broken_chains_are_flagged() {
        // Missing parent.
        let mut inc = RestorePointMeta::new("inc", NOW - DAY, RestorePointKind::Incremental);
        inc.parent_id = Some("ghost".into());
        let plan = plan_verification(&[inc], &always_open(), NOW).unwrap();
        assert!(plan.decisions[0]
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::ParentMissing));
        // Cycle.
        let mut a = RestorePointMeta::new("a", NOW - 2 * DAY, RestorePointKind::Incremental);
        a.parent_id = Some("b".into());
        let mut b = RestorePointMeta::new("b", NOW - DAY, RestorePointKind::Incremental);
        b.parent_id = Some("a".into());
        let plan = plan_verification(&[a, b], &always_open(), NOW).unwrap();
        assert!(plan
            .decisions
            .iter()
            .flat_map(|d| &d.findings)
            .any(|f| f.kind == FindingKind::ChainCycle));
        // Parentless incremental.
        let inc = RestorePointMeta::new("inc", NOW - DAY, RestorePointKind::Incremental);
        let plan = plan_verification(&[inc], &always_open(), NOW).unwrap();
        assert!(plan.decisions[0]
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::IncrementalWithoutParent));
    }

    #[test]
    fn prune_guard_never_prunes_last_verified_ancestors_newest_or_evidence() {
        let mut full = point("full", NOW - 5 * DAY);
        full.last_verified_unix = Some(NOW - DAY);
        full.last_verify_ok = Some(true);
        full.last_full_verified_unix = Some(NOW - DAY);
        let mut inc = RestorePointMeta::new("inc", NOW - 4 * DAY, RestorePointKind::Incremental);
        inc.parent_id = Some("full".into());
        inc.last_verified_unix = Some(NOW - DAY);
        inc.last_verify_ok = Some(true);
        inc.last_full_verified_unix = Some(NOW - DAY);
        let old = point("old", NOW - 30 * DAY);
        let mut corrupt = point("corrupt", NOW - 20 * DAY);
        corrupt.last_verify_ok = Some(false);
        let points = vec![old, corrupt, full, inc];
        let plan = plan_verification(&points, &always_open(), NOW).unwrap();
        assert_eq!(plan.last_verified_id.as_deref(), Some("inc"));
        let report = prune_guard(
            &points,
            &plan,
            &[
                "old".into(),
                "corrupt".into(),
                "full".into(),
                "inc".into(),
                "ghost".into(),
                "old".into(),
            ],
        )
        .unwrap();
        assert_eq!(report.allowed, vec!["old".to_string()]);
        assert_eq!(report.refused.len(), 3);
        assert_eq!(report.unknown, vec!["ghost".to_string()]);
        assert!(report
            .refused
            .iter()
            .any(|r| r.point_id == "inc" && r.reason.contains("last verified")));
    }

    #[test]
    fn duplicate_ids_and_future_points() {
        let plan = plan_verification(
            &[point("p1", NOW - DAY), point("p1", NOW + DAY)],
            &always_open(),
            NOW,
        )
        .unwrap();
        assert!(plan
            .decisions
            .iter()
            .all(|d| matches!(d.action, VerifyAction::Quarantine { .. })));
        assert!(plan
            .gates
            .iter()
            .any(|g| g.code == "future-dated-restore-point"));
    }

    #[test]
    fn bounded_inputs_refused_not_planned() {
        let many: Vec<_> = (0..=MAX_VERIFY_POINTS)
            .map(|i| RestorePointMeta::new(format!("p{i}"), NOW, RestorePointKind::Full))
            .collect();
        assert!(plan_verification(&many, &always_open(), NOW).is_err());
        let bad = VerifyPolicy {
            sample_percent: 0,
            ..always_open()
        };
        assert!(plan_verification(&[], &bad, NOW).is_err());
        assert!(prune_guard(
            &[],
            &plan_verification(&[], &always_open(), NOW).unwrap(),
            &vec!["x".to_string(); MAX_VERIFY_POINTS + 1]
        )
        .is_err());
    }

    #[test]
    fn policy_text_round_trips_and_refuses_hostile_text() {
        let policy = VerifyPolicy {
            max_bytes_per_window: Some(123),
            ..VerifyPolicy::default()
        };
        assert_eq!(VerifyPolicy::from_text(&policy.to_text()).unwrap(), policy);
        assert!(VerifyPolicy::from_text("sample_percent=5 sample_percent=6").is_err());
        assert!(VerifyPolicy::from_text("bogus=1").is_err());
        assert!(VerifyPolicy::from_text("sample_percent=999").is_err());
        assert!(VerifyPolicy::from_text(&"x".repeat(MAX_VERIFY_POLICY_TEXT_BYTES + 1)).is_err());
        assert!(VerifyPolicy::from_text("quarantine_on_corruption=maybe").is_err());
    }

    #[test]
    fn quarantine_disabled_warns_instead_of_quarantining() {
        let mut p = point("p1", NOW - DAY);
        p.last_verify_ok = Some(false);
        let policy = VerifyPolicy {
            quarantine_on_corruption: false,
            ..always_open()
        };
        let plan = plan_verification(&[p], &policy, NOW).unwrap();
        assert!(!matches!(
            plan.decisions[0].action,
            VerifyAction::Quarantine { .. }
        ));
        assert!(plan.gates.iter().any(|g| g.code == "quarantine-disabled"));
    }

    #[test]
    fn findings_are_capped_with_exact_total() {
        let mut p = point("p1", NOW - DAY);
        p.entries = (0..600)
            .map(|i| VerifyEntry::file(format!("../{i}"), 1, sum(1)))
            .collect();
        p.declared_file_count = Some(600);
        p.declared_total_bytes = Some(600);
        let plan = plan_verification(&[p], &always_open(), NOW).unwrap();
        assert_eq!(plan.decisions[0].findings.len(), MAX_FINDINGS_PER_POINT);
        assert!(plan.decisions[0].findings_total >= 600);
    }

    #[test]
    fn hardlink_and_checksum_conflicts() {
        let mut p = point("p1", NOW - DAY);
        p.entries[1].sha256_hex = Some(sum(1)); // same sum, size 200 vs 100
        let mut link = VerifyEntry::file("0-docs/link.txt", 100, sum(1));
        link.hardlink_of = Some("0-docs/missing.txt".into());
        p.entries.push(link);
        p.declared_file_count = Some(3);
        p.declared_total_bytes = Some(400);
        let plan = plan_verification(&[p], &always_open(), NOW).unwrap();
        let kinds: Vec<_> = plan.decisions[0].findings.iter().map(|f| f.kind).collect();
        assert!(kinds.contains(&FindingKind::ChecksumSizeConflict));
        assert!(kinds.contains(&FindingKind::HardlinkPrimaryMissing));
    }

    #[test]
    fn empty_input_is_an_empty_plan_not_a_block() {
        let plan = plan_verification(&[], &always_open(), NOW).unwrap();
        assert!(plan.decisions.is_empty());
        assert!(!plan.is_blocked());
        assert!(plan.explain_lines()[0].contains("0 restore point"));
    }

    #[test]
    fn hostile_policy_window_math_does_not_overflow() {
        let p = VerifyPolicy {
            window_start_minute: u32::MAX,
            window_minutes: u32::MAX - 1,
            ..VerifyPolicy::default()
        };
        // window_minutes >= 1440 means always open in in_window;
        // use a wrapping-but-huge start with a small window too.
        assert!(p.in_window(NOW));
        let p2 = VerifyPolicy {
            window_start_minute: u32::MAX,
            window_minutes: 60,
            ..VerifyPolicy::default()
        };
        let _ = p2.in_window(NOW);
        let _ = p2.next_window_start(u64::MAX - 10);
        let _ = VerifyPolicy::default().next_window_start(u64::MAX - 10);
    }
    #[test]
    fn proof16_policy_empty_and_noncanonical_numbers_refused() {
        assert!(VerifyPolicy::from_text("").is_err());
        assert!(VerifyPolicy::from_text("  \n").is_err());
        assert!(VerifyPolicy::from_text("sample_percent=+5").is_err());
        assert!(VerifyPolicy::from_text("sample_percent=05").is_err());
        assert!(VerifyPolicy::from_text("sample_percent=5").is_ok());
    }
}
