//! Explorer Leap-11: batch-rename planner depth + operation
//! journal / undo recovery planner.
//!
//! What already existed before this module: [`crate::rename`]
//! (pattern/find-replace name generation, preview analysis, a
//! two-phase temp-name executor) and [`crate::ops::UndoStack`]
//! (in-memory, single-action undo/redo). What was missing, and
//! what this module adds:
//!
//! 1. **Explicit-mapping batch rename planning**
//!    ([`plan_batch_renames`]): callers supply exact `from -> to`
//!    pairs (not just a pattern) and get back a validated plan
//!    with a safe execution order. Chains (`a->b`, `b->c`) are
//!    ordered so no step overwrites a pending source; cycles
//!    (swaps, rotations) and case-only renames are staged through
//!    a collision-free temporary name; collisions with existing
//!    files or within the batch follow a caller-chosen policy
//!    (fail / skip / auto-suffix `name (2).ext`); nested sources
//!    (renaming a folder and something inside it in one batch)
//!    and rename-into-own-descendant are rejected up front.
//!    [`execute_batch_rename_plan`] runs the steps with a
//!    no-overwrite guard and best-effort rollback on failure.
//! 2. **A persistent operation journal** ([`Journal`],
//!    [`JournalStore`]): multi-step transactions (rename / move /
//!    copy / trash / create) with per-step state, serialized in
//!    an own bounded text format (hex-encoded paths, so non-UTF-8
//!    names round-trip on Unix; CRC-32 per record) and saved
//!    atomically (temp file + rename + sync). This is the record
//!    that survives a crash mid-batch, which the in-memory
//!    `UndoStack` cannot be.
//! 3. **Recovery + undo/redo planning** ([`plan_recovery`],
//!    [`plan_undo`], [`plan_redo`]): given a journal and an
//!    existence probe, each step of an interrupted transaction is
//!    classified applied / not-applied / ambiguous, and a
//!    rollback or roll-forward action list is produced.
//!    Ambiguous states (both paths exist, or neither) are never
//!    guessed at: they become manual-review actions. Executors
//!    are idempotent where the filesystem state already matches
//!    the goal, so re-running recovery after another crash is
//!    safe.
//!
//! Pure Rust, no new dependencies, no telemetry. Bounds are
//! enforced on every input that can come from a hostile or
//! corrupt source (batch size, journal size, line length, label
//! and error text, sequence arithmetic).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::archive::crc32;
use crate::rename::{new_name_for, validate_new_name, RenameSpec};

/// Hard cap on renames in one batch plan.
pub const MAX_BATCH_RENAMES: usize = 10_000;
/// Hard cap on transactions retained in one journal.
pub const MAX_JOURNAL_TRANSACTIONS: usize = 1_000;
/// Hard cap on steps in one journal transaction.
pub const MAX_JOURNAL_STEPS: usize = 10_000;
/// Hard cap on a transaction label, in chars.
pub const MAX_JOURNAL_LABEL_CHARS: usize = 200;
/// Hard cap on a recorded step error, in chars.
pub const MAX_JOURNAL_ERROR_CHARS: usize = 500;
/// Hard cap on an encoded journal file, in bytes.
pub const MAX_JOURNAL_BYTES: usize = 16 * 1024 * 1024;
/// Hard cap on one encoded journal line, in bytes.
pub const MAX_JOURNAL_LINE_BYTES: usize = 32 * 1024;
/// Hard cap on one path in the journal, in bytes (pre-hex).
pub const MAX_JOURNAL_PATH_BYTES: usize = 4_096;
/// Hard cap on directory entries snapshotted by
/// [`plan_batch_renames_fs`] across all parent folders.
pub const MAX_SNAPSHOT_ENTRIES: usize = 200_000;
/// Auto-suffix attempts before a rename is declared unresolvable.
pub const MAX_SUFFIX_ATTEMPTS: u32 = 1_000;

// ---------------------------------------------------------------------
// Batch rename planner
// ---------------------------------------------------------------------

/// How target names compare for collision purposes. Explorer
/// semantics are case-insensitive on every platform (a batch
/// planned on Linux must not collide when applied on Windows or
/// macOS), which is the default; `Sensitive` exists for
/// Linux-only tooling that knows its filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CaseMode {
    #[default]
    Insensitive,
    Sensitive,
}

/// What to do when a target name is taken (by an existing file
/// that is not itself being renamed away, or by another row).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CollisionPolicy {
    /// Mark the row blocked; the plan cannot execute.
    #[default]
    Fail,
    /// Drop the row from execution, keep the rest.
    Skip,
    /// Retarget to `stem (2).ext`, `stem (3).ext`, ... first free.
    AutoSuffix,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BatchRenameOptions {
    pub case_mode: CaseMode,
    pub collision: CollisionPolicy,
}

/// One requested rename: exact source and exact destination path.
/// The destination may be in another folder (that is a move with
/// rename semantics: same no-overwrite, ordering, and journal
/// rules apply).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenameRequest {
    pub from: PathBuf,
    pub to: PathBuf,
}

impl RenameRequest {
    pub fn new(from: impl Into<PathBuf>, to: impl Into<PathBuf>) -> RenameRequest {
        RenameRequest {
            from: from.into(),
            to: to.into(),
        }
    }

    /// Rename in place to a bare new file name.
    pub fn in_place(from: impl Into<PathBuf>, new_name: &str) -> RenameRequest {
        let from = from.into();
        let to = from
            .parent()
            .map(|p| p.join(new_name))
            .unwrap_or_else(|| PathBuf::from(new_name));
        RenameRequest { from, to }
    }
}

/// Why one row of a batch cannot (or need not) execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenameIssue {
    /// Source equals destination exactly; nothing to do.
    Unchanged,
    /// Destination name is not a legal file name.
    InvalidName(&'static str),
    /// The same source appears twice in the batch.
    DuplicateSource,
    /// Another row targets the same destination.
    DuplicateTarget,
    /// Destination already exists and is not renamed away.
    TargetExists,
    /// Destination is inside the source itself (folder into
    /// its own descendant).
    IntoOwnDescendant,
    /// Another row renames an ancestor of this source (or this
    /// row renames an ancestor of another source): the inner
    /// path would change under the outer rename.
    NestedSource,
    /// Source has no file name (root, `..`, empty).
    BadSource,
    /// Destination has no file name (root, `..`, empty).
    BadTarget,
    /// Auto-suffix could not find a free name within the bound.
    SuffixExhausted,
}

impl RenameIssue {
    pub fn label(&self) -> &'static str {
        match self {
            RenameIssue::Unchanged => "Unchanged",
            RenameIssue::InvalidName(_) => "Invalid name",
            RenameIssue::DuplicateSource => "Duplicate source",
            RenameIssue::DuplicateTarget => "Duplicate target",
            RenameIssue::TargetExists => "Name taken",
            RenameIssue::IntoOwnDescendant => "Into own folder",
            RenameIssue::NestedSource => "Nested in renamed folder",
            RenameIssue::BadSource => "Bad source",
            RenameIssue::BadTarget => "Bad target",
            RenameIssue::SuffixExhausted => "No free suffix",
        }
    }

    /// Unchanged rows are benign; everything else blocks a
    /// `Fail`-policy plan.
    pub fn is_blocking(&self) -> bool {
        !matches!(self, RenameIssue::Unchanged)
    }
}

/// One analyzed row of a batch plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedRename {
    /// Index into the caller's request slice.
    pub index: usize,
    pub from: PathBuf,
    /// Destination as requested.
    pub requested_to: PathBuf,
    /// Destination after collision policy. `None` when the row
    /// does not execute (unchanged, blocked, or skipped).
    pub final_to: Option<PathBuf>,
    pub issue: Option<RenameIssue>,
    /// True when auto-suffix changed the destination.
    pub suffixed: bool,
    /// True when the row was dropped by the `Skip` policy.
    pub skipped: bool,
}

/// What one execution step does. Staging steps move a cycle
/// member (or a case-only rename on a case-insensitive volume)
/// aside first; the matching `FromTemp` step lands it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepKind {
    Direct,
    StageToTemp,
    FromTemp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionStep {
    pub from: PathBuf,
    pub to: PathBuf,
    pub kind: StepKind,
    /// Request index this step belongs to.
    pub row: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatchRenameSummary {
    pub ready: usize,
    pub unchanged: usize,
    pub blocked: usize,
    pub skipped: usize,
    pub suffixed: usize,
    /// Steps that stage through a temp name (cycles/case-only).
    pub staged: usize,
}

/// A validated batch: per-row analysis plus the ordered steps.
/// Steps are empty when the plan cannot execute under `Fail`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchRenamePlan {
    pub rows: Vec<PlannedRename>,
    pub steps: Vec<ExecutionStep>,
    pub summary: BatchRenameSummary,
}

impl BatchRenamePlan {
    pub fn can_execute(&self) -> bool {
        self.summary.blocked == 0 && self.summary.ready > 0
    }

    /// The `(from, final_to)` pairs that will execute, in
    /// request order. This is what a journal transaction records.
    pub fn executing_pairs(&self) -> Vec<(PathBuf, PathBuf)> {
        self.rows
            .iter()
            .filter_map(|r| r.final_to.clone().map(|to| (r.from.clone(), to)))
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    TooManyRenames {
        count: usize,
        max: usize,
    },
    /// `start + i * step` overflowed `u64` while expanding a
    /// pattern spec (the older planner would panic in debug /
    /// wrap in release; this one refuses).
    SequenceOverflow {
        index: usize,
    },
    SnapshotTooLarge {
        max: usize,
    },
    Io(String),
}

impl std::fmt::Display for PlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PlanError::TooManyRenames { count, max } => {
                write!(f, "batch of {count} renames exceeds cap {max}")
            }
            PlanError::SequenceOverflow { index } => {
                write!(f, "rename sequence number overflow at item {index}")
            }
            PlanError::SnapshotTooLarge { max } => {
                write!(f, "folder snapshot exceeds cap {max} entries")
            }
            PlanError::Io(reason) => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for PlanError {}

fn key_of(path: &Path, mode: CaseMode) -> String {
    // Lossy is deliberate for comparison keys: two distinct
    // non-UTF-8 names that lossy-render identically are treated
    // as colliding, which is the safe direction.
    // Separator-normalized: a snapshot path spelled with `/`
    // and a generated candidate joined with `\\` (Windows)
    // are the same destination and must collide as one.
    let text = path.to_string_lossy().replace('\\', "/");
    match mode {
        // Case-folded and canonical-normalization-folded: NFC
        // and NFD spellings are one name on APFS, final sigma
        // and sigma are one name on NTFS/APFS, and so on.
        CaseMode::Insensitive => crate::unicode_norm::equivalence_key(&text),
        CaseMode::Sensitive => text,
    }
}

fn has_file_name(path: &Path) -> bool {
    path.file_name().is_some()
}

/// Split a file name into (stem, extension-with-dot). A leading
/// dot is a hidden marker, not an extension separator; a name
/// like `archive.tar.gz` keeps only `.gz` as the extension,
/// matching Explorer's rename behavior.
fn split_stem_ext(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(dot) if dot > 0 && dot + 1 < name.len() => (&name[..dot], &name[dot..]),
        _ => (name, ""),
    }
}

/// `stem (n).ext`, truncating the stem on a char boundary so the
/// whole name stays within 255 bytes.
fn suffixed_name(name: &str, n: u32) -> String {
    let (stem, ext) = split_stem_ext(name);
    let suffix = format!(" ({n})");
    let budget = 255usize.saturating_sub(suffix.len() + ext.len());
    let mut cut = stem.len().min(budget);
    while cut > 0 && !stem.is_char_boundary(cut) {
        cut -= 1;
    }
    // A truncated stem must not end in a dot or space (Windows).
    let stem = stem[..cut].trim_end_matches(['.', ' ']);
    format!("{stem}{suffix}{ext}")
}

/// Build explicit requests from a pattern [`RenameSpec`] with
/// checked sequence arithmetic. Adjacent depth over
/// [`crate::rename::plan_batch_rename`], whose `start + i * step`
/// is unchecked.
pub fn requests_from_spec(
    paths: &[PathBuf],
    spec: &RenameSpec,
) -> Result<Vec<RenameRequest>, PlanError> {
    if paths.len() > MAX_BATCH_RENAMES {
        return Err(PlanError::TooManyRenames {
            count: paths.len(),
            max: MAX_BATCH_RENAMES,
        });
    }
    let step = spec.step.max(1);
    let mut out = Vec::with_capacity(paths.len());
    for (i, path) in paths.iter().enumerate() {
        let offset = (i as u64)
            .checked_mul(step)
            .ok_or(PlanError::SequenceOverflow { index: i })?;
        let n = spec
            .start
            .checked_add(offset)
            .ok_or(PlanError::SequenceOverflow { index: i })?;
        let name = new_name_for(path, spec, n);
        out.push(RenameRequest::in_place(path.clone(), &name));
    }
    Ok(out)
}

/// Plan an explicit-mapping batch rename. Pure: `existing` is a
/// snapshot of paths that currently exist in the involved
/// folders (see [`plan_batch_renames_fs`] for the filesystem
/// wrapper). A destination that exists only because it is
/// another row's source is a chain/cycle, not a collision.
pub fn plan_batch_renames(
    requests: &[RenameRequest],
    existing: &[PathBuf],
    options: BatchRenameOptions,
) -> Result<BatchRenamePlan, PlanError> {
    if requests.len() > MAX_BATCH_RENAMES {
        return Err(PlanError::TooManyRenames {
            count: requests.len(),
            max: MAX_BATCH_RENAMES,
        });
    }
    let mode = options.case_mode;
    let existing_keys: HashSet<String> = existing.iter().map(|p| key_of(p, mode)).collect();

    let mut rows: Vec<PlannedRename> = requests
        .iter()
        .enumerate()
        .map(|(index, r)| PlannedRename {
            index,
            from: r.from.clone(),
            requested_to: r.to.clone(),
            final_to: None,
            issue: None,
            suffixed: false,
            skipped: false,
        })
        .collect();

    // Pass 1: per-row structural validation.
    for row in rows.iter_mut() {
        if !has_file_name(&row.from) {
            row.issue = Some(RenameIssue::BadSource);
            continue;
        }
        if !has_file_name(&row.requested_to) {
            row.issue = Some(RenameIssue::BadTarget);
            continue;
        }
        // Last raw segment, not file_name(): on Windows
        // Path::file_name() of a destination built from the
        // invalid name "a:b" reports "b" (drive-relative
        // parsing), hiding the colon validate_new_name must
        // reject. The raw segment keeps it visible.
        let raw = row.requested_to.to_string_lossy();
        let name = raw
            .trim_end_matches(['/', '\\'])
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .to_string();
        if let Err(why) = validate_new_name(&name) {
            row.issue = Some(RenameIssue::InvalidName(why));
            continue;
        }
        if row.from == row.requested_to {
            row.issue = Some(RenameIssue::Unchanged);
            continue;
        }
        if row.requested_to.starts_with(&row.from) {
            row.issue = Some(RenameIssue::IntoOwnDescendant);
        }
    }

    // Pass 2: duplicate sources (equivalence key).
    // Register every row's source, including unchanged or
    // invalid ones: an unchanged `a.txt` row still occupies
    // the equivalence key, so a moving `A.txt` row (in either
    // order) is a duplicate source, not a free name for
    // another row to land on. Every eligible row sharing a
    // duplicated key is flagged.
    let mut source_counts: HashMap<String, usize> = HashMap::new();
    for row in rows.iter() {
        *source_counts.entry(key_of(&row.from, mode)).or_default() += 1;
    }
    for row in rows.iter_mut() {
        if row.issue.is_none() && source_counts[&key_of(&row.from, mode)] > 1 {
            row.issue = Some(RenameIssue::DuplicateSource);
        }
    }

    // Pass 3: nested sources. Renaming /a and /a/b in one batch
    // makes the second path meaningless after the first rename,
    // in either order. Both rows are flagged so the user sees
    // the pair. O(n^2) is bounded by MAX_BATCH_RENAMES; the
    // ancestor check is component-wise via Path::starts_with.
    let eligible: Vec<usize> = rows
        .iter()
        .filter(|r| r.issue.is_none())
        .map(|r| r.index)
        .collect();
    let mut nested: HashSet<usize> = HashSet::new();
    for &i in &eligible {
        for &j in &eligible {
            if i != j && rows[j].from.starts_with(&rows[i].from) {
                nested.insert(i);
                nested.insert(j);
            }
        }
    }
    for row in rows.iter_mut() {
        if nested.contains(&row.index) {
            row.issue = Some(RenameIssue::NestedSource);
        }
    }

    // Pass 4: destination assignment under the collision
    // policy, iterated to a fixpoint. A destination that is
    // another row's source is a chain/cycle, not a collision --
    // but only while that other row actually moves. If it is
    // blocked/skipped by its own collision, its source stays
    // put and rows targeting it must be re-judged (cascade).
    // Each iteration either stabilizes or removes at least one
    // row from the moving set, so this terminates.
    let eligible_rows: Vec<usize> = rows
        .iter()
        .filter(|r| r.issue.is_none())
        .map(|r| r.index)
        .collect();
    let mut will_move: HashSet<usize> = eligible_rows.iter().copied().collect();
    loop {
        // Reset assignment outcomes for eligible rows.
        for row in rows.iter_mut() {
            if eligible_rows.contains(&row.index) {
                row.final_to = None;
                row.issue = None;
                row.suffixed = false;
                row.skipped = false;
            }
        }
        let moving_keys: HashSet<String> = rows
            .iter()
            .filter(|r| will_move.contains(&r.index))
            .map(|r| key_of(&r.from, mode))
            .collect();
        // Reserved = existing paths that are not moving away.
        // Pending sources are handled separately: a requested
        // destination may equal one (chain/cycle), but an
        // auto-suffixed name must not land on one.
        let reserved: HashSet<String> = existing_keys
            .iter()
            .filter(|k| !moving_keys.contains(*k))
            .cloned()
            .collect();
        let mut assigned: HashMap<String, usize> = HashMap::new();
        let mut newly_stuck: Vec<usize> = Vec::new();
        for row in rows.iter_mut() {
            if !will_move.contains(&row.index) {
                continue;
            }
            let dest_key = key_of(&row.requested_to, mode);
            let own_source_key = key_of(&row.from, mode);
            let dup_target = assigned.contains_key(&dest_key);
            // A row's own source key must not block its own
            // destination in the case-only case (B.txt -> b.txt).
            let taken = reserved.contains(&dest_key) && dest_key != own_source_key;
            if !dup_target && !taken {
                assigned.insert(dest_key, row.index);
                row.final_to = Some(row.requested_to.clone());
                continue;
            }
            match options.collision {
                CollisionPolicy::Fail => {
                    row.issue = Some(if dup_target {
                        RenameIssue::DuplicateTarget
                    } else {
                        RenameIssue::TargetExists
                    });
                    newly_stuck.push(row.index);
                }
                CollisionPolicy::Skip => {
                    row.issue = Some(if dup_target {
                        RenameIssue::DuplicateTarget
                    } else {
                        RenameIssue::TargetExists
                    });
                    row.skipped = true;
                    newly_stuck.push(row.index);
                }
                CollisionPolicy::AutoSuffix => {
                    let parent = row.requested_to.parent().map(|p| p.to_path_buf());
                    let name = row
                        .requested_to
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let mut placed = None;
                    for n in 2..=MAX_SUFFIX_ATTEMPTS.saturating_add(1) {
                        let candidate_name = suffixed_name(&name, n);
                        if validate_new_name(&candidate_name).is_err() {
                            continue;
                        }
                        let candidate = match &parent {
                            Some(p) => p.join(&candidate_name),
                            None => PathBuf::from(&candidate_name),
                        };
                        let key = key_of(&candidate, mode);
                        if !reserved.contains(&key)
                            && !assigned.contains_key(&key)
                            && !moving_keys.contains(&key)
                        {
                            placed = Some((candidate, key));
                            break;
                        }
                    }
                    match placed {
                        Some((candidate, key)) => {
                            assigned.insert(key, row.index);
                            row.final_to = Some(candidate);
                            row.suffixed = true;
                        }
                        None => {
                            row.issue = Some(RenameIssue::SuffixExhausted);
                            newly_stuck.push(row.index);
                        }
                    }
                }
            }
        }
        if newly_stuck.is_empty() {
            break;
        }
        for index in newly_stuck {
            will_move.remove(&index);
        }
        if will_move.is_empty() {
            // One last pass is unnecessary: stuck rows already
            // carry their issue from this iteration. But rows
            // stuck in earlier iterations were reset above and
            // skipped; restore their issues by re-running the
            // loop body once with an empty moving set is wrong,
            // so instead break and fix up below.
            break;
        }
    }
    // Rows removed from the moving set in an earlier iteration
    // had their issue reset by a later one; re-derive it: they
    // are exactly the eligible rows with no final destination
    // and no issue. Their blocker is still present by
    // construction (reserved only grows as rows stop moving).
    let final_keys: HashSet<String> = rows
        .iter()
        .filter_map(|r| r.final_to.as_ref().map(|to| key_of(to, mode)))
        .collect();
    for row in rows.iter_mut() {
        if eligible_rows.contains(&row.index) && row.final_to.is_none() && row.issue.is_none() {
            let dest_key = key_of(&row.requested_to, mode);
            let dup = final_keys.contains(&dest_key);
            row.issue = Some(if dup {
                RenameIssue::DuplicateTarget
            } else {
                RenameIssue::TargetExists
            });
            row.skipped = options.collision == CollisionPolicy::Skip;
        }
    }

    // Summary. Blocked counts only under Fail semantics: a
    // skipped row does not block, an unchanged row never does,
    // and structural issues (invalid, nested, ...) block under
    // every policy except that Skip also drops collision rows.
    let mut summary = BatchRenameSummary::default();
    for row in &rows {
        match &row.issue {
            None => summary.ready += 1,
            Some(RenameIssue::Unchanged) => summary.unchanged += 1,
            Some(_) if row.skipped => summary.skipped += 1,
            Some(_) => summary.blocked += 1,
        }
        if row.suffixed {
            summary.suffixed += 1;
        }
    }

    // Pass 5: execution ordering. Only when nothing blocks:
    // a partial order for a plan that will not run would invite
    // callers to run it anyway.
    let mut steps = Vec::new();
    if summary.blocked == 0 && summary.ready > 0 {
        steps = order_steps(&rows, &existing_keys, mode);
        summary.staged = steps
            .iter()
            .filter(|s| s.kind == StepKind::StageToTemp)
            .count();
    }

    Ok(BatchRenamePlan {
        rows,
        steps,
        summary,
    })
}

/// Order ready rows so no step's destination is another pending
/// step's source. Cycles (and case-only renames, whose
/// destination key equals their own source key) stage one member
/// through a temp name. Deterministic: rows are considered in
/// request order.
fn order_steps(
    rows: &[PlannedRename],
    existing_keys: &HashSet<String>,
    mode: CaseMode,
) -> Vec<ExecutionStep> {
    order_steps_probed(rows, existing_keys, mode, None)
}

/// `probe`, when supplied (journal undo/redo/recovery, where no
/// folder snapshot exists), additionally rejects temp names
/// that already exist on disk, so a squatter on the predictable
/// temp name cannot wedge every retry of the same plan.
fn order_steps_probed(
    rows: &[PlannedRename],
    existing_keys: &HashSet<String>,
    mode: CaseMode,
    probe: Option<&dyn Fn(&Path) -> Existence>,
) -> Vec<ExecutionStep> {
    #[derive(Clone)]
    struct Pending {
        row: usize,
        from: PathBuf,
        to: PathBuf,
        from_temp: bool,
    }
    let mut pending: Vec<Pending> = rows
        .iter()
        .filter_map(|r| {
            r.final_to.clone().map(|to| Pending {
                row: r.index,
                from: r.from.clone(),
                to,
                from_temp: false,
            })
        })
        .collect();
    // Every name that must not be chosen as a temp: existing,
    // all sources, all destinations.
    let mut forbidden: HashSet<String> = existing_keys.clone();
    for p in &pending {
        forbidden.insert(key_of(&p.from, mode));
        forbidden.insert(key_of(&p.to, mode));
    }
    let mut steps = Vec::new();
    let mut temp_counter: u64 = 0;
    while !pending.is_empty() {
        let pending_sources: HashSet<String> =
            pending.iter().map(|p| key_of(&p.from, mode)).collect();
        // A step is runnable when its destination is not a
        // pending source other than itself. Case-only renames
        // (dest key == own source key) are never directly
        // runnable: on a case-insensitive volume the destination
        // "exists" as the source, so stage them like cycles.
        let runnable = pending.iter().position(|p| {
            let dest_key = key_of(&p.to, mode);
            dest_key != key_of(&p.from, mode) && !pending_sources.contains(&dest_key)
        });
        match runnable {
            Some(pos) => {
                let p = pending.remove(pos);
                steps.push(ExecutionStep {
                    from: p.from,
                    to: p.to,
                    kind: if p.from_temp {
                        StepKind::FromTemp
                    } else {
                        StepKind::Direct
                    },
                    row: p.row,
                });
            }
            None => {
                // Cycle: stage the first pending row aside.
                let p = pending[0].clone();
                let parent = p.from.parent().map(|x| x.to_path_buf());
                let temp = loop {
                    temp_counter += 1;
                    let name =
                        format!(".crabby-rename-stage-{}-{temp_counter}", std::process::id());
                    let candidate = match &parent {
                        Some(dir) => dir.join(&name),
                        None => PathBuf::from(&name),
                    };
                    if !forbidden.contains(&key_of(&candidate, mode))
                        && probe.is_none_or(|p| p(&candidate) == Existence::Missing)
                    {
                        break candidate;
                    }
                };
                forbidden.insert(key_of(&temp, mode));
                steps.push(ExecutionStep {
                    from: p.from.clone(),
                    to: temp.clone(),
                    kind: StepKind::StageToTemp,
                    row: p.row,
                });
                pending[0].from = temp;
                pending[0].from_temp = true;
            }
        }
    }
    steps
}

/// Filesystem wrapper: snapshot the involved parent folders
/// (bounded) and plan against what actually exists.
pub fn plan_batch_renames_fs(
    requests: &[RenameRequest],
    options: BatchRenameOptions,
) -> Result<BatchRenamePlan, PlanError> {
    if requests.len() > MAX_BATCH_RENAMES {
        return Err(PlanError::TooManyRenames {
            count: requests.len(),
            max: MAX_BATCH_RENAMES,
        });
    }
    let mut parents: Vec<PathBuf> = Vec::new();
    for r in requests {
        for path in [&r.from, &r.to] {
            if let Some(parent) = path.parent() {
                let parent = parent.to_path_buf();
                if !parents.contains(&parent) {
                    parents.push(parent);
                }
            }
        }
    }
    let mut existing = Vec::new();
    for parent in &parents {
        let entries = match std::fs::read_dir(parent) {
            Ok(entries) => entries,
            // Unreadable/missing parent: the row will fail at
            // execution with a real error; planning proceeds
            // with no snapshot for that folder.
            Err(_) => continue,
        };
        for entry in entries {
            let entry = entry.map_err(|e| PlanError::Io(e.to_string()))?;
            existing.push(entry.path());
            if existing.len() > MAX_SNAPSHOT_ENTRIES {
                return Err(PlanError::SnapshotTooLarge {
                    max: MAX_SNAPSHOT_ENTRIES,
                });
            }
        }
    }
    plan_batch_renames(requests, &existing, options)
}

/// Outcome of [`execute_batch_rename_plan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchExecutionReport {
    /// `(from, final_to)` pairs completed, request order.
    pub completed: Vec<(PathBuf, PathBuf)>,
    /// First failure as `(step_from, step_to, reason)`, if any.
    pub failure: Option<(PathBuf, PathBuf, String)>,
    /// Steps rolled back after a failure.
    pub rolled_back: usize,
    /// Rollback steps that themselves failed (manual review).
    pub rollback_failures: Vec<(PathBuf, PathBuf, String)>,
}

impl BatchExecutionReport {
    pub fn succeeded(&self) -> bool {
        self.failure.is_none()
    }
}

/// True when `a` and `b` name the same filesystem object
/// (case-only rename on a case-insensitive volume). Unix uses
/// device+inode; elsewhere, a case-insensitive equal path in the
/// same folder is treated as the same object, which is the
/// Windows/macOS reality this guard exists for.
fn same_object(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (std::fs::metadata(a), std::fs::metadata(b)) {
            (Ok(ma), Ok(mb)) => ma.dev() == mb.dev() && ma.ino() == mb.ino(),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        key_of(a, CaseMode::Insensitive) == key_of(b, CaseMode::Insensitive)
    }
}

/// One no-overwrite rename step. Refuses when the destination
/// exists as a different object than the source.
fn rename_no_overwrite(from: &Path, to: &Path) -> Result<(), String> {
    if std::fs::symlink_metadata(from).is_err() {
        return Err(format!("source missing: {}", from.display()));
    }
    if std::fs::symlink_metadata(to).is_ok() && !same_object(from, to) {
        return Err(format!("destination exists: {}", to.display()));
    }
    std::fs::rename(from, to)
        .map_err(|e| format!("rename {} -> {}: {e}", from.display(), to.display()))
}

/// Execute a plan's ordered steps. On the first failure, already
/// completed steps are rolled back in reverse (best effort;
/// rollback failures are reported, never hidden). A plan with
/// blocked rows refuses to run at all.
pub fn execute_batch_rename_plan(plan: &BatchRenamePlan) -> BatchExecutionReport {
    let mut report = BatchExecutionReport {
        completed: Vec::new(),
        failure: None,
        rolled_back: 0,
        rollback_failures: Vec::new(),
    };
    if plan.summary.blocked > 0 {
        report.failure = Some((
            PathBuf::new(),
            PathBuf::new(),
            format!(
                "plan has {} blocked row(s); refusing to execute",
                plan.summary.blocked
            ),
        ));
        return report;
    }
    let mut done_steps: Vec<&ExecutionStep> = Vec::new();
    for step in &plan.steps {
        match rename_no_overwrite(&step.from, &step.to) {
            Ok(()) => done_steps.push(step),
            Err(reason) => {
                report.failure = Some((step.from.clone(), step.to.clone(), reason));
                break;
            }
        }
    }
    if report.failure.is_some() {
        for step in done_steps.iter().rev() {
            match rename_no_overwrite(&step.to, &step.from) {
                Ok(()) => report.rolled_back += 1,
                Err(reason) => {
                    report
                        .rollback_failures
                        .push((step.to.clone(), step.from.clone(), reason));
                }
            }
        }
        return report;
    }
    report.completed = plan.executing_pairs();
    report
}

// ---------------------------------------------------------------------
// Operation journal
// ---------------------------------------------------------------------

/// One recorded filesystem mutation inside a transaction. The
/// `before`/`after` path pair is what recovery classification
/// probes: for rename-like kinds the object lives at `before`
/// before the step and at `after` after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalStepKind {
    Rename {
        from: PathBuf,
        to: PathBuf,
    },
    Move {
        from: PathBuf,
        to: PathBuf,
    },
    /// A copy created `to` from `from` (source stays).
    Copy {
        from: PathBuf,
        to: PathBuf,
    },
    Trash {
        original: PathBuf,
        trashed: PathBuf,
    },
    CreateDir {
        path: PathBuf,
    },
    CreateFile {
        path: PathBuf,
    },
}

impl JournalStepKind {
    pub fn label(&self) -> &'static str {
        match self {
            JournalStepKind::Rename { .. } => "rename",
            JournalStepKind::Move { .. } => "move",
            JournalStepKind::Copy { .. } => "copy",
            JournalStepKind::Trash { .. } => "trash",
            JournalStepKind::CreateDir { .. } => "create_dir",
            JournalStepKind::CreateFile { .. } => "create_file",
        }
    }

    /// `(before, after)`: where the object lives before/after.
    /// For copies and creates, `before` is the source (copy) or
    /// `None` (create: nothing existed before).
    pub fn before_after(&self) -> (Option<&Path>, &Path) {
        match self {
            JournalStepKind::Rename { from, to } | JournalStepKind::Move { from, to } => {
                (Some(from), to)
            }
            JournalStepKind::Copy { from, to } => (Some(from), to),
            JournalStepKind::Trash { original, trashed } => (Some(original), trashed),
            JournalStepKind::CreateDir { path } | JournalStepKind::CreateFile { path } => {
                (None, path)
            }
        }
    }

    pub fn describe(&self) -> String {
        match self {
            JournalStepKind::Rename { from, to } => {
                format!("Rename {} -> {}", from.display(), to.display())
            }
            JournalStepKind::Move { from, to } => {
                format!("Move {} -> {}", from.display(), to.display())
            }
            JournalStepKind::Copy { from, to } => {
                format!("Copy {} -> {}", from.display(), to.display())
            }
            JournalStepKind::Trash { original, .. } => {
                format!("Delete {}", original.display())
            }
            JournalStepKind::CreateDir { path } => format!("Create folder {}", path.display()),
            JournalStepKind::CreateFile { path } => format!("Create file {}", path.display()),
        }
    }

    fn paths(&self) -> Vec<&Path> {
        match self {
            JournalStepKind::Rename { from, to }
            | JournalStepKind::Move { from, to }
            | JournalStepKind::Copy { from, to } => vec![from, to],
            JournalStepKind::Trash { original, trashed } => vec![original, trashed],
            JournalStepKind::CreateDir { path } | JournalStepKind::CreateFile { path } => {
                vec![path]
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepState {
    Pending,
    Done,
    Failed,
    Skipped,
}

impl StepState {
    pub fn label(self) -> &'static str {
        match self {
            StepState::Pending => "pending",
            StepState::Done => "done",
            StepState::Failed => "failed",
            StepState::Skipped => "skipped",
        }
    }
    fn from_label(s: &str) -> Option<StepState> {
        match s {
            "pending" => Some(StepState::Pending),
            "done" => Some(StepState::Done),
            "failed" => Some(StepState::Failed),
            "skipped" => Some(StepState::Skipped),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalStep {
    pub kind: JournalStepKind,
    pub state: StepState,
    /// Capped failure reason when `state == Failed`.
    pub error: Option<String>,
}

impl JournalStep {
    pub fn new(kind: JournalStepKind) -> JournalStep {
        JournalStep {
            kind,
            state: StepState::Pending,
            error: None,
        }
    }
    pub fn done(kind: JournalStepKind) -> JournalStep {
        JournalStep {
            kind,
            state: StepState::Done,
            error: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionState {
    /// Recorded before execution (write-ahead intent).
    Planned,
    /// Execution started; completion not yet recorded. A crash
    /// leaves transactions here, which is what recovery reads.
    InProgress,
    Committed,
    /// Some steps done, some failed/skipped.
    PartiallyApplied,
    Undone,
    Redone,
    Aborted,
}

impl TransactionState {
    pub fn label(self) -> &'static str {
        match self {
            TransactionState::Planned => "planned",
            TransactionState::InProgress => "in_progress",
            TransactionState::Committed => "committed",
            TransactionState::PartiallyApplied => "partially_applied",
            TransactionState::Undone => "undone",
            TransactionState::Redone => "redone",
            TransactionState::Aborted => "aborted",
        }
    }
    fn from_label(s: &str) -> Option<TransactionState> {
        match s {
            "planned" => Some(TransactionState::Planned),
            "in_progress" => Some(TransactionState::InProgress),
            "committed" => Some(TransactionState::Committed),
            "partially_applied" => Some(TransactionState::PartiallyApplied),
            "undone" => Some(TransactionState::Undone),
            "redone" => Some(TransactionState::Redone),
            "aborted" => Some(TransactionState::Aborted),
            _ => None,
        }
    }
    /// Legal lifecycle edges. Recovery and undo code must go
    /// through [`Journal::transition`] so a corrupt or buggy
    /// caller cannot, say, mark an aborted transaction undone.
    pub fn can_transition_to(self, next: TransactionState) -> bool {
        use TransactionState::*;
        matches!(
            (self, next),
            (Planned, InProgress)
                | (Planned, Aborted)
                | (InProgress, Committed)
                | (InProgress, PartiallyApplied)
                | (InProgress, Aborted)
                | (PartiallyApplied, InProgress)
                | (PartiallyApplied, Committed)
                | (PartiallyApplied, Aborted)
                | (PartiallyApplied, Undone)
                | (Committed, Undone)
                | (Redone, Undone)
                | (Undone, Redone)
        )
    }
    /// States that mean "a crash may have interrupted this".
    pub fn needs_recovery_check(self) -> bool {
        matches!(
            self,
            TransactionState::Planned
                | TransactionState::InProgress
                | TransactionState::PartiallyApplied
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalTransaction {
    pub id: u64,
    pub created_unix: i64,
    pub label: String,
    pub state: TransactionState,
    pub steps: Vec<JournalStep>,
}

impl JournalTransaction {
    pub fn describe(&self) -> String {
        if self.label.is_empty() {
            match self.steps.first() {
                Some(step) if self.steps.len() == 1 => step.kind.describe(),
                Some(step) => format!("{} (+{} more)", step.kind.describe(), self.steps.len() - 1),
                None => "Empty operation".to_string(),
            }
        } else {
            self.label.clone()
        }
    }
    pub fn done_steps(&self) -> usize {
        self.steps
            .iter()
            .filter(|s| s.state == StepState::Done)
            .count()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalError {
    TooManyTransactions {
        max: usize,
    },
    TooManySteps {
        count: usize,
        max: usize,
    },
    LabelTooLong {
        max: usize,
    },
    PathTooLong {
        max: usize,
    },
    IdOverflow,
    NotFound {
        id: u64,
    },
    IllegalTransition {
        id: u64,
        from: TransactionState,
        to: TransactionState,
    },
    Corrupt(String),
    Io(String),
}

impl std::fmt::Display for JournalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JournalError::TooManyTransactions { max } => {
                write!(f, "journal exceeds cap {max} transactions")
            }
            JournalError::TooManySteps { count, max } => {
                write!(f, "transaction of {count} steps exceeds cap {max}")
            }
            JournalError::LabelTooLong { max } => write!(f, "label exceeds {max} chars"),
            JournalError::PathTooLong { max } => write!(f, "path exceeds {max} bytes"),
            JournalError::IdOverflow => write!(f, "journal transaction id overflow"),
            JournalError::NotFound { id } => write!(f, "no journal transaction {id}"),
            JournalError::IllegalTransition { id, from, to } => write!(
                f,
                "transaction {id}: {} -> {} is not a legal transition",
                from.label(),
                to.label()
            ),
            JournalError::Corrupt(reason) => write!(f, "corrupt journal: {reason}"),
            JournalError::Io(reason) => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for JournalError {}

fn cap_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        text.chars().take(max).collect()
    }
}

/// The in-memory journal: an ordered list of transactions,
/// oldest first. Persistence is [`JournalStore`]; the codec is
/// [`encode_journal`] / [`decode_journal`] / [`decode_journal_recover`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Journal {
    pub transactions: Vec<JournalTransaction>,
}

impl Journal {
    pub fn new() -> Journal {
        Journal::default()
    }

    fn next_id(&self) -> Result<u64, JournalError> {
        match self.transactions.iter().map(|t| t.id).max() {
            None => Ok(1),
            Some(max) => max.checked_add(1).ok_or(JournalError::IdOverflow),
        }
    }

    /// Record a new transaction in `Planned` state (write-ahead:
    /// persist this before touching the filesystem, then mark
    /// `InProgress`, then `Committed`/`PartiallyApplied`).
    pub fn begin(
        &mut self,
        label: &str,
        steps: Vec<JournalStep>,
        created_unix: i64,
    ) -> Result<u64, JournalError> {
        if self.transactions.len() >= MAX_JOURNAL_TRANSACTIONS {
            return Err(JournalError::TooManyTransactions {
                max: MAX_JOURNAL_TRANSACTIONS,
            });
        }
        if steps.len() > MAX_JOURNAL_STEPS {
            return Err(JournalError::TooManySteps {
                count: steps.len(),
                max: MAX_JOURNAL_STEPS,
            });
        }
        if label.chars().count() > MAX_JOURNAL_LABEL_CHARS {
            return Err(JournalError::LabelTooLong {
                max: MAX_JOURNAL_LABEL_CHARS,
            });
        }
        for step in &steps {
            for path in step.kind.paths() {
                if path_bytes(path).len() > MAX_JOURNAL_PATH_BYTES {
                    return Err(JournalError::PathTooLong {
                        max: MAX_JOURNAL_PATH_BYTES,
                    });
                }
            }
        }
        let id = self.next_id()?;
        self.transactions.push(JournalTransaction {
            id,
            created_unix,
            label: label.to_string(),
            state: TransactionState::Planned,
            steps,
        });
        Ok(id)
    }

    /// Convenience: record a completed batch rename as one
    /// committed transaction (the common Explorer case: the
    /// executor already ran, undo must survive restart).
    pub fn record_committed_renames(
        &mut self,
        label: &str,
        pairs: &[(PathBuf, PathBuf)],
        created_unix: i64,
    ) -> Result<u64, JournalError> {
        let steps = pairs
            .iter()
            .map(|(from, to)| {
                JournalStep::done(JournalStepKind::Rename {
                    from: from.clone(),
                    to: to.clone(),
                })
            })
            .collect();
        let id = self.begin(label, steps, created_unix)?;
        self.transition(id, TransactionState::InProgress)?;
        self.transition(id, TransactionState::Committed)?;
        Ok(id)
    }

    /// Record an already-executed set of steps as one committed
    /// transaction (the post-hoc case: a transfer/trash/organize
    /// executor finished and reported exactly what it did, so
    /// undo must survive restart). Steps should carry their real
    /// final states; callers with a write-ahead intent use
    /// [`Journal::begin`] + transitions instead.
    pub fn record_committed_steps(
        &mut self,
        label: &str,
        steps: Vec<JournalStep>,
        created_unix: i64,
    ) -> Result<u64, JournalError> {
        let id = self.begin(label, steps, created_unix)?;
        self.transition(id, TransactionState::InProgress)?;
        self.transition(id, TransactionState::Committed)?;
        Ok(id)
    }

    pub fn get(&self, id: u64) -> Option<&JournalTransaction> {
        self.transactions.iter().find(|t| t.id == id)
    }

    pub fn get_mut(&mut self, id: u64) -> Option<&mut JournalTransaction> {
        self.transactions.iter_mut().find(|t| t.id == id)
    }

    pub fn transition(&mut self, id: u64, to: TransactionState) -> Result<(), JournalError> {
        let txn = self.get_mut(id).ok_or(JournalError::NotFound { id })?;
        if !txn.state.can_transition_to(to) {
            return Err(JournalError::IllegalTransition {
                id,
                from: txn.state,
                to,
            });
        }
        txn.state = to;
        Ok(())
    }

    /// Mark one step's outcome, capping the error text.
    pub fn set_step_state(
        &mut self,
        id: u64,
        step_index: usize,
        state: StepState,
        error: Option<&str>,
    ) -> Result<(), JournalError> {
        let txn = self.get_mut(id).ok_or(JournalError::NotFound { id })?;
        let step = txn.steps.get_mut(step_index).ok_or_else(|| {
            JournalError::Corrupt(format!("transaction {id} has no step {step_index}"))
        })?;
        step.state = state;
        step.error = error.map(|e| cap_chars(e, MAX_JOURNAL_ERROR_CHARS));
        Ok(())
    }

    /// Drop oldest finished transactions beyond `keep`.
    /// Transactions needing a recovery check are never pruned:
    /// losing one would lose the only record of a half-applied
    /// batch. Returns how many were dropped.
    pub fn prune(&mut self, keep: usize) -> usize {
        let mut dropped = 0;
        while self.transactions.len() > keep {
            match self
                .transactions
                .iter()
                .position(|t| !t.state.needs_recovery_check())
            {
                Some(pos) => {
                    self.transactions.remove(pos);
                    dropped += 1;
                }
                None => break,
            }
        }
        dropped
    }

    /// Most recent transaction that undo can act on.
    pub fn next_undoable(&self) -> Option<&JournalTransaction> {
        self.transactions.iter().rev().find(|t| {
            matches!(
                t.state,
                TransactionState::Committed
                    | TransactionState::Redone
                    | TransactionState::PartiallyApplied
            )
        })
    }

    /// Most recent transaction that redo can act on. Redo only
    /// makes sense for the latest undone transaction with no
    /// newer committed work after it; callers that record new
    /// work should prune undone transactions (standard linear
    /// undo history).
    pub fn next_redoable(&self) -> Option<&JournalTransaction> {
        let last = self.transactions.last()?;
        if last.state == TransactionState::Undone {
            Some(last)
        } else {
            self.transactions
                .iter()
                .rev()
                .find(|t| t.state == TransactionState::Undone)
                .filter(|undone| {
                    !self.transactions.iter().any(|t| {
                        t.id > undone.id
                            && matches!(
                                t.state,
                                TransactionState::Committed | TransactionState::Redone
                            )
                    })
                })
        }
    }
}

// --- codec -----------------------------------------------------------

fn path_bytes(path: &Path) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        // Windows paths are UTF-16; the journal stores the lossy
        // UTF-8 form. A name that is not valid Unicode cannot be
        // represented; it will fail decode-side existence checks
        // and surface as manual review rather than acting on a
        // wrong path. Honest limitation, documented.
        path.to_string_lossy().into_owned().into_bytes()
    }
}

fn path_from_bytes(bytes: Vec<u8>) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Some(PathBuf::from(std::ffi::OsString::from_vec(bytes)))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(bytes).ok().map(PathBuf::from)
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || text.len() / 2 > MAX_JOURNAL_PATH_BYTES.max(MAX_JOURNAL_LINE_BYTES) {
        return None;
    }
    let nibble = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in bytes.chunks_exact(2) {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Some(out)
}

fn with_crc(body: &str) -> String {
    format!("{body} {:08x}", crc32(body.as_bytes()))
}

fn strip_crc(line: &str) -> Option<&str> {
    let (body, crc_text) = line.rsplit_once(' ')?;
    let expected = u32::from_str_radix(crc_text, 16).ok()?;
    if crc32(body.as_bytes()) == expected {
        Some(body)
    } else {
        None
    }
}

fn encode_field_path(path: &Path) -> String {
    hex_encode(&path_bytes(path))
}

fn encode_field_text(text: &str) -> String {
    if text.is_empty() {
        "-".to_string()
    } else {
        hex_encode(text.as_bytes())
    }
}

/// Serialize the journal. Format v1, one record per line, each
/// line CRC-32 checksummed:
///
/// ```text
/// CRABBY-JOURNAL 1
/// TXN <id> <created_unix> <state> <label_hex|-> <crc>
/// STEP <txn_id> <index> <kind> <state> <a_hex> <b_hex|-> <error_hex|-> <crc>
/// END <txn_count> <crc>
/// ```
pub fn encode_journal(journal: &Journal) -> Result<String, JournalError> {
    if journal.transactions.len() > MAX_JOURNAL_TRANSACTIONS {
        return Err(JournalError::TooManyTransactions {
            max: MAX_JOURNAL_TRANSACTIONS,
        });
    }
    let mut out = String::from("CRABBY-JOURNAL 1\n");
    for txn in &journal.transactions {
        if txn.steps.len() > MAX_JOURNAL_STEPS {
            return Err(JournalError::TooManySteps {
                count: txn.steps.len(),
                max: MAX_JOURNAL_STEPS,
            });
        }
        out.push_str(&with_crc(&format!(
            "TXN {} {} {} {}",
            txn.id,
            txn.created_unix,
            txn.state.label(),
            encode_field_text(&cap_chars(&txn.label, MAX_JOURNAL_LABEL_CHARS))
        )));
        out.push('\n');
        for (index, step) in txn.steps.iter().enumerate() {
            let (a, b) = match &step.kind {
                JournalStepKind::Rename { from, to }
                | JournalStepKind::Move { from, to }
                | JournalStepKind::Copy { from, to } => {
                    (encode_field_path(from), encode_field_path(to))
                }
                JournalStepKind::Trash { original, trashed } => {
                    (encode_field_path(original), encode_field_path(trashed))
                }
                JournalStepKind::CreateDir { path } | JournalStepKind::CreateFile { path } => {
                    (encode_field_path(path), "-".to_string())
                }
            };
            out.push_str(&with_crc(&format!(
                "STEP {} {} {} {} {} {} {}",
                txn.id,
                index,
                step.kind.label(),
                step.state.label(),
                a,
                b,
                encode_field_text(
                    step.error
                        .as_deref()
                        .map(|e| cap_chars(e, MAX_JOURNAL_ERROR_CHARS))
                        .as_deref()
                        .unwrap_or("")
                )
            )));
            out.push('\n');
        }
        if out.len() > MAX_JOURNAL_BYTES {
            return Err(JournalError::Corrupt(format!(
                "encoded journal exceeds {MAX_JOURNAL_BYTES} bytes"
            )));
        }
    }
    out.push_str(&with_crc(&format!("END {}", journal.transactions.len())));
    out.push('\n');
    Ok(out)
}

fn decode_field_text(field: &str) -> Option<String> {
    if field == "-" {
        return Some(String::new());
    }
    String::from_utf8(hex_decode(field)?).ok()
}

fn decode_field_path(field: &str) -> Option<PathBuf> {
    let bytes = hex_decode(field)?;
    if bytes.is_empty() || bytes.len() > MAX_JOURNAL_PATH_BYTES || bytes.contains(&0) {
        return None;
    }
    path_from_bytes(bytes)
}

struct DecodeOutcome {
    journal: Journal,
    /// Lines dropped from the first corrupt/truncated line on.
    dropped_lines: usize,
}

fn decode_inner(text: &str, recover: bool) -> Result<DecodeOutcome, JournalError> {
    if text.len() > MAX_JOURNAL_BYTES {
        return Err(JournalError::Corrupt(format!(
            "journal exceeds {MAX_JOURNAL_BYTES} bytes"
        )));
    }
    let mut lines = text.lines().peekable();
    match lines.next() {
        Some("CRABBY-JOURNAL 1") => {}
        Some(other) if other.starts_with("CRABBY-JOURNAL") => {
            return Err(JournalError::Corrupt(format!(
                "unsupported journal version: {other}"
            )));
        }
        _ => return Err(JournalError::Corrupt("missing journal header".into())),
    }
    let mut journal = Journal::new();
    let mut seen_ids: HashSet<u64> = HashSet::new();
    let mut saw_end = false;
    let mut dropped = 0usize;
    let total_lines: Vec<&str> = lines.collect();
    for (line_no, line) in total_lines.iter().enumerate() {
        let fail = |reason: String, dropped: &mut usize| -> Result<bool, JournalError> {
            if recover {
                *dropped = total_lines.len() - line_no;
                Ok(true) // stop, keep what parsed cleanly
            } else {
                Err(JournalError::Corrupt(reason))
            }
        };
        if line.len() > MAX_JOURNAL_LINE_BYTES {
            if fail(format!("line {} too long", line_no + 2), &mut dropped)? {
                break;
            }
        }
        let Some(body) = strip_crc(line) else {
            if fail(
                format!("line {} checksum mismatch", line_no + 2),
                &mut dropped,
            )? {
                break;
            }
            continue;
        };
        let fields: Vec<&str> = body.split(' ').collect();
        let parsed: Result<bool, String> = (|| match fields.first().copied() {
            Some("TXN") => {
                if fields.len() != 5 {
                    return Err("malformed TXN".into());
                }
                let id: u64 = fields[1].parse().map_err(|_| "bad txn id")?;
                if id == 0 || !seen_ids.insert(id) {
                    return Err("duplicate or zero txn id".into());
                }
                if journal.transactions.len() >= MAX_JOURNAL_TRANSACTIONS {
                    return Err("too many transactions".into());
                }
                let created_unix: i64 = fields[2].parse().map_err(|_| "bad created_unix")?;
                let state =
                    TransactionState::from_label(fields[3]).ok_or("unknown transaction state")?;
                let label = decode_field_text(fields[4]).ok_or("bad label")?;
                if label.chars().count() > MAX_JOURNAL_LABEL_CHARS {
                    return Err("label too long".into());
                }
                journal.transactions.push(JournalTransaction {
                    id,
                    created_unix,
                    label,
                    state,
                    steps: Vec::new(),
                });
                Ok(false)
            }
            Some("STEP") => {
                if fields.len() != 8 {
                    return Err("malformed STEP".into());
                }
                let txn_id: u64 = fields[1].parse().map_err(|_| "bad step txn id")?;
                let index: usize = fields[2].parse().map_err(|_| "bad step index")?;
                let state = StepState::from_label(fields[4]).ok_or("unknown step state")?;
                let a = decode_field_path(fields[5]).ok_or("bad step path a")?;
                let b = if fields[6] == "-" {
                    None
                } else {
                    Some(decode_field_path(fields[6]).ok_or("bad step path b")?)
                };
                let error_text = decode_field_text(fields[7]).ok_or("bad step error")?;
                if error_text.chars().count() > MAX_JOURNAL_ERROR_CHARS {
                    return Err("step error too long".into());
                }
                let kind = match (fields[3], b) {
                    ("rename", Some(to)) => JournalStepKind::Rename { from: a, to },
                    ("move", Some(to)) => JournalStepKind::Move { from: a, to },
                    ("copy", Some(to)) => JournalStepKind::Copy { from: a, to },
                    ("trash", Some(trashed)) => JournalStepKind::Trash {
                        original: a,
                        trashed,
                    },
                    ("create_dir", None) => JournalStepKind::CreateDir { path: a },
                    ("create_file", None) => JournalStepKind::CreateFile { path: a },
                    _ => return Err("unknown step kind or arity".into()),
                };
                let txn = journal
                    .transactions
                    .iter_mut()
                    .find(|t| t.id == txn_id)
                    .ok_or("step for unknown transaction")?;
                if index != txn.steps.len() || txn.steps.len() >= MAX_JOURNAL_STEPS {
                    return Err("step index out of order or too many steps".into());
                }
                txn.steps.push(JournalStep {
                    kind,
                    state,
                    error: if error_text.is_empty() {
                        None
                    } else {
                        Some(error_text)
                    },
                });
                Ok(false)
            }
            Some("END") => {
                if fields.len() != 2 {
                    return Err("malformed END".into());
                }
                let count: usize = fields[1].parse().map_err(|_| "bad END count")?;
                if count != journal.transactions.len() {
                    return Err("END count mismatch".into());
                }
                Ok(true)
            }
            _ => Err("unknown record".into()),
        })();
        match parsed {
            Ok(true) => {
                saw_end = true;
                // Anything after END is corruption (or a torn
                // append); strict mode rejects, recover drops.
                if line_no + 1 < total_lines.len() {
                    if recover {
                        dropped = total_lines.len() - line_no - 1;
                    } else {
                        return Err(JournalError::Corrupt("records after END".into()));
                    }
                }
                break;
            }
            Ok(false) => {}
            Err(reason) => {
                if fail(format!("line {}: {reason}", line_no + 2), &mut dropped)? {
                    break;
                }
            }
        }
    }
    if !saw_end && !recover {
        return Err(JournalError::Corrupt(
            "missing END record (truncated journal)".into(),
        ));
    }
    // A recovered journal whose last transaction lost steps to a
    // torn tail must not look committed: downgrade it so
    // recovery classification re-probes the filesystem.
    if dropped > 0 {
        if let Some(last) = journal.transactions.last_mut() {
            if matches!(
                last.state,
                TransactionState::Committed | TransactionState::Redone
            ) {
                last.state = TransactionState::PartiallyApplied;
            }
        }
    }
    Ok(DecodeOutcome {
        journal,
        dropped_lines: dropped,
    })
}

/// Strict decode: any corruption is an error.
pub fn decode_journal(text: &str) -> Result<Journal, JournalError> {
    Ok(decode_inner(text, false)?.journal)
}

/// Recovery decode: keep every record up to the first corrupt or
/// truncated line (the classic torn-write tail), report how
/// many lines were dropped, and downgrade a possibly-incomplete
/// final committed transaction to `PartiallyApplied`.
pub fn decode_journal_recover(text: &str) -> Result<(Journal, usize), JournalError> {
    let outcome = decode_inner(text, true)?;
    Ok((outcome.journal, outcome.dropped_lines))
}

/// File-backed journal with atomic saves (write temp in the
/// same folder, sync, rename over, sync folder best-effort).
#[derive(Debug, Clone)]
pub struct JournalStore {
    path: PathBuf,
}

impl JournalStore {
    pub fn new(path: impl Into<PathBuf>) -> JournalStore {
        JournalStore { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Load with recovery semantics. A missing file is an empty
    /// journal, not an error. Returns `(journal, dropped_lines)`.
    pub fn load(&self) -> Result<(Journal, usize), JournalError> {
        match std::fs::read(&self.path) {
            Ok(bytes) => {
                if bytes.len() > MAX_JOURNAL_BYTES {
                    return Err(JournalError::Corrupt(format!(
                        "journal file exceeds {MAX_JOURNAL_BYTES} bytes"
                    )));
                }
                let text = String::from_utf8(bytes)
                    .map_err(|_| JournalError::Corrupt("journal is not UTF-8".into()))?;
                decode_journal_recover(&text)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((Journal::new(), 0)),
            Err(e) => Err(JournalError::Io(format!(
                "read journal {}: {e}",
                self.path.display()
            ))),
        }
    }

    pub fn save(&self, journal: &Journal) -> Result<(), JournalError> {
        let text = encode_journal(journal)?;
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        std::fs::create_dir_all(&parent)
            .map_err(|e| JournalError::Io(format!("create {}: {e}", parent.display())))?;
        let tmp = parent.join(format!(
            ".crabby-journal-{}-{}.tmp",
            std::process::id(),
            crc32(text.as_bytes())
        ));
        {
            use std::io::Write;
            let mut file = std::fs::File::create(&tmp)
                .map_err(|e| JournalError::Io(format!("create {}: {e}", tmp.display())))?;
            file.write_all(text.as_bytes())
                .map_err(|e| JournalError::Io(format!("write journal: {e}")))?;
            file.sync_all()
                .map_err(|e| JournalError::Io(format!("sync journal: {e}")))?;
        }
        std::fs::rename(&tmp, &self.path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            JournalError::Io(format!("replace journal {}: {e}", self.path.display()))
        })?;
        // Best-effort folder sync so the rename itself is durable.
        #[cfg(unix)]
        {
            if let Ok(dir) = std::fs::File::open(&parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------
// Recovery + undo/redo planning
// ---------------------------------------------------------------------

/// Existence answer from a probe. `Unknown` (permission error,
/// disconnected volume) is distinct from `Missing`: recovery
/// must not act on a guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Existence {
    Exists,
    Missing,
    Unknown,
}

/// Filesystem probe: `symlink_metadata` based, so a dangling
/// symlink still counts as existing (it occupies the name).
pub fn probe_existence(path: &Path) -> Existence {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Existence::Exists,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Existence::Missing,
        Err(_) => Existence::Unknown,
    }
}

/// What the filesystem says about one journal step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepVerdict {
    /// The step's effect is present.
    Applied,
    /// The step's effect is absent; it never ran or was undone.
    NotApplied,
    /// Both/neither path exists, or a probe was inconclusive.
    /// Never auto-resolved.
    Ambiguous(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepAssessment {
    pub transaction_id: u64,
    pub step_index: usize,
    pub verdict: StepVerdict,
}

/// Classify one step against an existence probe. The recorded
/// step state is advisory only; the filesystem is truth (a crash
/// can land between the rename and the journal update).
pub fn assess_step(kind: &JournalStepKind, probe: &dyn Fn(&Path) -> Existence) -> StepVerdict {
    let (before, after) = kind.before_after();
    let after_state = probe(after);
    match kind {
        // Copy/create: source existence says nothing about
        // whether the step ran; only the created path matters.
        JournalStepKind::Copy { .. }
        | JournalStepKind::CreateDir { .. }
        | JournalStepKind::CreateFile { .. } => match after_state {
            Existence::Exists => StepVerdict::Applied,
            Existence::Missing => StepVerdict::NotApplied,
            Existence::Unknown => {
                StepVerdict::Ambiguous(format!("cannot probe {}", after.display()))
            }
        },
        _ => {
            let before_path = before.expect("rename-like kinds have a before path");
            match (probe(before_path), after_state) {
                (Existence::Missing, Existence::Exists) => StepVerdict::Applied,
                (Existence::Exists, Existence::Missing) => StepVerdict::NotApplied,
                (Existence::Exists, Existence::Exists) => StepVerdict::Ambiguous(format!(
                    "both {} and {} exist",
                    before_path.display(),
                    after.display()
                )),
                (Existence::Missing, Existence::Missing) => StepVerdict::Ambiguous(format!(
                    "neither {} nor {} exists",
                    before_path.display(),
                    after.display()
                )),
                _ => StepVerdict::Ambiguous(format!(
                    "cannot probe {} / {}",
                    before_path.display(),
                    after.display()
                )),
            }
        }
    }
}

/// Jointly assess every step of one transaction. Per-step
/// probing ([`assess_step`]) cannot classify chains and cycles:
/// after a swap `a->b, b->a` both names exist, and after a chain
/// `a->b, b->c` the middle name exists, so each step in
/// isolation looks ambiguous and undo/redo/recovery of exactly
/// the batches the planner stages through temp names would
/// always demand manual review. Rename-like steps are therefore
/// assessed as a mapping: an applied-set is consistent when the
/// observed occupancy of every involved name matches
/// "occupied iff some applied step lands there or some
/// not-applied step starts there". Steps applied in every
/// consistent set are `Applied`, in none `NotApplied`, and
/// varying steps stay `Ambiguous` (a pending swap with both
/// names present is genuinely indistinguishable and is never
/// guessed). Recorded `Done`/`Failed` states break ties
/// between occupancy-consistent sets; occupancy itself wins
/// over the record (a manually reverted rename reads
/// `NotApplied` even though the journal says `Done`).
/// Returns one verdict per step, `None` for skipped steps.
fn assess_transaction(
    txn: &JournalTransaction,
    probe: &dyn Fn(&Path) -> Existence,
) -> Vec<Option<StepVerdict>> {
    let mut verdicts: Vec<Option<StepVerdict>> = vec![None; txn.steps.len()];
    let rename_like: Vec<usize> = txn
        .steps
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            s.state != StepState::Skipped
                && matches!(
                    s.kind,
                    JournalStepKind::Rename { .. }
                        | JournalStepKind::Move { .. }
                        | JournalStepKind::Trash { .. }
                )
        })
        .map(|(i, _)| i)
        .collect();
    let path_key = |p: &Path| key_of(p, CaseMode::Insensitive);
    let before_key = |i: usize| path_key(txn.steps[i].kind.before_after().0.expect("rename-like"));
    let after_key = |i: usize| path_key(txn.steps[i].kind.before_after().1);

    // Duplicate sources/destinations make the mapping model
    // unsound (sequential reuse of a name); fall back to
    // per-step probing for the whole transaction, which fails
    // closed to manual on the ambiguous shapes.
    let mut seen_before: HashSet<String> = HashSet::new();
    let mut seen_after: HashSet<String> = HashSet::new();
    let mut mapping_sound = true;
    for &i in &rename_like {
        if !seen_before.insert(before_key(i)) || !seen_after.insert(after_key(i)) {
            mapping_sound = false;
        }
    }

    if mapping_sound {
        // Components: steps linked by a shared name.
        let mut parent: Vec<usize> = (0..rename_like.len()).collect();
        fn find(parent: &mut [usize], mut x: usize) -> usize {
            while parent[x] != x {
                parent[x] = parent[parent[x]];
                x = parent[x];
            }
            x
        }
        for a in 0..rename_like.len() {
            for b in a + 1..rename_like.len() {
                let (i, j) = (rename_like[a], rename_like[b]);
                if before_key(i) == before_key(j)
                    || before_key(i) == after_key(j)
                    || after_key(i) == before_key(j)
                    || after_key(i) == after_key(j)
                {
                    let (ra, rb) = (find(&mut parent, a), find(&mut parent, b));
                    if ra != rb {
                        parent[ra] = rb;
                    }
                }
            }
        }
        let mut components: HashMap<usize, Vec<usize>> = HashMap::new();
        for (pos, &i) in rename_like.iter().enumerate() {
            components
                .entry(find(&mut parent, pos))
                .or_default()
                .push(i);
        }
        for component in components.values() {
            assess_component(txn, component, probe, &mut verdicts);
        }
    } else {
        for &i in &rename_like {
            verdicts[i] = Some(assess_step(&txn.steps[i].kind, probe));
        }
    }

    // Copy/create steps: individual probing, unless the created
    // path is also a rename-like endpoint, where occupancy is
    // jointly determined and guessing could trash the wrong
    // object. Those fail closed to manual.
    let rename_keys: HashSet<String> = rename_like
        .iter()
        .flat_map(|&i| [before_key(i), after_key(i)])
        .collect();
    for (i, step) in txn.steps.iter().enumerate() {
        if step.state == StepState::Skipped || verdicts[i].is_some() {
            continue;
        }
        let (_, after) = step.kind.before_after();
        verdicts[i] = Some(if rename_keys.contains(&path_key(after)) {
            StepVerdict::Ambiguous(format!(
                "{} is also a rename endpoint in this transaction",
                after.display()
            ))
        } else {
            assess_step(&step.kind, probe)
        });
    }
    verdicts
}

/// One connected component of rename-like steps (see
/// [`assess_transaction`]).
fn assess_component(
    txn: &JournalTransaction,
    component: &[usize],
    probe: &dyn Fn(&Path) -> Existence,
    verdicts: &mut [Option<StepVerdict>],
) {
    let ambiguous_all = |verdicts: &mut [Option<StepVerdict>], reason: String| {
        for &i in component {
            verdicts[i] = Some(StepVerdict::Ambiguous(reason.clone()));
        }
    };
    // Occupancy per equivalence key. Two distinct spellings of
    // one key both existing means two objects occupy equivalent
    // names (possible on Linux); that is outside interference.
    let mut occupancy: HashMap<String, bool> = HashMap::new();
    let mut spellings: HashMap<String, Vec<PathBuf>> = HashMap::new();
    for &i in component {
        let (before, after) = txn.steps[i].kind.before_after();
        for path in [before.expect("rename-like"), after] {
            spellings
                .entry(key_of(path, CaseMode::Insensitive))
                .or_default()
                .push(path.to_path_buf());
        }
    }
    for (key, paths) in &spellings {
        // The same spelling listed twice (chain middle) is one
        // object; distinct equivalent spellings both present
        // are two.
        let mut distinct_existing: HashSet<&PathBuf> = HashSet::new();
        for path in paths {
            match probe(path) {
                Existence::Exists => {
                    distinct_existing.insert(path);
                }
                Existence::Missing => {}
                Existence::Unknown => {
                    ambiguous_all(verdicts, format!("cannot probe {}", path.display()));
                    return;
                }
            }
        }
        if distinct_existing.len() > 1 {
            ambiguous_all(
                verdicts,
                "equivalent names both exist; outside interference".into(),
            );
            return;
        }
        occupancy.insert(key.clone(), !distinct_existing.is_empty());
    }

    let n = component.len();
    let before_keys: Vec<String> = component
        .iter()
        .map(|&i| {
            key_of(
                txn.steps[i].kind.before_after().0.expect("rename-like"),
                CaseMode::Insensitive,
            )
        })
        .collect();
    let after_keys: Vec<String> = component
        .iter()
        .map(|&i| key_of(txn.steps[i].kind.before_after().1, CaseMode::Insensitive))
        .collect();
    let consistent = |applied: &[bool]| -> bool {
        occupancy.iter().all(|(key, &present)| {
            let predicted = component.iter().enumerate().any(|(pos, _)| {
                (applied[pos] && &after_keys[pos] == key)
                    || (!applied[pos] && &before_keys[pos] == key)
            });
            predicted == present
        })
    };
    // Enumerate applied-sets. Components are chains/cycles in
    // practice; a huge component is only classified when the
    // recorded states already determine it (the committed
    // large-batch case), otherwise it fails closed.
    const MAX_ENUMERATED: usize = 18;
    let mut sets: Vec<Vec<bool>> = Vec::new();
    if n <= MAX_ENUMERATED {
        for mask in 0..(1usize << n) {
            let applied: Vec<bool> = (0..n).map(|pos| mask & (1 << pos) != 0).collect();
            if consistent(&applied) {
                sets.push(applied);
            }
        }
    } else if component
        .iter()
        .all(|&i| matches!(txn.steps[i].state, StepState::Done | StepState::Failed))
    {
        let applied: Vec<bool> = component
            .iter()
            .map(|&i| txn.steps[i].state == StepState::Done)
            .collect();
        if consistent(&applied) {
            sets.push(applied);
        }
    } else {
        ambiguous_all(
            verdicts,
            format!("rename component of {n} steps is too large to classify safely"),
        );
        return;
    }
    if sets.is_empty() {
        ambiguous_all(
            verdicts,
            "filesystem state matches no applied-set of this transaction".into(),
        );
        return;
    }
    if sets.len() > 1 {
        // Recorded states break the tie when they can. A
        // `Done` step in an `Undone`/`Aborted` transaction was
        // applied and then reversed, so it currently reads
        // not-applied; in every other state `Done` reads
        // applied. This is what makes redo of a swap (both
        // names present, occupancy alone ambiguous) plan the
        // forward moves instead of vacuously succeeding.
        let done_means_applied = !matches!(
            txn.state,
            TransactionState::Undone | TransactionState::Aborted
        );
        let recorded: Vec<Vec<bool>> = sets
            .iter()
            .filter(|applied| {
                component
                    .iter()
                    .enumerate()
                    .all(|(pos, &i)| match txn.steps[i].state {
                        StepState::Done => applied[pos] == done_means_applied,
                        StepState::Failed => !applied[pos],
                        _ => true,
                    })
            })
            .cloned()
            .collect();
        if !recorded.is_empty() {
            sets = recorded;
        }
    }
    for (pos, &i) in component.iter().enumerate() {
        verdicts[i] = Some(if sets.iter().all(|s| s[pos]) {
            StepVerdict::Applied
        } else if sets.iter().all(|s| !s[pos]) {
            StepVerdict::NotApplied
        } else {
            StepVerdict::Ambiguous(
                "applied and not-applied are indistinguishable from the filesystem".into(),
            )
        });
    }
}

/// Order rename-like move actions so no step lands on a pending
/// source; cycles and case/normalization-only renames stage
/// through a temp name (same ordering as the batch planner).
fn ordered_move_actions(
    moves: Vec<(PathBuf, PathBuf)>,
    probe: &dyn Fn(&Path) -> Existence,
) -> Vec<RecoveryAction> {
    let moves: Vec<(PathBuf, PathBuf)> =
        moves.into_iter().filter(|(from, to)| from != to).collect();
    let mut from_keys: HashSet<String> = HashSet::new();
    let mut to_keys: HashSet<String> = HashSet::new();
    let mut sound = true;
    for (from, to) in &moves {
        if !from_keys.insert(key_of(from, CaseMode::Insensitive))
            || !to_keys.insert(key_of(to, CaseMode::Insensitive))
        {
            sound = false;
        }
    }
    if !sound {
        // Duplicate endpoints: keep the caller's order; the
        // no-overwrite executor fails closed on the collision.
        return moves
            .into_iter()
            .map(|(from, to)| RecoveryAction::Move { from, to })
            .collect();
    }
    let rows: Vec<PlannedRename> = moves
        .iter()
        .enumerate()
        .map(|(index, (from, to))| PlannedRename {
            index,
            from: from.clone(),
            requested_to: to.clone(),
            final_to: Some(to.clone()),
            issue: None,
            suffixed: false,
            skipped: false,
        })
        .collect();
    let existing: HashSet<String> = from_keys.union(&to_keys).cloned().collect();
    order_steps_probed(&rows, &existing, CaseMode::Insensitive, Some(probe))
        .into_iter()
        .map(|step| RecoveryAction::Move {
            from: step.from,
            to: step.to,
        })
        .collect()
}

/// Build the action list for one transaction in one direction.
/// Rename-like moves are ordered/staged jointly (chains,
/// cycles, case-only) and spliced at the position of the first
/// move; other actions keep their relative order. Interleaved
/// non-rename actions that touch rename endpoints were already
/// classified ambiguous, so the splice cannot reorder a
/// dependent pair.
fn transaction_actions(
    txn: &JournalTransaction,
    verdicts: &[Option<StepVerdict>],
    undo: bool,
    probe: &dyn Fn(&Path) -> Existence,
) -> Vec<RecoveryAction> {
    enum Slot {
        Move,
        Action(RecoveryAction),
    }
    let mut slots: Vec<Slot> = Vec::new();
    let mut moves: Vec<(PathBuf, PathBuf)> = Vec::new();
    let indices: Vec<usize> = if undo {
        (0..txn.steps.len()).rev().collect()
    } else {
        (0..txn.steps.len()).collect()
    };
    for index in indices {
        let step = &txn.steps[index];
        let Some(verdict) = &verdicts[index] else {
            continue;
        };
        let actions = match (undo, verdict) {
            (true, StepVerdict::Applied) => inverse_actions(&step.kind),
            (false, StepVerdict::NotApplied) => forward_actions(&step.kind),
            (_, StepVerdict::Ambiguous(reason)) => vec![RecoveryAction::Manual {
                reason: format!("step {index}: {reason}"),
            }],
            _ => Vec::new(),
        };
        for action in actions {
            match action {
                RecoveryAction::Move { from, to } => {
                    slots.push(Slot::Move);
                    moves.push((from, to));
                }
                other => slots.push(Slot::Action(other)),
            }
        }
    }
    let ordered = ordered_move_actions(moves, probe);
    let mut out: Vec<RecoveryAction> = Vec::new();
    let mut spliced = false;
    for slot in slots {
        match slot {
            Slot::Move => {
                if !spliced {
                    out.extend(ordered.iter().cloned());
                    spliced = true;
                }
            }
            Slot::Action(action) => out.push(action),
        }
    }
    out
}

/// One concrete filesystem action in a recovery/undo/redo plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryAction {
    /// No-overwrite rename/move.
    Move { from: PathBuf, to: PathBuf },
    /// Remove a created copy/file by moving it to the trash
    /// folder supplied at execution (never a hard delete).
    RemoveToTrash { path: PathBuf },
    /// Remove a created folder only if it is still empty.
    RemoveDirIfEmpty { path: PathBuf },
    /// Create a folder (redo of create-dir).
    CreateDir { path: PathBuf },
    /// Re-copy a file (redo of copy). Directories are manual:
    /// a tree copy is an operation, not a recovery step.
    CopyFile { from: PathBuf, to: PathBuf },
    /// A human must decide; execution records and skips it.
    Manual { reason: String },
}

impl RecoveryAction {
    pub fn describe(&self) -> String {
        match self {
            RecoveryAction::Move { from, to } => {
                format!("Move {} -> {}", from.display(), to.display())
            }
            RecoveryAction::RemoveToTrash { path } => {
                format!("Move {} to trash", path.display())
            }
            RecoveryAction::RemoveDirIfEmpty { path } => {
                format!("Remove empty folder {}", path.display())
            }
            RecoveryAction::CreateDir { path } => format!("Create folder {}", path.display()),
            RecoveryAction::CopyFile { from, to } => {
                format!("Copy {} -> {}", from.display(), to.display())
            }
            RecoveryAction::Manual { reason } => format!("Manual review: {reason}"),
        }
    }
    pub fn is_manual(&self) -> bool {
        matches!(self, RecoveryAction::Manual { .. })
    }
}

/// Inverse action(s) for an applied step (undo / rollback).
fn inverse_actions(kind: &JournalStepKind) -> Vec<RecoveryAction> {
    match kind {
        JournalStepKind::Rename { from, to } | JournalStepKind::Move { from, to } => {
            vec![RecoveryAction::Move {
                from: to.clone(),
                to: from.clone(),
            }]
        }
        JournalStepKind::Trash { original, trashed } => vec![RecoveryAction::Move {
            from: trashed.clone(),
            to: original.clone(),
        }],
        JournalStepKind::Copy { to, .. } | JournalStepKind::CreateFile { path: to } => {
            vec![RecoveryAction::RemoveToTrash { path: to.clone() }]
        }
        JournalStepKind::CreateDir { path } => {
            vec![RecoveryAction::RemoveDirIfEmpty { path: path.clone() }]
        }
    }
}

/// Forward action(s) for a not-applied step (redo / roll-forward).
fn forward_actions(kind: &JournalStepKind) -> Vec<RecoveryAction> {
    match kind {
        JournalStepKind::Rename { from, to } | JournalStepKind::Move { from, to } => {
            vec![RecoveryAction::Move {
                from: from.clone(),
                to: to.clone(),
            }]
        }
        JournalStepKind::Trash { original, trashed } => vec![RecoveryAction::Move {
            from: original.clone(),
            to: trashed.clone(),
        }],
        JournalStepKind::Copy { from, to } => vec![RecoveryAction::CopyFile {
            from: from.clone(),
            to: to.clone(),
        }],
        JournalStepKind::CreateDir { path } => {
            vec![RecoveryAction::CreateDir { path: path.clone() }]
        }
        JournalStepKind::CreateFile { path } => vec![RecoveryAction::Manual {
            reason: format!(
                "recreating file {} needs its original contents, which the journal does not store",
                path.display()
            ),
        }],
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryDirection {
    /// Undo whatever part of the interrupted batch applied.
    Rollback,
    /// Finish the interrupted batch.
    RollForward,
}

/// A recovery plan for every transaction that needs a check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryPlan {
    pub assessments: Vec<StepAssessment>,
    pub actions: Vec<RecoveryAction>,
    pub direction: RecoveryDirection,
}

impl RecoveryPlan {
    pub fn manual_count(&self) -> usize {
        self.actions.iter().filter(|a| a.is_manual()).count()
    }
    pub fn is_clean(&self) -> bool {
        self.actions.is_empty()
    }
}

/// Plan recovery for all `Planned`/`InProgress`/
/// `PartiallyApplied` transactions. Rollback acts on applied
/// steps in reverse order (newest transaction first, steps
/// reversed within it); roll-forward acts on not-applied steps
/// in original order. Ambiguous steps become manual actions in
/// either direction, and steps whose recorded state is
/// `Skipped` are left alone.
pub fn plan_recovery(
    journal: &Journal,
    direction: RecoveryDirection,
    probe: &dyn Fn(&Path) -> Existence,
) -> RecoveryPlan {
    let mut assessments = Vec::new();
    let txns: Vec<&JournalTransaction> = journal
        .transactions
        .iter()
        .filter(|t| t.state.needs_recovery_check())
        .collect();
    let mut per_txn: Vec<(&JournalTransaction, Vec<Option<StepVerdict>>)> = Vec::new();
    for txn in &txns {
        let verdicts = assess_transaction(txn, probe);
        for (index, verdict) in verdicts.iter().enumerate() {
            if let Some(verdict) = verdict {
                assessments.push(StepAssessment {
                    transaction_id: txn.id,
                    step_index: index,
                    verdict: verdict.clone(),
                });
            }
        }
        per_txn.push((txn, verdicts));
    }
    let mut actions = Vec::new();
    match direction {
        RecoveryDirection::Rollback => {
            for (txn, verdicts) in per_txn.iter().rev() {
                actions.extend(transaction_actions(txn, verdicts, true, probe));
            }
        }
        RecoveryDirection::RollForward => {
            for (txn, verdicts) in &per_txn {
                actions.extend(transaction_actions(txn, verdicts, false, probe));
            }
        }
    }
    RecoveryPlan {
        assessments,
        actions,
        direction,
    }
}

/// Undo/redo plan for one transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoPlan {
    pub transaction_id: u64,
    pub description: String,
    pub actions: Vec<RecoveryAction>,
    /// Steps the filesystem says are not in the expected state;
    /// their actions are manual instead of guessed.
    pub assessments: Vec<StepAssessment>,
}

impl UndoPlan {
    pub fn manual_count(&self) -> usize {
        self.actions.iter().filter(|a| a.is_manual()).count()
    }
}

/// Plan undo of the most recent undoable transaction. Steps are
/// probed: an applied step gets its inverse, a not-applied step
/// needs nothing (already undone by hand or never ran), an
/// ambiguous step is manual. Returns `None` when nothing is
/// undoable.
pub fn plan_undo(journal: &Journal, probe: &dyn Fn(&Path) -> Existence) -> Option<UndoPlan> {
    let txn = journal.next_undoable()?;
    let verdicts = assess_transaction(txn, probe);
    let assessments = verdicts
        .iter()
        .enumerate()
        .rev()
        .filter_map(|(index, verdict)| {
            verdict.clone().map(|verdict| StepAssessment {
                transaction_id: txn.id,
                step_index: index,
                verdict,
            })
        })
        .collect();
    Some(UndoPlan {
        transaction_id: txn.id,
        description: txn.describe(),
        actions: transaction_actions(txn, &verdicts, true, probe),
        assessments,
    })
}

/// Plan redo of the most recent undone transaction (see
/// [`Journal::next_redoable`] for the linear-history rule).
pub fn plan_redo(journal: &Journal, probe: &dyn Fn(&Path) -> Existence) -> Option<UndoPlan> {
    let txn = journal.next_redoable()?;
    let verdicts = assess_transaction(txn, probe);
    let assessments = verdicts
        .iter()
        .enumerate()
        .filter_map(|(index, verdict)| {
            verdict.clone().map(|verdict| StepAssessment {
                transaction_id: txn.id,
                step_index: index,
                verdict,
            })
        })
        .collect();
    Some(UndoPlan {
        transaction_id: txn.id,
        description: txn.describe(),
        actions: transaction_actions(txn, &verdicts, false, probe),
        assessments,
    })
}

/// Outcome of executing recovery/undo/redo actions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    pub done: Vec<String>,
    /// Actions already in the goal state (idempotent re-run).
    pub already_done: Vec<String>,
    pub manual: Vec<String>,
    pub failures: Vec<(String, String)>,
}

impl RecoveryReport {
    pub fn succeeded(&self) -> bool {
        self.failures.is_empty() && self.manual.is_empty()
    }
}

/// Execute actions in order. Every action is idempotent: if the
/// filesystem already matches the goal, it counts as
/// `already_done` instead of failing, so recovery can be
/// re-run after another crash. `trash_dir` is required only for
/// `RemoveToTrash`; without it those actions fail loudly rather
/// than hard-deleting.
pub fn execute_recovery_actions(
    actions: &[RecoveryAction],
    trash_dir: Option<&Path>,
) -> RecoveryReport {
    execute_recovery_actions_mode(actions, trash_dir, false)
}

/// [`execute_recovery_actions`] routing `RemoveToTrash` to
/// each item's own volume trash (home trash on the home
/// volume) instead of one flat folder, so undo-of-copy items
/// land where the Trash browser can see and restore them.
/// An explicit `$CRABBY_TRASH_DIR` override still pins the
/// flat directory, matching [`crate::ops::move_to_trash`].
pub fn execute_recovery_actions_routed(actions: &[RecoveryAction]) -> RecoveryReport {
    execute_recovery_actions_mode(actions, None, true)
}

fn execute_recovery_actions_mode(
    actions: &[RecoveryAction],
    trash_dir: Option<&Path>,
    route_per_volume: bool,
) -> RecoveryReport {
    let mut trash_router = crate::trash_service::TrashRouter::per_volume();
    let mut report = RecoveryReport::default();
    for action in actions {
        let description = action.describe();
        let outcome: Result<bool, String> = (|| {
            // Ok(true) = performed, Ok(false) = already done.
            match action {
                RecoveryAction::Manual { reason } => {
                    report.manual.push(reason.clone());
                    Ok(false)
                }
                RecoveryAction::Move { from, to } => {
                    let from_state = probe_existence(from);
                    let to_state = probe_existence(to);
                    match (from_state, to_state) {
                        (Existence::Exists, Existence::Missing) => {
                            if let Some(parent) = to.parent() {
                                if !parent.as_os_str().is_empty() {
                                    std::fs::create_dir_all(parent)
                                        .map_err(|e| format!("create {}: {e}", parent.display()))?;
                                }
                            }
                            rename_no_overwrite(from, to)?;
                            // Journal undo of a trash move: the
                            // payload left its trash root, so
                            // remove its .trashinfo (only when
                            // it records this destination).
                            // Redo moves it back in: recreate
                            // the info so the Trash browser
                            // lists it again. Best-effort; the
                            // move itself already succeeded.
                            let _ =
                                crate::trash::Trash::remove_info_for_payload_if_original(from, to);
                            if crate::trash::Trash::payload_in_trash_root(to) {
                                let _ = crate::trash::Trash::ensure_info_for_payload(to, from);
                            }
                            Ok(true)
                        }
                        (Existence::Missing, Existence::Exists) => Ok(false),
                        (Existence::Exists, Existence::Exists) => Err(format!(
                            "both {} and {} exist",
                            from.display(),
                            to.display()
                        )),
                        (Existence::Missing, Existence::Missing) => Err(format!(
                            "neither {} nor {} exists",
                            from.display(),
                            to.display()
                        )),
                        _ => Err("cannot probe paths".into()),
                    }
                }
                RecoveryAction::RemoveToTrash { path } => {
                    if probe_existence(path) == Existence::Missing {
                        return Ok(false);
                    }
                    if route_per_volume && crate::ops::trash_override_dir().is_none() {
                        trash_router
                            .route(path)
                            .trash(path)
                            .map_err(|e| format!("trash {}: {e}", path.display()))?;
                        return Ok(true);
                    }
                    // Flat-folder path: an explicit folder, or
                    // the $CRABBY_TRASH_DIR override in routed
                    // mode. No folder at all still refuses —
                    // never a hard delete.
                    let trash_owned: PathBuf = match trash_dir {
                        Some(dir) => dir.to_path_buf(),
                        None if route_per_volume => {
                            crate::ops::trash_override_dir().ok_or_else(|| {
                                "no trash folder supplied; refusing to hard-delete".to_string()
                            })?
                        }
                        None => {
                            return Err(
                                "no trash folder supplied; refusing to hard-delete".to_string()
                            );
                        }
                    };
                    let trash = trash_owned.as_path();
                    std::fs::create_dir_all(trash)
                        .map_err(|e| format!("create trash {}: {e}", trash.display()))?;
                    let name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "recovered".to_string());
                    // First free name in trash, bounded.
                    let mut placed = None;
                    for n in 0..MAX_SUFFIX_ATTEMPTS {
                        let candidate = if n == 0 {
                            trash.join(&name)
                        } else {
                            trash.join(suffixed_name(&name, n + 1))
                        };
                        if probe_existence(&candidate) == Existence::Missing {
                            placed = Some(candidate);
                            break;
                        }
                    }
                    let dest = placed.ok_or("trash name space exhausted")?;
                    rename_no_overwrite(path, &dest)?;
                    Ok(true)
                }
                RecoveryAction::RemoveDirIfEmpty { path } => match probe_existence(path) {
                    Existence::Missing => Ok(false),
                    Existence::Exists => {
                        std::fs::remove_dir(path)
                            .map_err(|e| format!("remove folder {}: {e}", path.display()))?;
                        Ok(true)
                    }
                    Existence::Unknown => Err("cannot probe folder".into()),
                },
                RecoveryAction::CreateDir { path } => {
                    if path.is_dir() {
                        Ok(false)
                    } else if probe_existence(path) == Existence::Exists {
                        Err(format!("{} exists and is not a folder", path.display()))
                    } else {
                        std::fs::create_dir_all(path)
                            .map_err(|e| format!("create folder {}: {e}", path.display()))?;
                        Ok(true)
                    }
                }
                RecoveryAction::CopyFile { from, to } => {
                    if probe_existence(to) == Existence::Exists {
                        return Ok(false);
                    }
                    let meta = std::fs::metadata(from)
                        .map_err(|e| format!("stat {}: {e}", from.display()))?;
                    if !meta.is_file() {
                        return Err(format!(
                            "{} is not a regular file; tree copy is manual",
                            from.display()
                        ));
                    }
                    if let Some(parent) = to.parent() {
                        if !parent.as_os_str().is_empty() {
                            std::fs::create_dir_all(parent)
                                .map_err(|e| format!("create {}: {e}", parent.display()))?;
                        }
                    }
                    // create_new via OpenOptions so a racing
                    // creator is never overwritten.
                    let mut src = std::fs::File::open(from)
                        .map_err(|e| format!("open {}: {e}", from.display()))?;
                    let mut dst = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(to)
                        .map_err(|e| format!("create {}: {e}", to.display()))?;
                    std::io::copy(&mut src, &mut dst)
                        .map_err(|e| format!("copy to {}: {e}", to.display()))?;
                    Ok(true)
                }
            }
        })();
        match outcome {
            Ok(true) => report.done.push(description),
            Ok(false) => {
                if !action.is_manual() {
                    report.already_done.push(description);
                }
            }
            Err(reason) => report.failures.push((description, reason)),
        }
    }
    report
}

/// Execute an undo plan and, when it fully succeeds, mark the
/// transaction `Undone` in the journal. Partial/manual outcomes
/// leave the state untouched so the plan can be retried.
pub fn execute_undo(
    journal: &mut Journal,
    plan: &UndoPlan,
    trash_dir: Option<&Path>,
) -> Result<RecoveryReport, JournalError> {
    let report = execute_recovery_actions(&plan.actions, trash_dir);
    if report.succeeded() {
        journal.transition(plan.transaction_id, TransactionState::Undone)?;
    }
    Ok(report)
}

/// [`execute_undo`] with per-volume trash routing for
/// undo-of-copy removals. This is the app path.
pub fn execute_undo_routed(
    journal: &mut Journal,
    plan: &UndoPlan,
) -> Result<RecoveryReport, JournalError> {
    let report = execute_recovery_actions_routed(&plan.actions);
    if report.succeeded() {
        journal.transition(plan.transaction_id, TransactionState::Undone)?;
    }
    Ok(report)
}

/// [`execute_redo`] with per-volume trash routing. App path.
pub fn execute_redo_routed(
    journal: &mut Journal,
    plan: &UndoPlan,
) -> Result<RecoveryReport, JournalError> {
    let report = execute_recovery_actions_routed(&plan.actions);
    if report.succeeded() {
        journal.transition(plan.transaction_id, TransactionState::Redone)?;
    }
    Ok(report)
}

/// Execute a redo plan and, when it fully succeeds, mark the
/// transaction `Redone`.
pub fn execute_redo(
    journal: &mut Journal,
    plan: &UndoPlan,
    trash_dir: Option<&Path>,
) -> Result<RecoveryReport, JournalError> {
    let report = execute_recovery_actions(&plan.actions, trash_dir);
    if report.succeeded() {
        journal.transition(plan.transaction_id, TransactionState::Redone)?;
    }
    Ok(report)
}

/// Counts-only health summary of a journal, for status surfaces
/// (GUI header, agent read) that must not disclose recorded
/// paths. `needs_recovery` counts transactions a crash may have
/// interrupted; `undoable`/`redoable` say whether the linear
/// undo/redo planners have a target.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JournalSummary {
    pub transactions: usize,
    pub steps: usize,
    pub planned: usize,
    pub in_progress: usize,
    pub committed: usize,
    pub partially_applied: usize,
    pub undone: usize,
    pub redone: usize,
    pub aborted: usize,
    pub needs_recovery: usize,
    pub failed_steps: usize,
    pub undoable: bool,
    pub redoable: bool,
    /// Newest transaction id, 0 when empty.
    pub latest_id: u64,
}

impl Journal {
    pub fn summary(&self) -> JournalSummary {
        let mut out = JournalSummary {
            transactions: self.transactions.len(),
            undoable: self.next_undoable().is_some(),
            redoable: self.next_redoable().is_some(),
            latest_id: self.transactions.iter().map(|t| t.id).max().unwrap_or(0),
            ..Default::default()
        };
        for txn in &self.transactions {
            out.steps += txn.steps.len();
            out.failed_steps += txn
                .steps
                .iter()
                .filter(|s| s.state == StepState::Failed)
                .count();
            if txn.state.needs_recovery_check() {
                out.needs_recovery += 1;
            }
            match txn.state {
                TransactionState::Planned => out.planned += 1,
                TransactionState::InProgress => out.in_progress += 1,
                TransactionState::Committed => out.committed += 1,
                TransactionState::PartiallyApplied => out.partially_applied += 1,
                TransactionState::Undone => out.undone += 1,
                TransactionState::Redone => out.redone += 1,
                TransactionState::Aborted => out.aborted += 1,
            }
        }
        out
    }
}

/// Plan and execute recovery for every interrupted transaction,
/// settling states only on full success: a clean rollback marks
/// each recovered transaction `Aborted`, a clean roll-forward
/// marks it `Committed` (via `InProgress` when it was only
/// `Planned`). Manual/failure outcomes leave every state
/// untouched so recovery can be re-run after a human resolves
/// the ambiguous steps; the executors are idempotent, so the
/// re-run only does the remaining work.
pub fn execute_recovery(
    journal: &mut Journal,
    direction: RecoveryDirection,
    trash_dir: Option<&Path>,
) -> Result<(RecoveryPlan, RecoveryReport), JournalError> {
    execute_recovery_mode(journal, direction, trash_dir, false)
}

/// [`execute_recovery`] with per-volume trash routing. App path.
pub fn execute_recovery_routed(
    journal: &mut Journal,
    direction: RecoveryDirection,
) -> Result<(RecoveryPlan, RecoveryReport), JournalError> {
    execute_recovery_mode(journal, direction, None, true)
}

fn execute_recovery_mode(
    journal: &mut Journal,
    direction: RecoveryDirection,
    trash_dir: Option<&Path>,
    route_per_volume: bool,
) -> Result<(RecoveryPlan, RecoveryReport), JournalError> {
    let plan = plan_recovery(journal, direction, &probe_existence);
    let report = execute_recovery_actions_mode(&plan.actions, trash_dir, route_per_volume);
    if report.succeeded() {
        let ids: Vec<u64> = journal
            .transactions
            .iter()
            .filter(|t| t.state.needs_recovery_check())
            .map(|t| t.id)
            .collect();
        for id in ids {
            match direction {
                RecoveryDirection::Rollback => {
                    journal.transition(id, TransactionState::Aborted)?;
                }
                RecoveryDirection::RollForward => {
                    if journal.get(id).map(|t| t.state) == Some(TransactionState::Planned) {
                        journal.transition(id, TransactionState::InProgress)?;
                    }
                    journal.transition(id, TransactionState::Committed)?;
                }
            }
        }
    }
    Ok((plan, report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::testutil::TempDir;

    fn req(from: &str, to: &str) -> RenameRequest {
        RenameRequest::new(PathBuf::from(from), PathBuf::from(to))
    }
    fn paths(list: &[&str]) -> Vec<PathBuf> {
        list.iter().map(PathBuf::from).collect()
    }
    fn plan(
        requests: &[RenameRequest],
        existing: &[&str],
        collision: CollisionPolicy,
    ) -> BatchRenamePlan {
        plan_batch_renames(
            requests,
            &paths(existing),
            BatchRenameOptions {
                case_mode: CaseMode::Insensitive,
                collision,
            },
        )
        .unwrap()
    }

    // --- planner: ordering, chains, cycles ---------------------------

    #[test]
    fn chain_orders_tail_first() {
        let requests = vec![req("/d/a.txt", "/d/b.txt"), req("/d/b.txt", "/d/c.txt")];
        let p = plan(&requests, &["/d/a.txt", "/d/b.txt"], CollisionPolicy::Fail);
        assert!(p.can_execute());
        assert_eq!(p.steps.len(), 2);
        assert_eq!(p.steps[0].from, PathBuf::from("/d/b.txt"));
        assert_eq!(p.steps[1].from, PathBuf::from("/d/a.txt"));
        assert_eq!(p.summary.staged, 0);
    }

    #[test]
    fn swap_stages_through_temp() {
        let requests = vec![req("/d/a.txt", "/d/b.txt"), req("/d/b.txt", "/d/a.txt")];
        let p = plan(&requests, &["/d/a.txt", "/d/b.txt"], CollisionPolicy::Fail);
        assert!(p.can_execute());
        assert_eq!(p.summary.staged, 1);
        assert_eq!(p.steps.len(), 3);
        assert_eq!(p.steps[0].kind, StepKind::StageToTemp);
        assert!(p.steps.iter().any(|s| s.kind == StepKind::FromTemp));
    }

    #[test]
    fn three_cycle_stages_once() {
        let requests = vec![
            req("/d/a", "/d/b"),
            req("/d/b", "/d/c"),
            req("/d/c", "/d/a"),
        ];
        let p = plan(&requests, &["/d/a", "/d/b", "/d/c"], CollisionPolicy::Fail);
        assert!(p.can_execute());
        assert_eq!(p.summary.staged, 1);
        assert_eq!(p.steps.len(), 4);
    }

    #[test]
    fn case_only_rename_stages() {
        let requests = vec![req("/d/Report.txt", "/d/report.txt")];
        let p = plan(&requests, &["/d/Report.txt"], CollisionPolicy::Fail);
        assert!(p.can_execute(), "{:?}", p.rows);
        assert_eq!(p.summary.staged, 1);
    }

    #[test]
    fn case_sensitive_mode_allows_case_siblings() {
        let requests = vec![req("/d/a.txt", "/d/A.txt")];
        let p = plan_batch_renames(
            &requests,
            &paths(&["/d/a.txt"]),
            BatchRenameOptions {
                case_mode: CaseMode::Sensitive,
                collision: CollisionPolicy::Fail,
            },
        )
        .unwrap();
        assert!(p.can_execute());
        assert_eq!(p.summary.staged, 0);
    }

    #[test]
    fn temp_name_avoids_existing() {
        // Occupy the first temp candidates; planner must skip them.
        let pid = std::process::id();
        let taken1 = format!("/d/.crabby-rename-stage-{pid}-1");
        let taken2 = format!("/d/.crabby-rename-stage-{pid}-2");
        let requests = vec![req("/d/a", "/d/b"), req("/d/b", "/d/a")];
        let existing = vec![
            PathBuf::from("/d/a"),
            PathBuf::from("/d/b"),
            PathBuf::from(&taken1),
            PathBuf::from(&taken2),
        ];
        let p = plan_batch_renames(&requests, &existing, BatchRenameOptions::default()).unwrap();
        let stage = p
            .steps
            .iter()
            .find(|s| s.kind == StepKind::StageToTemp)
            .unwrap();
        assert_ne!(stage.to, PathBuf::from(taken1));
        assert_ne!(stage.to, PathBuf::from(taken2));
    }

    // --- planner: collisions and policies ----------------------------

    #[test]
    fn existing_target_blocks_under_fail() {
        let requests = vec![req("/d/a.txt", "/d/b.txt")];
        let p = plan(&requests, &["/d/a.txt", "/d/b.txt"], CollisionPolicy::Fail);
        assert!(!p.can_execute());
        assert_eq!(p.rows[0].issue, Some(RenameIssue::TargetExists));
        assert!(p.steps.is_empty());
        assert_eq!(p.summary.blocked, 1);
    }

    #[test]
    fn existing_target_skipped_under_skip() {
        let requests = vec![req("/d/a.txt", "/d/b.txt"), req("/d/c.txt", "/d/d.txt")];
        let p = plan(
            &requests,
            &["/d/a.txt", "/d/b.txt", "/d/c.txt"],
            CollisionPolicy::Skip,
        );
        assert!(p.can_execute());
        assert_eq!(p.summary.skipped, 1);
        assert_eq!(p.summary.ready, 1);
        assert_eq!(p.executing_pairs().len(), 1);
    }

    #[test]
    fn auto_suffix_numbers_past_existing_and_batch() {
        let requests = vec![
            req("/d/a.txt", "/d/report.txt"),
            req("/d/b.txt", "/d/report.txt"),
        ];
        let p = plan(
            &requests,
            &["/d/a.txt", "/d/b.txt", "/d/report.txt", "/d/report (2).txt"],
            CollisionPolicy::AutoSuffix,
        );
        assert!(p.can_execute(), "{:?}", p.rows);
        assert_eq!(p.rows[0].final_to, Some(PathBuf::from("/d/report (3).txt")));
        assert_eq!(p.rows[1].final_to, Some(PathBuf::from("/d/report (4).txt")));
        assert_eq!(p.summary.suffixed, 2);
    }

    #[test]
    fn auto_suffix_hidden_and_multidot_names() {
        assert_eq!(suffixed_name(".gitignore", 2), ".gitignore (2)");
        assert_eq!(suffixed_name("archive.tar.gz", 2), "archive.tar (2).gz");
        assert_eq!(suffixed_name("noext", 3), "noext (3)");
        assert_eq!(suffixed_name("trailing.", 2), "trailing (2)");
    }

    #[test]
    fn auto_suffix_truncates_long_stem_on_char_boundary() {
        let long = format!("{}.txt", "é".repeat(200)); // 400 bytes + ext
        let out = suffixed_name(&long, 2);
        assert!(out.len() <= 255, "{}", out.len());
        assert!(out.ends_with(" (2).txt"));
        assert!(validate_new_name(&out).is_ok());
    }

    #[test]
    fn skip_cascade_rejudges_chain_into_stuck_row() {
        // b -> c is stuck (c exists, not moving), so b stays;
        // a -> b must then also skip instead of overwriting b.
        let requests = vec![req("/d/a.txt", "/d/b.txt"), req("/d/b.txt", "/d/c.txt")];
        let p = plan(
            &requests,
            &["/d/a.txt", "/d/b.txt", "/d/c.txt"],
            CollisionPolicy::Skip,
        );
        assert_eq!(p.summary.ready, 0);
        assert_eq!(p.summary.skipped, 2);
        assert!(!p.can_execute());
        // Same shape under AutoSuffix: b retargets, a lands on b.
        let p = plan(
            &requests,
            &["/d/a.txt", "/d/b.txt", "/d/c.txt"],
            CollisionPolicy::AutoSuffix,
        );
        assert!(p.can_execute(), "{:?}", p.rows);
        assert_eq!(p.rows[0].final_to, Some(PathBuf::from("/d/b.txt")));
        assert_eq!(p.rows[1].final_to, Some(PathBuf::from("/d/c (2).txt")));
    }

    #[test]
    fn duplicate_target_and_source_flagged() {
        let requests = vec![
            req("/d/a.txt", "/d/x.txt"),
            req("/d/b.txt", "/d/X.txt"), // case-insensitive dup target
            req("/d/a.txt", "/d/y.txt"), // dup source
        ];
        let p = plan(&requests, &["/d/a.txt", "/d/b.txt"], CollisionPolicy::Fail);
        // Both rows sharing a duplicated source are flagged, so
        // neither reads as ready in preview.
        assert_eq!(p.rows[0].issue, Some(RenameIssue::DuplicateSource));
        // Row 1's target only duplicated a blocked row's target,
        // so cascade re-judging leaves it eligible; the batch as
        // a whole still cannot execute.
        assert_eq!(p.rows[1].issue, None);
        assert_eq!(p.rows[2].issue, Some(RenameIssue::DuplicateSource));
        assert!(!p.can_execute());
        // Duplicate target among eligible rows flags the later row.
        let requests = vec![req("/d/a.txt", "/d/x.txt"), req("/d/b.txt", "/d/X.txt")];
        let p = plan(&requests, &["/d/a.txt", "/d/b.txt"], CollisionPolicy::Fail);
        assert_eq!(p.rows[0].issue, None);
        assert_eq!(p.rows[1].issue, Some(RenameIssue::DuplicateTarget));
        assert!(!p.can_execute());
    }

    #[test]
    fn unchanged_row_is_benign() {
        let requests = vec![req("/d/a.txt", "/d/a.txt"), req("/d/b.txt", "/d/c.txt")];
        let p = plan(&requests, &["/d/a.txt", "/d/b.txt"], CollisionPolicy::Fail);
        assert!(p.can_execute());
        assert_eq!(p.summary.unchanged, 1);
        assert_eq!(p.summary.ready, 1);
    }

    #[test]
    fn invalid_names_rejected() {
        for bad in ["CON.txt", "name.", "name ", "..", "a:b", "a*b", "COM1"] {
            let requests = vec![RenameRequest::in_place("/d/a.txt", bad)];
            let p = plan(&requests, &["/d/a.txt"], CollisionPolicy::AutoSuffix);
            assert!(
                matches!(
                    p.rows[0].issue,
                    Some(RenameIssue::InvalidName(_)) | Some(RenameIssue::BadTarget)
                ),
                "{bad:?} -> {:?}",
                p.rows[0].issue
            );
            assert!(!p.can_execute());
        }
    }

    #[test]
    fn into_own_descendant_rejected() {
        let requests = vec![req("/d/folder", "/d/folder/inner")];
        let p = plan(&requests, &["/d/folder"], CollisionPolicy::Fail);
        assert_eq!(p.rows[0].issue, Some(RenameIssue::IntoOwnDescendant));
    }

    #[test]
    fn nested_sources_both_flagged() {
        let requests = vec![
            req("/d/folder", "/d/renamed"),
            req("/d/folder/file.txt", "/d/folder/other.txt"),
            req("/d/solo.txt", "/d/solo2.txt"),
        ];
        let p = plan(
            &requests,
            &["/d/folder", "/d/folder/file.txt", "/d/solo.txt"],
            CollisionPolicy::Fail,
        );
        assert_eq!(p.rows[0].issue, Some(RenameIssue::NestedSource));
        assert_eq!(p.rows[1].issue, Some(RenameIssue::NestedSource));
        assert_eq!(p.rows[2].issue, None);
        assert!(!p.can_execute());
    }

    #[test]
    fn cross_folder_move_plans() {
        let requests = vec![req("/d/a.txt", "/e/a.txt")];
        let p = plan(&requests, &["/d/a.txt"], CollisionPolicy::Fail);
        assert!(p.can_execute());
        assert_eq!(p.steps[0].to, PathBuf::from("/e/a.txt"));
    }

    #[test]
    fn batch_size_bound_enforced() {
        let requests: Vec<RenameRequest> = (0..=MAX_BATCH_RENAMES)
            .map(|i| req(&format!("/d/{i}"), &format!("/d/x{i}")))
            .collect();
        let err = plan_batch_renames(&requests, &[], BatchRenameOptions::default()).unwrap_err();
        assert!(matches!(err, PlanError::TooManyRenames { .. }));
    }

    #[test]
    fn empty_batch_cannot_execute() {
        let p = plan(&[], &[], CollisionPolicy::Fail);
        assert!(!p.can_execute());
        assert!(p.steps.is_empty());
    }

    #[test]
    fn spec_requests_checked_sequence() {
        let spec = RenameSpec {
            pattern: "{name}_{n}".into(),
            start: u64::MAX - 1,
            step: 10,
            ..RenameSpec::default()
        };
        let err = requests_from_spec(&paths(&["/d/a.txt", "/d/b.txt"]), &spec).unwrap_err();
        assert_eq!(err, PlanError::SequenceOverflow { index: 1 });
        let ok_spec = RenameSpec {
            pattern: "{name}_{n:03}".into(),
            start: 5,
            step: 5,
            ..RenameSpec::default()
        };
        let requests = requests_from_spec(&paths(&["/d/a.txt", "/d/b.txt"]), &ok_spec).unwrap();
        assert_eq!(requests[0].to, PathBuf::from("/d/a_005"));
        assert_eq!(requests[1].to, PathBuf::from("/d/b_010"));
    }

    // --- executor -----------------------------------------------------

    #[test]
    fn execute_swap_on_disk() {
        let dir = TempDir::new("opjournal-swap");
        let a = dir.write("a.txt", b"aaa");
        let b = dir.write("b.txt", b"bbb");
        let requests = vec![
            RenameRequest::new(a.clone(), b.clone()),
            RenameRequest::new(b.clone(), a.clone()),
        ];
        let p = plan_batch_renames_fs(&requests, BatchRenameOptions::default()).unwrap();
        let report = execute_batch_rename_plan(&p);
        assert!(report.succeeded(), "{report:?}");
        assert_eq!(std::fs::read(&a).unwrap(), b"bbb");
        assert_eq!(std::fs::read(&b).unwrap(), b"aaa");
    }

    #[test]
    fn execute_chain_on_disk() {
        let dir = TempDir::new("opjournal-chain");
        let a = dir.write("a.txt", b"1");
        let b = dir.write("b.txt", b"2");
        let c = dir.path().join("c.txt");
        let requests = vec![
            RenameRequest::new(a.clone(), b.clone()),
            RenameRequest::new(b.clone(), c.clone()),
        ];
        let p = plan_batch_renames_fs(&requests, BatchRenameOptions::default()).unwrap();
        assert!(execute_batch_rename_plan(&p).succeeded());
        assert!(!a.exists());
        assert_eq!(std::fs::read(&b).unwrap(), b"1");
        assert_eq!(std::fs::read(&c).unwrap(), b"2");
    }

    #[test]
    fn execute_failure_rolls_back() {
        let dir = TempDir::new("opjournal-rollback");
        let a = dir.write("a.txt", b"1");
        let b = dir.write("b.txt", b"2");
        let requests = vec![
            RenameRequest::in_place(a.clone(), "a2.txt"),
            RenameRequest::in_place(b.clone(), "b2.txt"),
        ];
        let p = plan_batch_renames_fs(&requests, BatchRenameOptions::default()).unwrap();
        // Sabotage the second source after planning.
        std::fs::remove_file(&b).unwrap();
        let report = execute_batch_rename_plan(&p);
        assert!(!report.succeeded());
        assert_eq!(report.rolled_back, 1);
        assert!(report.rollback_failures.is_empty());
        assert_eq!(std::fs::read(&a).unwrap(), b"1");
        assert!(!dir.path().join("a2.txt").exists());
    }

    #[test]
    fn execute_blocked_plan_refuses() {
        let dir = TempDir::new("opjournal-blocked");
        let a = dir.write("a.txt", b"1");
        dir.write("b.txt", b"2");
        let requests = vec![RenameRequest::in_place(a.clone(), "b.txt")];
        let p = plan_batch_renames_fs(&requests, BatchRenameOptions::default()).unwrap();
        let report = execute_batch_rename_plan(&p);
        assert!(!report.succeeded());
        assert_eq!(std::fs::read(&a).unwrap(), b"1");
    }

    #[test]
    fn execute_never_overwrites_racing_file() {
        let dir = TempDir::new("opjournal-race");
        let a = dir.write("a.txt", b"mine");
        let requests = vec![RenameRequest::in_place(a.clone(), "b.txt")];
        let p = plan_batch_renames_fs(&requests, BatchRenameOptions::default()).unwrap();
        dir.write("b.txt", b"racer");
        let report = execute_batch_rename_plan(&p);
        assert!(!report.succeeded());
        assert_eq!(std::fs::read(dir.path().join("b.txt")).unwrap(), b"racer");
        assert_eq!(std::fs::read(&a).unwrap(), b"mine");
    }

    // --- journal codec -------------------------------------------------

    fn sample_journal() -> Journal {
        let mut journal = Journal::new();
        journal
            .record_committed_renames(
                "Rename 2 items",
                &[
                    (PathBuf::from("/d/a.txt"), PathBuf::from("/d/b.txt")),
                    (PathBuf::from("/d/c.txt"), PathBuf::from("/d/d.txt")),
                ],
                1_700_000_000,
            )
            .unwrap();
        let id = journal
            .begin(
                "mixed",
                vec![
                    JournalStep::done(JournalStepKind::Copy {
                        from: PathBuf::from("/d/x"),
                        to: PathBuf::from("/e/x"),
                    }),
                    JournalStep {
                        kind: JournalStepKind::Trash {
                            original: PathBuf::from("/d/y"),
                            trashed: PathBuf::from("/trash/y"),
                        },
                        state: StepState::Failed,
                        error: Some("permission denied".into()),
                    },
                    JournalStep::new(JournalStepKind::CreateDir {
                        path: PathBuf::from("/d/new folder"),
                    }),
                ],
                1_700_000_100,
            )
            .unwrap();
        journal
            .transition(id, TransactionState::InProgress)
            .unwrap();
        journal
            .transition(id, TransactionState::PartiallyApplied)
            .unwrap();
        journal
    }

    #[test]
    fn journal_codec_roundtrip() {
        let journal = sample_journal();
        let text = encode_journal(&journal).unwrap();
        let decoded = decode_journal(&text).unwrap();
        assert_eq!(decoded, journal);
    }

    #[cfg(unix)]
    #[test]
    fn journal_codec_non_utf8_path_roundtrip() {
        use std::os::unix::ffi::OsStringExt;
        let weird = PathBuf::from(std::ffi::OsString::from_vec(vec![
            b'/', b'd', b'/', 0xff, 0xfe, b'.', b't', b'x', b't',
        ]));
        let mut journal = Journal::new();
        journal
            .record_committed_renames("weird", &[(weird.clone(), PathBuf::from("/d/ok.txt"))], 1)
            .unwrap();
        let decoded = decode_journal(&encode_journal(&journal).unwrap()).unwrap();
        assert_eq!(decoded, journal);
    }

    #[test]
    fn journal_codec_rejects_corruption_strict() {
        let text = encode_journal(&sample_journal()).unwrap();
        let corrupted = text.replacen("TXN 1", "TXN 9", 1);
        assert!(decode_journal(&corrupted).is_err());
        let truncated = &text[..text.len() - 20];
        assert!(decode_journal(truncated).is_err());
        assert!(decode_journal("CRABBY-JOURNAL 99\n").is_err());
        assert!(decode_journal("").is_err());
        assert!(decode_journal("hello\n").is_err());
    }

    #[test]
    fn journal_codec_recover_torn_tail() {
        let journal = sample_journal();
        let text = encode_journal(&journal).unwrap();
        // Tear inside the last STEP line.
        let cut = text.rfind("STEP").unwrap() + 10;
        let (recovered, dropped) = decode_journal_recover(&text[..cut]).unwrap();
        assert!(dropped >= 1);
        // First transaction intact; second kept with fewer steps.
        assert_eq!(recovered.transactions.len(), 2);
        assert_eq!(recovered.transactions[0], journal.transactions[0]);
        assert!(recovered.transactions[1].steps.len() < 3);
    }

    #[test]
    fn journal_codec_recover_downgrades_committed() {
        let mut journal = Journal::new();
        journal
            .record_committed_renames("x", &[(PathBuf::from("/d/a"), PathBuf::from("/d/b"))], 1)
            .unwrap();
        let text = encode_journal(&journal).unwrap();
        let torn = format!("{text}GARBAGE LINE\n");
        let (recovered, dropped) = decode_journal_recover(&torn).unwrap();
        assert_eq!(dropped, 1);
        assert_eq!(
            recovered.transactions[0].state,
            TransactionState::PartiallyApplied
        );
    }

    #[test]
    fn journal_codec_bounds() {
        // Oversized input.
        let big = format!("CRABBY-JOURNAL 1\n{}", "x".repeat(MAX_JOURNAL_BYTES));
        assert!(decode_journal(&big).is_err());
        // Oversized line.
        let long_line = format!(
            "CRABBY-JOURNAL 1\n{}\n",
            "a".repeat(MAX_JOURNAL_LINE_BYTES + 1)
        );
        assert!(decode_journal(&long_line).is_err());
        // Duplicate ids with valid CRCs.
        let mut journal = Journal::new();
        journal
            .record_committed_renames("x", &[(PathBuf::from("/d/a"), PathBuf::from("/d/b"))], 1)
            .unwrap();
        let text = encode_journal(&journal).unwrap();
        let txn_line = text.lines().nth(1).unwrap().to_string();
        let dup = text.replace("END", &format!("{txn_line}\nEND"));
        assert!(decode_journal(&dup).is_err());
        // NUL byte in a path.
        let nul = with_crc(&format!(
            "STEP 1 0 rename done {} {} -",
            hex_encode(b"/d/a\0b"),
            hex_encode(b"/d/c")
        ));
        let header = encode_journal(&journal).unwrap();
        let with_nul = header.replace("END", &format!("{nul}\nEND"));
        assert!(decode_journal(&with_nul).is_err());
    }

    #[test]
    fn journal_state_machine() {
        let mut journal = Journal::new();
        let id = journal.begin("x", vec![], 1).unwrap();
        assert!(journal.transition(id, TransactionState::Committed).is_err());
        assert!(journal.transition(id, TransactionState::Undone).is_err());
        journal
            .transition(id, TransactionState::InProgress)
            .unwrap();
        journal.transition(id, TransactionState::Committed).unwrap();
        journal.transition(id, TransactionState::Undone).unwrap();
        journal.transition(id, TransactionState::Redone).unwrap();
        journal.transition(id, TransactionState::Undone).unwrap();
        assert!(journal.transition(999, TransactionState::Aborted).is_err());
    }

    #[test]
    fn journal_begin_bounds() {
        let mut journal = Journal::new();
        assert!(journal
            .begin(&"x".repeat(MAX_JOURNAL_LABEL_CHARS + 1), vec![], 1)
            .is_err());
        let many_steps: Vec<JournalStep> = (0..=MAX_JOURNAL_STEPS)
            .map(|i| {
                JournalStep::new(JournalStepKind::CreateDir {
                    path: PathBuf::from(format!("/d/{i}")),
                })
            })
            .collect();
        assert!(journal.begin("x", many_steps, 1).is_err());
        let long_path = PathBuf::from(format!("/{}", "a".repeat(MAX_JOURNAL_PATH_BYTES)));
        assert!(journal
            .begin(
                "x",
                vec![JournalStep::new(JournalStepKind::CreateDir {
                    path: long_path
                })],
                1
            )
            .is_err());
    }

    #[test]
    fn journal_prune_keeps_recovery_transactions() {
        let mut journal = Journal::new();
        for i in 0..5 {
            journal
                .record_committed_renames(
                    "x",
                    &[(
                        PathBuf::from(format!("/d/a{i}")),
                        PathBuf::from(format!("/d/b{i}")),
                    )],
                    i,
                )
                .unwrap();
        }
        let pending = journal.begin("pending", vec![], 99).unwrap();
        journal
            .transition(pending, TransactionState::InProgress)
            .unwrap();
        let dropped = journal.prune(2);
        assert_eq!(dropped, 4);
        assert_eq!(journal.transactions.len(), 2);
        assert!(journal.get(pending).is_some());
    }

    #[test]
    fn journal_store_roundtrip_and_missing() {
        let dir = TempDir::new("opjournal-store");
        let store = JournalStore::new(dir.path().join("sub/journal.txt"));
        let (empty, dropped) = store.load().unwrap();
        assert!(empty.transactions.is_empty());
        assert_eq!(dropped, 0);
        let journal = sample_journal();
        store.save(&journal).unwrap();
        let (loaded, dropped) = store.load().unwrap();
        assert_eq!(dropped, 0);
        assert_eq!(loaded, journal);
        // No temp litter left behind.
        let leftovers: Vec<_> = std::fs::read_dir(dir.path().join("sub"))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
    }

    // --- recovery / undo / redo ---------------------------------------

    fn probe_from(existing: &[&str]) -> impl Fn(&Path) -> Existence {
        let set: HashSet<PathBuf> = existing.iter().map(PathBuf::from).collect();
        move |p: &Path| {
            if set.contains(p) {
                Existence::Exists
            } else {
                Existence::Missing
            }
        }
    }

    #[test]
    fn assess_step_all_combinations() {
        let kind = JournalStepKind::Rename {
            from: PathBuf::from("/d/a"),
            to: PathBuf::from("/d/b"),
        };
        assert_eq!(
            assess_step(&kind, &probe_from(&["/d/b"])),
            StepVerdict::Applied
        );
        assert_eq!(
            assess_step(&kind, &probe_from(&["/d/a"])),
            StepVerdict::NotApplied
        );
        assert!(matches!(
            assess_step(&kind, &probe_from(&["/d/a", "/d/b"])),
            StepVerdict::Ambiguous(_)
        ));
        assert!(matches!(
            assess_step(&kind, &probe_from(&[])),
            StepVerdict::Ambiguous(_)
        ));
        assert!(matches!(
            assess_step(&kind, &|_| Existence::Unknown),
            StepVerdict::Ambiguous(_)
        ));
        let copy = JournalStepKind::Copy {
            from: PathBuf::from("/d/a"),
            to: PathBuf::from("/d/b"),
        };
        assert_eq!(
            assess_step(&copy, &probe_from(&["/d/a", "/d/b"])),
            StepVerdict::Applied
        );
        assert_eq!(
            assess_step(&copy, &probe_from(&["/d/a"])),
            StepVerdict::NotApplied
        );
    }

    #[test]
    fn recovery_rollback_after_simulated_crash() {
        let dir = TempDir::new("opjournal-crash");
        let a = dir.write("a.txt", b"1");
        let b = dir.write("b.txt", b"2");
        let a2 = dir.path().join("a2.txt");
        let b2 = dir.path().join("b2.txt");
        // Journal recorded intent; crash after first rename.
        let mut journal = Journal::new();
        let id = journal
            .begin(
                "Rename 2",
                vec![
                    JournalStep::new(JournalStepKind::Rename {
                        from: a.clone(),
                        to: a2.clone(),
                    }),
                    JournalStep::new(JournalStepKind::Rename {
                        from: b.clone(),
                        to: b2.clone(),
                    }),
                ],
                1,
            )
            .unwrap();
        journal
            .transition(id, TransactionState::InProgress)
            .unwrap();
        std::fs::rename(&a, &a2).unwrap();
        // Persist + reload, as after a restart.
        let store = JournalStore::new(dir.path().join("journal.txt"));
        store.save(&journal).unwrap();
        let (loaded, _) = store.load().unwrap();
        let plan = plan_recovery(&loaded, RecoveryDirection::Rollback, &probe_existence);
        assert_eq!(plan.manual_count(), 0);
        assert_eq!(plan.actions.len(), 1);
        let report = execute_recovery_actions(&plan.actions, None);
        assert!(report.succeeded(), "{report:?}");
        assert_eq!(std::fs::read(&a).unwrap(), b"1");
        assert_eq!(std::fs::read(&b).unwrap(), b"2");
        // Idempotent: planning again is clean, executing again is fine.
        let plan2 = plan_recovery(&loaded, RecoveryDirection::Rollback, &probe_existence);
        assert!(plan2.is_clean());
        let report2 = execute_recovery_actions(&plan.actions, None);
        assert_eq!(report2.already_done.len(), 1);
    }

    #[test]
    fn recovery_rollforward_finishes_batch() {
        let dir = TempDir::new("opjournal-forward");
        let a = dir.write("a.txt", b"1");
        let b = dir.write("b.txt", b"2");
        let a2 = dir.path().join("a2.txt");
        let b2 = dir.path().join("b2.txt");
        let mut journal = Journal::new();
        let id = journal
            .begin(
                "Rename 2",
                vec![
                    JournalStep::new(JournalStepKind::Rename {
                        from: a.clone(),
                        to: a2.clone(),
                    }),
                    JournalStep::new(JournalStepKind::Rename {
                        from: b.clone(),
                        to: b2.clone(),
                    }),
                ],
                1,
            )
            .unwrap();
        journal
            .transition(id, TransactionState::InProgress)
            .unwrap();
        std::fs::rename(&a, &a2).unwrap();
        let plan = plan_recovery(&journal, RecoveryDirection::RollForward, &probe_existence);
        assert_eq!(plan.actions.len(), 1);
        assert!(execute_recovery_actions(&plan.actions, None).succeeded());
        assert_eq!(std::fs::read(&a2).unwrap(), b"1");
        assert_eq!(std::fs::read(&b2).unwrap(), b"2");
    }

    #[test]
    fn recovery_ambiguous_is_manual_never_guessed() {
        let mut journal = Journal::new();
        let id = journal
            .begin(
                "x",
                vec![JournalStep::new(JournalStepKind::Rename {
                    from: PathBuf::from("/d/a"),
                    to: PathBuf::from("/d/b"),
                })],
                1,
            )
            .unwrap();
        journal
            .transition(id, TransactionState::InProgress)
            .unwrap();
        let plan = plan_recovery(
            &journal,
            RecoveryDirection::Rollback,
            &probe_from(&["/d/a", "/d/b"]),
        );
        assert_eq!(plan.manual_count(), 1);
        let report = execute_recovery_actions(&plan.actions, None);
        assert!(!report.succeeded());
        assert_eq!(report.manual.len(), 1);
    }

    #[test]
    fn undo_redo_batch_rename_roundtrip() {
        let dir = TempDir::new("opjournal-undo");
        let a = dir.write("a.txt", b"1");
        let b = dir.write("b.txt", b"2");
        let requests = vec![
            RenameRequest::in_place(a.clone(), "x.txt"),
            RenameRequest::in_place(b.clone(), "y.txt"),
        ];
        let p = plan_batch_renames_fs(&requests, BatchRenameOptions::default()).unwrap();
        assert!(execute_batch_rename_plan(&p).succeeded());
        let mut journal = Journal::new();
        journal
            .record_committed_renames("Rename 2", &p.executing_pairs(), 1)
            .unwrap();
        let undo = plan_undo(&journal, &probe_existence).unwrap();
        assert_eq!(undo.actions.len(), 2);
        let report = execute_undo(&mut journal, &undo, None).unwrap();
        assert!(report.succeeded(), "{report:?}");
        assert_eq!(std::fs::read(&a).unwrap(), b"1");
        assert_eq!(std::fs::read(&b).unwrap(), b"2");
        assert_eq!(journal.transactions[0].state, TransactionState::Undone);
        let redo = plan_redo(&journal, &probe_existence).unwrap();
        let report = execute_redo(&mut journal, &redo, None).unwrap();
        assert!(report.succeeded(), "{report:?}");
        assert_eq!(std::fs::read(dir.path().join("x.txt")).unwrap(), b"1");
        assert_eq!(journal.transactions[0].state, TransactionState::Redone);
    }

    #[test]
    fn chief1341_journal_trash_move_keeps_trashinfo_consistent() {
        let dir = TempDir::new("chief1341-journal-info");
        let trash = crate::trash::Trash::at(dir.path().join("Trash"));
        let file = dir.write("gone.txt", b"data");
        let item = trash.trash(&file).unwrap();
        // Journal undo of the trash move (payload -> original):
        // info removed, no orphan.
        let undo = [RecoveryAction::Move {
            from: item.trashed_path.clone(),
            to: file.clone(),
        }];
        let report = execute_recovery_actions(&undo, None);
        assert!(report.succeeded(), "{report:?}");
        assert_eq!(std::fs::read(&file).unwrap(), b"data");
        assert!(trash.list().unwrap().is_empty());
        assert!(!dir.path().join("Trash/info/gone.txt.trashinfo").exists());
        // Redo (original -> payload): info recreated, listed.
        let redo = [RecoveryAction::Move {
            from: file.clone(),
            to: item.trashed_path.clone(),
        }];
        let report = execute_recovery_actions(&redo, None);
        assert!(report.succeeded(), "{report:?}");
        let listed = trash.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].original_path, file);
        // A generic move out of an unrelated files/ folder must
        // not delete a stranger's .trashinfo: plant one whose
        // recorded origin differs from the move destination.
        let other = dir.write("elsewhere/files/keep.txt", b"x");
        std::fs::create_dir_all(dir.path().join("elsewhere/info")).unwrap();
        let info = dir.path().join("elsewhere/info/keep.txt.trashinfo");
        std::fs::write(
            &info,
            "[Trash Info]\nPath=/somewhere/else/keep.txt\nDeletionDate=2026-01-01T00:00:00\n",
        )
        .unwrap();
        let dest = dir.path().join("moved-keep.txt");
        let report = execute_recovery_actions(
            &[RecoveryAction::Move {
                from: other,
                to: dest.clone(),
            }],
            None,
        );
        assert!(report.succeeded(), "{report:?}");
        assert!(info.exists(), "stranger trashinfo must survive");
    }

    #[test]
    fn undo_copy_goes_to_trash_not_delete() {
        let dir = TempDir::new("opjournal-undo-copy");
        let src = dir.write("src.txt", b"data");
        let copy = dir.write("copy.txt", b"data");
        let trash = dir.mkdir("trash");
        let mut journal = Journal::new();
        let id = journal
            .begin(
                "copy",
                vec![JournalStep::done(JournalStepKind::Copy {
                    from: src.clone(),
                    to: copy.clone(),
                })],
                1,
            )
            .unwrap();
        journal
            .transition(id, TransactionState::InProgress)
            .unwrap();
        journal.transition(id, TransactionState::Committed).unwrap();
        let undo = plan_undo(&journal, &probe_existence).unwrap();
        // Without a trash folder it must refuse, not delete.
        let report = execute_recovery_actions(&undo.actions, None);
        assert!(!report.succeeded());
        assert!(copy.exists());
        let report = execute_undo(&mut journal, &undo, Some(&trash)).unwrap();
        assert!(report.succeeded(), "{report:?}");
        assert!(!copy.exists());
        assert_eq!(std::fs::read(trash.join("copy.txt")).unwrap(), b"data");
        assert!(src.exists());
    }

    #[test]
    fn undo_create_dir_only_when_empty() {
        let dir = TempDir::new("opjournal-undo-dir");
        let created = dir.mkdir("created");
        dir.write("created/keep.txt", b"x");
        let mut journal = Journal::new();
        let id = journal
            .begin(
                "mkdir",
                vec![JournalStep::done(JournalStepKind::CreateDir {
                    path: created.clone(),
                })],
                1,
            )
            .unwrap();
        journal
            .transition(id, TransactionState::InProgress)
            .unwrap();
        journal.transition(id, TransactionState::Committed).unwrap();
        let undo = plan_undo(&journal, &probe_existence).unwrap();
        let report = execute_undo(&mut journal, &undo, None).unwrap();
        assert!(!report.succeeded());
        assert!(created.join("keep.txt").exists());
        // State unchanged, retryable after emptying.
        assert_eq!(journal.transactions[0].state, TransactionState::Committed);
        std::fs::remove_file(created.join("keep.txt")).unwrap();
        let undo = plan_undo(&journal, &probe_existence).unwrap();
        assert!(execute_undo(&mut journal, &undo, None).unwrap().succeeded());
        assert!(!created.exists());
    }

    #[test]
    fn redo_blocked_by_newer_committed_work() {
        let mut journal = Journal::new();
        journal
            .record_committed_renames(
                "first",
                &[(PathBuf::from("/d/a"), PathBuf::from("/d/b"))],
                1,
            )
            .unwrap();
        let first = journal.transactions[0].id;
        journal.transition(first, TransactionState::Undone).unwrap();
        journal
            .record_committed_renames(
                "second",
                &[(PathBuf::from("/d/c"), PathBuf::from("/d/d"))],
                2,
            )
            .unwrap();
        assert!(plan_redo(&journal, &probe_from(&["/d/a", "/d/d"])).is_none());
        // Undo targets the newer transaction.
        let undo = plan_undo(&journal, &probe_from(&["/d/a", "/d/d"])).unwrap();
        assert_eq!(undo.description, "second");
    }

    #[test]
    fn undo_nothing_when_empty() {
        let journal = Journal::new();
        assert!(plan_undo(&journal, &probe_existence).is_none());
        assert!(plan_redo(&journal, &probe_existence).is_none());
        assert!(plan_recovery(&journal, RecoveryDirection::Rollback, &probe_existence).is_clean());
    }

    #[test]
    fn redo_create_file_is_manual() {
        let mut journal = Journal::new();
        let id = journal
            .begin(
                "create",
                vec![JournalStep::done(JournalStepKind::CreateFile {
                    path: PathBuf::from("/d/new.txt"),
                })],
                1,
            )
            .unwrap();
        journal
            .transition(id, TransactionState::InProgress)
            .unwrap();
        journal.transition(id, TransactionState::Committed).unwrap();
        journal.transition(id, TransactionState::Undone).unwrap();
        let redo = plan_redo(&journal, &probe_from(&[])).unwrap();
        assert_eq!(redo.manual_count(), 1);
    }

    #[test]
    fn step_error_text_capped() {
        let mut journal = Journal::new();
        let id = journal
            .begin(
                "x",
                vec![JournalStep::new(JournalStepKind::CreateDir {
                    path: PathBuf::from("/d/x"),
                })],
                1,
            )
            .unwrap();
        journal
            .set_step_state(id, 0, StepState::Failed, Some(&"e".repeat(5_000)))
            .unwrap();
        let stored = journal.get(id).unwrap().steps[0].error.clone().unwrap();
        assert_eq!(stored.chars().count(), MAX_JOURNAL_ERROR_CHARS);
        // And it survives the codec bound.
        assert!(decode_journal(&encode_journal(&journal).unwrap()).is_ok());
    }

    #[test]
    fn summary_counts_states_and_recovery() {
        let mut journal = Journal::new();
        journal
            .record_committed_renames("done", &[(PathBuf::from("/d/a"), PathBuf::from("/d/b"))], 1)
            .unwrap();
        let pending = journal
            .begin(
                "interrupted",
                vec![JournalStep::new(JournalStepKind::Move {
                    from: PathBuf::from("/d/c"),
                    to: PathBuf::from("/d/e"),
                })],
                2,
            )
            .unwrap();
        journal
            .transition(pending, TransactionState::InProgress)
            .unwrap();
        journal
            .set_step_state(pending, 0, StepState::Failed, Some("boom"))
            .unwrap();
        let summary = journal.summary();
        assert_eq!(summary.transactions, 2);
        assert_eq!(summary.steps, 2);
        assert_eq!(summary.committed, 1);
        assert_eq!(summary.in_progress, 1);
        assert_eq!(summary.needs_recovery, 1);
        assert_eq!(summary.failed_steps, 1);
        assert!(summary.undoable);
        assert!(!summary.redoable);
        assert_eq!(summary.latest_id, pending);
    }

    #[test]
    fn execute_recovery_rollback_settles_aborted() {
        let dir = TempDir::new("opjournal-exec-rollback");
        let from = dir.path().join("a.txt");
        let to = dir.path().join("b.txt");
        std::fs::write(&to, b"moved").unwrap();
        let mut journal = Journal::new();
        let id = journal
            .begin(
                "batch",
                vec![JournalStep::done(JournalStepKind::Rename {
                    from: from.clone(),
                    to: to.clone(),
                })],
                1,
            )
            .unwrap();
        journal
            .transition(id, TransactionState::InProgress)
            .unwrap();
        let (plan, report) =
            execute_recovery(&mut journal, RecoveryDirection::Rollback, None).unwrap();
        assert_eq!(plan.actions.len(), 1);
        assert!(report.succeeded(), "{report:?}");
        assert!(from.exists() && !to.exists());
        assert_eq!(journal.get(id).unwrap().state, TransactionState::Aborted);
        assert_eq!(journal.summary().needs_recovery, 0);
    }

    #[test]
    fn execute_recovery_rollforward_settles_committed() {
        let dir = TempDir::new("opjournal-exec-forward");
        let from = dir.path().join("a.txt");
        let to = dir.path().join("b.txt");
        std::fs::write(&from, b"waiting").unwrap();
        let mut journal = Journal::new();
        // Planned only: roll-forward must pass through InProgress.
        let id = journal
            .begin(
                "batch",
                vec![JournalStep::new(JournalStepKind::Rename {
                    from: from.clone(),
                    to: to.clone(),
                })],
                1,
            )
            .unwrap();
        let (_plan, report) =
            execute_recovery(&mut journal, RecoveryDirection::RollForward, None).unwrap();
        assert!(report.succeeded(), "{report:?}");
        assert!(!from.exists() && to.exists());
        assert_eq!(journal.get(id).unwrap().state, TransactionState::Committed);
    }

    #[test]
    fn execute_recovery_ambiguous_leaves_state() {
        let dir = TempDir::new("opjournal-exec-ambiguous");
        let from = dir.path().join("a.txt");
        let to = dir.path().join("b.txt");
        std::fs::write(&from, b"one").unwrap();
        std::fs::write(&to, b"two").unwrap();
        let mut journal = Journal::new();
        let id = journal
            .begin(
                "batch",
                vec![JournalStep::new(JournalStepKind::Rename {
                    from: from.clone(),
                    to: to.clone(),
                })],
                1,
            )
            .unwrap();
        journal
            .transition(id, TransactionState::InProgress)
            .unwrap();
        let (_plan, report) =
            execute_recovery(&mut journal, RecoveryDirection::Rollback, None).unwrap();
        assert_eq!(report.manual.len(), 1);
        assert!(from.exists() && to.exists(), "ambiguous never guessed");
        assert_eq!(
            journal.get(id).unwrap().state,
            TransactionState::InProgress,
            "state untouched for retry"
        );
    }
}

#[cfg(test)]
mod chief1741_tests {
    use super::*;
    use crate::entry::testutil::TempDir;

    fn req(from: &str, to: &str) -> RenameRequest {
        RenameRequest::new(PathBuf::from(from), PathBuf::from(to))
    }
    fn plan(requests: &[RenameRequest], existing: &[&str]) -> BatchRenamePlan {
        plan_batch_renames(
            requests,
            &existing.iter().map(PathBuf::from).collect::<Vec<_>>(),
            BatchRenameOptions::default(),
        )
        .unwrap()
    }

    #[test]
    fn chief1741_normalization_and_fold_collisions() {
        // NFC cafe+acute vs NFD e+combining acute: same name on
        // normalization-insensitive volumes (APFS).
        let nfc = "/d/caf\u{e9}.txt";
        let nfd = "/d/cafe\u{301}.txt";
        let p = plan(
            &[req("/d/a.txt", nfc), req("/d/b.txt", nfd)],
            &["/d/a.txt", "/d/b.txt"],
        );
        assert!(
            !p.can_execute(),
            "NFC/NFD duplicate targets planned ready: {p:?}"
        );
        assert_eq!(p.summary.blocked, 1);
        // Existing NFD blocks an NFC target.
        let p = plan(&[req("/d/a.txt", nfc)], &["/d/a.txt", nfd]);
        assert_eq!(p.rows[0].issue, Some(RenameIssue::TargetExists));
        // Canonical ordering: acute(230) before cedilla(202) is the
        // same name as cedilla before acute.
        let p = plan(
            &[
                req("/d/a.txt", "/d/e\u{301}\u{327}.txt"),
                req("/d/b.txt", "/d/e\u{327}\u{301}.txt"),
            ],
            &["/d/a.txt", "/d/b.txt"],
        );
        assert!(!p.can_execute(), "combining-order duplicate planned ready");
        // Hangul syllable vs jamo sequence.
        let p = plan(
            &[
                req("/d/a.txt", "/d/\u{ac00}.txt"),
                req("/d/b.txt", "/d/\u{1100}\u{1161}.txt"),
            ],
            &["/d/a.txt", "/d/b.txt"],
        );
        assert!(!p.can_execute(), "Hangul NFC/NFD duplicate planned ready");
        // Case folds lowercase misses: final sigma, micro sign, long s.
        for (a, b) in [
            ("/d/\u{3c2}.txt", "/d/\u{3c3}.txt"),
            ("/d/\u{b5}.txt", "/d/\u{3bc}.txt"),
            ("/d/\u{17f}.txt", "/d/s.txt"),
        ] {
            let p = plan(
                &[req("/d/x.txt", a), req("/d/y.txt", b)],
                &["/d/x.txt", "/d/y.txt"],
            );
            assert!(!p.can_execute(), "{a} vs {b} planned ready");
        }
        // Normalization-only rename stages like case-only.
        let p = plan(&[req(nfd, nfc)], &[nfd]);
        assert!(p.can_execute(), "{p:?}");
        assert_eq!(p.summary.staged, 1, "normalization-only rename must stage");
    }

    fn journal_rename_roundtrip(tag: &str, names: &[&str], targets: &[&str]) {
        let dir = TempDir::new(tag);
        let from: Vec<PathBuf> = names.iter().map(|n| dir.write(n, n.as_bytes())).collect();
        let requests: Vec<RenameRequest> = from
            .iter()
            .zip(targets)
            .map(|(f, t)| RenameRequest::in_place(f.clone(), t))
            .collect();
        let p = plan_batch_renames_fs(&requests, BatchRenameOptions::default()).unwrap();
        assert!(p.can_execute(), "{p:?}");
        assert!(execute_batch_rename_plan(&p).succeeded());
        let mut journal = Journal::new();
        journal
            .record_committed_renames("batch", &p.executing_pairs(), 1)
            .unwrap();
        let undo = plan_undo(&journal, &probe_existence).unwrap();
        assert_eq!(undo.manual_count(), 0, "undo manual: {:?}", undo.actions);
        let report = execute_undo(&mut journal, &undo, None).unwrap();
        assert!(report.succeeded(), "{report:?}");
        for (path, name) in from.iter().zip(names) {
            assert_eq!(std::fs::read(path).unwrap(), name.as_bytes(), "undo {name}");
        }
        let redo = plan_redo(&journal, &probe_existence).unwrap();
        assert_eq!(redo.manual_count(), 0, "redo manual: {:?}", redo.actions);
        let report = execute_redo(&mut journal, &redo, None).unwrap();
        assert!(report.succeeded(), "{report:?}");
        for (name, target) in names.iter().zip(targets) {
            assert_eq!(
                std::fs::read(dir.path().join(target)).unwrap(),
                name.as_bytes(),
                "redo {name}->{target}"
            );
        }
    }

    #[test]
    fn chief1741_undo_redo_swap_chain_cycle() {
        journal_rename_roundtrip("chief1741-swap", &["a.txt", "b.txt"], &["b.txt", "a.txt"]);
        journal_rename_roundtrip("chief1741-chain", &["a.txt", "b.txt"], &["b.txt", "c.txt"]);
        journal_rename_roundtrip(
            "chief1741-cycle3",
            &["a.txt", "b.txt", "c.txt"],
            &["b.txt", "c.txt", "a.txt"],
        );
        journal_rename_roundtrip("chief1741-caseonly", &["B.txt"], &["b.txt"]);
    }

    #[test]
    fn chief1741_recovery_chain_fully_applied_pending_steps() {
        // Crash after both chain steps, journal steps still Pending:
        // joint existence {b,c} uniquely means both applied.
        let dir = TempDir::new("chief1741-recchain");
        let b = dir.write("b.txt", b"a");
        let c = dir.write("c.txt", b"b");
        let a = dir.path().join("a.txt");
        let mut journal = Journal::new();
        let id = journal
            .begin(
                "chain",
                vec![
                    JournalStep::new(JournalStepKind::Rename {
                        from: a.clone(),
                        to: b.clone(),
                    }),
                    JournalStep::new(JournalStepKind::Rename {
                        from: b.clone(),
                        to: c.clone(),
                    }),
                ],
                1,
            )
            .unwrap();
        journal
            .transition(id, TransactionState::InProgress)
            .unwrap();
        let plan = plan_recovery(&journal, RecoveryDirection::Rollback, &probe_existence);
        assert_eq!(plan.manual_count(), 0, "{:?}", plan.actions);
        assert!(execute_recovery_actions(&plan.actions, None).succeeded());
        assert_eq!(std::fs::read(&a).unwrap(), b"a");
        assert_eq!(std::fs::read(&b).unwrap(), b"b");
        assert!(!c.exists());
    }

    #[test]
    fn chief1741_recovery_pending_swap_stays_manual() {
        // Both names exist and no step is recorded Done: applied and
        // not-applied are indistinguishable; never guess.
        let mut journal = Journal::new();
        let id = journal
            .begin(
                "swap",
                vec![
                    JournalStep::new(JournalStepKind::Rename {
                        from: PathBuf::from("/d/a"),
                        to: PathBuf::from("/d/b"),
                    }),
                    JournalStep::new(JournalStepKind::Rename {
                        from: PathBuf::from("/d/b"),
                        to: PathBuf::from("/d/a"),
                    }),
                ],
                1,
            )
            .unwrap();
        journal
            .transition(id, TransactionState::InProgress)
            .unwrap();
        let plan = plan_recovery(&journal, RecoveryDirection::Rollback, &|_| {
            Existence::Exists
        });
        assert_eq!(plan.manual_count(), 2);
    }
}

#[cfg(test)]
mod chief1741_generated_tests {
    use super::*;
    use crate::entry::testutil::TempDir;
    use std::collections::HashMap;

    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0 >> 33
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    #[test]
    fn chief1741_generated_plans_vs_naive_model() {
        // Random mappings over a small name pool (permutations,
        // chains, collisions, case/normalization variants).
        // Naive model: simulate the plan's steps on a
        // name->content map with a no-overwrite rule; a ready
        // plan must land exactly the requested mapping, a
        // blocked plan must carry no steps.
        let pool = [
            "a.txt",
            "b.txt",
            "c.txt",
            "d.txt",
            "A.txt",
            "caf\u{e9}.txt",
            "cafe\u{301}.txt",
            "x.txt",
        ];
        let mut rng = Lcg(0x1741_0001);
        for case in 0..300 {
            let n = 1 + rng.below(5);
            let mut sources: Vec<&str> = Vec::new();
            while sources.len() < n {
                let cand = pool[rng.below(pool.len())];
                if !sources.contains(&cand) {
                    sources.push(cand);
                }
            }
            let requests: Vec<RenameRequest> = sources
                .iter()
                .map(|from| {
                    RenameRequest::new(
                        PathBuf::from(format!("/d/{from}")),
                        PathBuf::from(format!("/d/{}", pool[rng.below(pool.len())])),
                    )
                })
                .collect();
            let existing: Vec<PathBuf> = sources
                .iter()
                .map(|s| PathBuf::from(format!("/d/{s}")))
                .collect();
            let policy = match rng.below(3) {
                0 => CollisionPolicy::Fail,
                1 => CollisionPolicy::Skip,
                _ => CollisionPolicy::AutoSuffix,
            };
            let plan = plan_batch_renames(
                &requests,
                &existing,
                BatchRenameOptions {
                    case_mode: CaseMode::Insensitive,
                    collision: policy,
                },
            )
            .unwrap();
            if plan.summary.blocked > 0 {
                assert!(plan.steps.is_empty(), "case {case}: blocked plan has steps");
                continue;
            }
            // Simulate with equivalence-key occupancy: a step may
            // only land on a name no object currently occupies
            // (case/normalization-insensitive volume semantics).
            let mut objects: HashMap<String, String> = sources
                .iter()
                .map(|s| (format!("/d/{s}"), s.to_string()))
                .collect();
            for step in &plan.steps {
                let from = step.from.to_string_lossy().into_owned();
                let to = step.to.to_string_lossy().into_owned();
                let content = objects
                    .remove(&from)
                    .unwrap_or_else(|| panic!("case {case}: step from missing {from}"));
                let to_key = crate::unicode_norm::equivalence_key(&to);
                assert!(
                    !objects
                        .keys()
                        .any(|k| crate::unicode_norm::equivalence_key(k) == to_key),
                    "case {case}: step lands on occupied {to}; requests {requests:?} policy {policy:?} plan {plan:?} objects {objects:?}"
                );
                objects.insert(to, content);
            }
            for row in &plan.rows {
                if let Some(final_to) = &row.final_to {
                    let want = row.from.file_name().unwrap().to_string_lossy().into_owned();
                    assert_eq!(
                        objects.get(&final_to.to_string_lossy().into_owned()),
                        Some(&want),
                        "case {case}: row {} content misplaced",
                        row.index
                    );
                }
            }
        }
    }

    #[test]
    fn chief1741_generated_permutation_undo_redo() {
        let mut rng = Lcg(0x1741_0002);
        for case in 0..40 {
            let n = 2 + rng.below(4);
            let names: Vec<String> = (0..n).map(|i| format!("f{i}.txt")).collect();
            let mut perm: Vec<usize> = (0..n).collect();
            for i in (1..n).rev() {
                perm.swap(i, rng.below(i + 1));
            }
            let dir = TempDir::new("chief1741-perm");
            let from: Vec<PathBuf> = names
                .iter()
                .map(|name| dir.write(name, name.as_bytes()))
                .collect();
            let requests: Vec<RenameRequest> = from
                .iter()
                .zip(&perm)
                .map(|(f, &t)| RenameRequest::in_place(f.clone(), &names[t]))
                .collect();
            if perm.iter().enumerate().all(|(i, &t)| i == t) {
                continue; // identity: nothing to execute or journal
            }
            let plan = plan_batch_renames_fs(&requests, BatchRenameOptions::default()).unwrap();
            assert!(plan.can_execute(), "case {case} perm {perm:?}: {plan:?}");
            assert!(execute_batch_rename_plan(&plan).succeeded(), "case {case}");
            let mut journal = Journal::new();
            journal
                .record_committed_renames("perm", &plan.executing_pairs(), 1)
                .unwrap();
            let undo = plan_undo(&journal, &probe_existence).unwrap();
            assert_eq!(undo.manual_count(), 0, "case {case} perm {perm:?}");
            assert!(execute_undo(&mut journal, &undo, None).unwrap().succeeded());
            for (path, name) in from.iter().zip(&names) {
                assert_eq!(
                    std::fs::read(path).unwrap(),
                    name.as_bytes(),
                    "case {case} undo"
                );
            }
            let redo = plan_redo(&journal, &probe_existence).unwrap();
            assert_eq!(redo.manual_count(), 0, "case {case} perm {perm:?} redo");
            assert!(execute_redo(&mut journal, &redo, None).unwrap().succeeded());
            for (name, &t) in names.iter().zip(&perm) {
                assert_eq!(
                    std::fs::read(dir.path().join(&names[t])).unwrap(),
                    name.as_bytes(),
                    "case {case} redo"
                );
            }
        }
    }

    #[test]
    fn chief1741_manually_reverted_rename_undo_is_noop() {
        let dir = TempDir::new("chief1741-revert");
        let a = dir.write("a.txt", b"1");
        let b = dir.path().join("b.txt");
        let mut journal = Journal::new();
        journal
            .record_committed_renames("r", &[(a.clone(), b.clone())], 1)
            .unwrap();
        // User already moved it back by hand; undo must not
        // demand manual review or move anything.
        let undo = plan_undo(&journal, &probe_existence).unwrap();
        assert_eq!(undo.manual_count(), 0);
        assert!(undo.actions.is_empty(), "{:?}", undo.actions);
        assert!(execute_undo(&mut journal, &undo, None).unwrap().succeeded());
        assert_eq!(std::fs::read(&a).unwrap(), b"1");
    }

    #[test]
    fn chief1741_hostile_journal_decode_fails_closed() {
        let mut journal = Journal::new();
        journal
            .record_committed_renames(
                "swap",
                &[
                    (PathBuf::from("/d/a.txt"), PathBuf::from("/d/b.txt")),
                    (PathBuf::from("/d/b.txt"), PathBuf::from("/d/a.txt")),
                ],
                7,
            )
            .unwrap();
        let encoded = encode_journal(&journal).unwrap();
        // Every truncation: recover never panics; strict decode
        // of a proper prefix never succeeds.
        for cut in 0..encoded.len() {
            let prefix = &encoded[..cut];
            let _ = decode_journal_recover(prefix);
            if cut < encoded.trim_end().len() {
                assert!(decode_journal(prefix).is_err(), "prefix {cut} decoded");
            }
        }
        // Single-byte flips in record bodies break CRCs: strict
        // decode must reject (header flips included).
        let bytes = encoded.as_bytes();
        for pos in (0..bytes.len()).step_by(7) {
            let mut mutated = bytes.to_vec();
            mutated[pos] = if mutated[pos] == b'0' { b'1' } else { b'0' };
            let text = String::from_utf8_lossy(&mutated).into_owned();
            assert!(decode_journal(&text).is_err(), "flip at {pos} decoded");
            let _ = decode_journal_recover(&text);
        }
    }
}
