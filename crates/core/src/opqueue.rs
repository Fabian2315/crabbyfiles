//! Background operations queue: copy / move / delete jobs executed
//! one job at a time on a worker thread, with per-job progress,
//! pause/cancel, interactive conflict prompts, optional verified
//! copies (SHA-256 of source vs destination after copying), and undo
//! actions for every completed item.
//!
//! Copy (and cross-device move) jobs use a parallel engine: after
//! sequential conflict resolution, small files are copied by a thread
//! pool spread across destination folders, while large files stream
//! sequentially. Set [`OpJob::parallel`] to false for the legacy
//! strictly-sequential path.
//!
//! The UI submits [`OpJob`]s and drains [`OpEvent`]s. A conflict pauses
//! the worker until the UI answers on the reply channel carried by
//! [`OpEvent::Conflict`]; the answer may apply to all remaining
//! conflicts in that job.
//!
//! Replace is atomic and undoable: the replaced item (or each
//! overwritten child of a folder merge) is staged in a sibling
//! `.crabby-replaced-*` stash before overwriting, an incomplete
//! replace rolls the destination back to its pre-operation
//! state, and undo restores the replaced item exactly (redo
//! swaps it back). The stash is retained while the action is
//! undoable; no automatic stash garbage collection yet.
//!
//! Honest limits: conflicts are prompted per top-level item (a folder
//! merged into an existing folder overwrites same-named children
//! without per-file prompts, matching Explorer's merge prompt;
//! per-file prompts inside a merge are not offered yet, though
//! the ops layer supports merge-with-skip/fail for hosts that
//! drive it directly); pause
//! takes effect between copy chunks / delete items / verify hash
//! chunks, so a single same-volume `rename` is not interruptible
//! mid-flight; verification hashes whole files after the copy, so
//! it roughly doubles read I/O. Verification applies to Copy jobs;
//! a Move has no source left to compare against, so `verify` is
//! ignored for Move (stated, not silently implied). A cross-volume
//! move preserves symlinks and in-tree hardlinks like a rename
//! would (Unix hardlink identity; on Windows hardlink pairs copy
//! as independent files).

use crate::ops::{
    copy_path, delete_path_report_progress, move_path, move_to_trash_progress_routed,
    prepare_replace, unique_destination, ConflictPolicy, OpProgress, ReplacePlan, UndoAction,
};
use crate::sha256::Sha256;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobKind {
    Copy,
    Move,
    /// Move to trash (undoable).
    Trash,
    /// Permanent delete (not undoable).
    Delete,
}

impl JobKind {
    pub fn label(&self) -> &'static str {
        match self {
            JobKind::Copy => "Copying",
            JobKind::Move => "Moving",
            JobKind::Trash => "Deleting to trash",
            JobKind::Delete => "Deleting",
        }
    }
}

/// One queued operation: several sources, one destination directory
/// (ignored for Trash/Delete).
#[derive(Debug, Clone)]
pub struct OpJob {
    pub kind: JobKind,
    pub sources: Vec<PathBuf>,
    pub dest_dir: PathBuf,
    /// Hash source and destination after copying/moving and fail the
    /// item on mismatch.
    pub verify: bool,
    /// Parallel copy engine for Copy / cross-device Move jobs
    /// (default true). Trash/Delete always run sequentially.
    pub parallel: bool,
    /// Pool size for parallel copies; 0 = [`default_copy_workers`].
    pub workers: usize,
}

impl OpJob {
    pub fn new(kind: JobKind, sources: Vec<PathBuf>, dest_dir: PathBuf) -> Self {
        Self {
            kind,
            sources,
            dest_dir,
            verify: false,
            parallel: true,
            workers: 0,
        }
    }
    pub fn with_parallel(mut self, parallel: bool) -> Self {
        self.parallel = parallel;
        self
    }
    pub fn with_workers(mut self, workers: usize) -> Self {
        self.workers = workers;
        self
    }
    pub fn describe(&self) -> String {
        let n = self.sources.len();
        match self.kind {
            JobKind::Copy | JobKind::Move => format!(
                "{} {n} item{} to {}",
                self.kind.label(),
                if n == 1 { "" } else { "s" },
                self.dest_dir.display()
            ),
            JobKind::Trash | JobKind::Delete => format!(
                "{} {n} item{}",
                self.kind.label(),
                if n == 1 { "" } else { "s" }
            ),
        }
    }
}

/// The user's answer to a conflict prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictChoice {
    Replace,
    Skip,
    KeepBoth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConflictAnswer {
    pub choice: ConflictChoice,
    pub apply_to_all: bool,
}

impl ConflictAnswer {
    pub fn once(choice: ConflictChoice) -> Self {
        Self {
            choice,
            apply_to_all: false,
        }
    }
    pub fn all(choice: ConflictChoice) -> Self {
        Self {
            choice,
            apply_to_all: true,
        }
    }
}

/// Pause / cancel handle for one job; clone freely.
#[derive(Debug, Clone, Default)]
pub struct JobControl {
    paused: Arc<AtomicBool>,
    cancelled: Arc<AtomicBool>,
}

impl JobControl {
    pub fn pause(&self) {
        self.paused.store(true, Ordering::SeqCst);
    }
    pub fn resume(&self) {
        self.paused.store(false, Ordering::SeqCst);
    }
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.paused.store(false, Ordering::SeqCst);
    }
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
    /// Block while paused (unless cancelled). Returns false if cancelled.
    fn wait_while_paused(&self) -> bool {
        while self.paused.load(Ordering::SeqCst) && !self.cancelled.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(20));
        }
        !self.cancelled.load(Ordering::SeqCst)
    }
}

/// Summary of a finished job.
#[derive(Debug, Clone, Default)]
pub struct JobOutcome {
    pub done: usize,
    pub skipped: usize,
    pub errors: Vec<String>,
    pub cancelled: bool,
    /// Undo actions for the items that completed, in completion order.
    pub undo: Vec<UndoAction>,
}

impl JobOutcome {
    pub fn summary(&self, kind: JobKind) -> String {
        let verb = match kind {
            JobKind::Copy => "Copied",
            JobKind::Move => "Moved",
            JobKind::Trash => "Moved to trash",
            JobKind::Delete => "Deleted",
        };
        let mut s = format!("{verb} {} item(s)", self.done);
        if self.skipped > 0 {
            s += &format!(", skipped {}", self.skipped);
        }
        if self.cancelled {
            s += " (cancelled)";
        }
        if !self.errors.is_empty() {
            s += &format!("; errors: {}", self.errors.join("; "));
        }
        s
    }
}

pub enum OpEvent {
    Started {
        id: u64,
    },
    Progress {
        id: u64,
        /// Index of the source item currently being processed.
        item: usize,
        items_total: usize,
        progress: OpProgress,
        /// True while hashing for verification.
        verifying: bool,
    },
    Conflict {
        id: u64,
        source: PathBuf,
        dest: PathBuf,
        reply: Sender<ConflictAnswer>,
    },
    Finished {
        id: u64,
        kind: JobKind,
        outcome: JobOutcome,
    },
}

struct Queued {
    id: u64,
    job: OpJob,
    control: JobControl,
}

/// Handle to the worker thread. Dropping it lets the worker finish the
/// current job, then exit (queued jobs are dropped).
pub struct OpQueue {
    tx: Sender<Queued>,
    next_id: u64,
}

impl OpQueue {
    /// Spawn the worker; events arrive on the returned receiver.
    pub fn spawn() -> (OpQueue, Receiver<OpEvent>) {
        let (job_tx, job_rx) = channel::<Queued>();
        let (event_tx, event_rx) = channel::<OpEvent>();
        std::thread::Builder::new()
            .name("crabby-opqueue".into())
            .spawn(move || {
                while let Ok(queued) = job_rx.recv() {
                    run_job(queued, &event_tx);
                }
            })
            .expect("spawn opqueue worker");
        (
            OpQueue {
                tx: job_tx,
                next_id: 1,
            },
            event_rx,
        )
    }

    /// Queue a job; returns its id and pause/cancel control.
    pub fn submit(&mut self, job: OpJob) -> (u64, JobControl) {
        self.submit_inner(job, false)
    }

    /// Queue a job already paused, so it cannot start (or finish)
    /// before the caller gets its control. Pausing after `submit`
    /// races the worker: a small job can complete first.
    pub fn submit_paused(&mut self, job: OpJob) -> (u64, JobControl) {
        self.submit_inner(job, true)
    }

    fn submit_inner(&mut self, job: OpJob, paused: bool) -> (u64, JobControl) {
        let id = self.next_id;
        self.next_id += 1;
        let control = JobControl::default();
        if paused {
            control.pause();
        }
        let _ = self.tx.send(Queued {
            id,
            job,
            control: control.clone(),
        });
        (id, control)
    }
}

fn run_job(queued: Queued, events: &Sender<OpEvent>) {
    let parallel = queued.job.parallel && matches!(queued.job.kind, JobKind::Copy | JobKind::Move);
    if parallel {
        run_job_parallel(queued, events);
        return;
    }
    let Queued { id, job, control } = queued;
    let _ = events.send(OpEvent::Started { id });
    let mut outcome = JobOutcome::default();
    let mut remembered: Option<ConflictChoice> = None;
    run_job_sequential(id, &job, &control, events, &mut outcome, &mut remembered);
    let _ = events.send(OpEvent::Finished {
        id,
        kind: job.kind,
        outcome,
    });
}

fn run_job_sequential(
    id: u64,
    job: &OpJob,
    control: &JobControl,
    events: &Sender<OpEvent>,
    outcome: &mut JobOutcome,
    remembered: &mut Option<ConflictChoice>,
) {
    let items_total = job.sources.len();
    // One router per job: a multi-item trash job resolves each
    // parent folder's volume once, however many items it holds.
    let mut trash_router = crate::trash_service::TrashRouter::per_volume();
    for (item, src) in job.sources.iter().enumerate() {
        if !control.wait_while_paused() {
            outcome.cancelled = true;
            break;
        }
        let result = run_item(
            id,
            job,
            src,
            item,
            items_total,
            control,
            remembered,
            &mut trash_router,
            events,
        );
        match result {
            ItemResult::Done(undo) => {
                outcome.done += 1;
                if let Some(action) = undo {
                    outcome.undo.push(action);
                }
            }
            ItemResult::Skipped => outcome.skipped += 1,
            ItemResult::Cancelled => {
                outcome.cancelled = true;
                break;
            }
            ItemResult::Error(e) => outcome.errors.push(e),
        }
    }
}

enum ItemResult {
    Done(Option<UndoAction>),
    Skipped,
    Cancelled,
    Error(String),
}

#[allow(clippy::too_many_arguments)]
fn run_item(
    id: u64,
    job: &OpJob,
    src: &Path,
    item: usize,
    items_total: usize,
    control: &JobControl,
    remembered: &mut Option<ConflictChoice>,
    trash_router: &mut crate::trash_service::TrashRouter,
    events: &Sender<OpEvent>,
) -> ItemResult {
    let cancel = &control.cancelled;
    // Progress callback: forwards events and implements pause between
    // copy chunks (the copy loop reports after every chunk).
    let report = |progress: &OpProgress, verifying: bool| {
        let _ = events.send(OpEvent::Progress {
            id,
            item,
            items_total,
            progress: progress.clone(),
            verifying,
        });
        control.wait_while_paused();
    };

    match job.kind {
        JobKind::Trash => {
            report(&item_progress(src, 0), false);
            let mut progress_cb = |p: &OpProgress| report(p, false);
            match move_to_trash_progress_routed(src, trash_router, cancel, &mut progress_cb) {
                Ok(trashed) => ItemResult::Done(Some(UndoAction::Trash {
                    original: src.to_path_buf(),
                    trashed,
                })),
                Err(crate::ops::OpError::Cancelled) => ItemResult::Cancelled,
                Err(e) => ItemResult::Error(format!("{}: {e}", src.display())),
            }
        }
        JobKind::Delete => {
            report(&item_progress(src, 0), false);
            // Per-item progress: the report callback blocks while
            // paused, so pause lands between deleted items
            // instead of after the whole tree is gone.
            let mut progress_cb = |p: &OpProgress| report(p, false);
            match delete_path_report_progress(src, cancel, &mut progress_cb) {
                Ok(report) if report.is_complete() => ItemResult::Done(None),
                Ok(report) => ItemResult::Error(format!(
                    "{}: {} item(s) could not be deleted ({} removed)",
                    src.display(),
                    report.total_failures,
                    report.removed
                )),
                Err(crate::ops::OpError::Cancelled) => ItemResult::Cancelled,
                Err(e) => ItemResult::Error(format!("{}: {e}", src.display())),
            }
        }
        JobKind::Copy | JobKind::Move => {
            let dest = match plan_item(id, job, src, control, remembered, events) {
                Ok(dest) => dest,
                Err(result) => return result,
            };
            // Pause pressed while the conflict prompt was open
            // must hold the item (a same-volume move rename has
            // no progress callback to block in).
            if !control.wait_while_paused() {
                return ItemResult::Cancelled;
            }
            // Stage whatever Replace would overwrite before
            // touching it; an incomplete replace rolls back.
            let plan = match prepare_replace(src, &dest, job.kind == JobKind::Move) {
                Ok(plan) => plan,
                Err(e) => {
                    return ItemResult::Error(format!(
                        "{}: could not stage replaced item: {e}",
                        src.display()
                    ))
                }
            };
            let policy = ConflictPolicy::Overwrite;
            let mut progress_cb = |p: &OpProgress| report(p, false);
            let result = if job.kind == JobKind::Copy {
                copy_path(src, &dest, policy, cancel, &mut progress_cb)
            } else {
                move_path(src, &dest, policy, cancel, &mut progress_cb)
            };
            let actual = match result {
                Ok(Some(p)) => p,
                Ok(None) => {
                    let _ = plan.rollback(&dest);
                    return ItemResult::Skipped;
                }
                Err(crate::ops::OpError::Cancelled) => {
                    if let Err(rollback) = plan.rollback(&dest) {
                        return ItemResult::Error(format!(
                            "{}: cancelled; rollback also failed: {rollback}",
                            src.display()
                        ));
                    }
                    return ItemResult::Cancelled;
                }
                Err(e) => {
                    if let Err(rollback) = plan.rollback(&dest) {
                        return ItemResult::Error(format!(
                            "{}: {e}; rollback also failed: {rollback}",
                            src.display()
                        ));
                    }
                    return ItemResult::Error(format!("{}: {e}", src.display()));
                }
            };
            if job.verify && job.kind == JobKind::Copy {
                report(&item_progress(src, 1), true);
                if let Err(e) = verify_tree_controlled(src, &actual, control) {
                    let cancelled = control.is_cancelled();
                    if let Err(rollback) = plan.rollback(&actual) {
                        return ItemResult::Error(format!(
                            "{}: verification failed: {e}; rollback also failed: {rollback}",
                            src.display()
                        ));
                    }
                    if cancelled {
                        return ItemResult::Cancelled;
                    }
                    return ItemResult::Error(format!(
                        "{}: verification failed: {e} (destination restored)",
                        src.display()
                    ));
                }
            }
            let undo = plan.undo_action(job.kind == JobKind::Move, src, &actual);
            ItemResult::Done(Some(undo))
        }
    }
}

fn item_progress(src: &Path, done: u64) -> OpProgress {
    OpProgress {
        current_file: src.to_path_buf(),
        files_done: done,
        files_total: 1,
        bytes_done: done,
        bytes_total: 1,
    }
}

// ---------------------------------------------------------------------------
// Parallel copy engine
// ---------------------------------------------------------------------------

/// Files at or below this size go to the parallel pool; larger files
/// stream sequentially on the coordinator thread (one at a time, so
/// they don't fight each other for disk bandwidth) while the pool
/// works through the small files.
pub const SMALL_FILE_THRESHOLD: u64 = 1024 * 1024;

/// Default pool size for parallel copies: small-file copying is
/// latency-bound (open/create/close per file), so oversubscribe the
/// CPUs, capped to avoid thrashing spinning disks / network shares.
pub fn default_copy_workers() -> usize {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    // Benchmarked on the 10k-small-files fixture: 4 workers beat
    // 8/16 on a 4-CPU VM (directory-lock and scheduler contention
    // grow faster than latency hiding). Cap at 8.
    (cpus * 2).clamp(4, 8)
}

struct PlannedItem {
    item: usize,
    src: PathBuf,
    dest: PathBuf,
    /// Replaced destination item(s) staged aside before the
    /// copy/move starts; rolled back if the item does not
    /// complete, recorded in the undo action if it does.
    replace: ReplacePlan,
}

#[derive(Clone)]
struct FileTask {
    item: usize,
    src: PathBuf,
    dest: PathBuf,
    size: u64,
    kind: TaskKind,
}

#[derive(Clone)]
enum TaskKind {
    /// Byte copy (copy jobs dereference file links; broken links
    /// recreate through ops).
    Copy,
    /// Move job: recreate the symlink itself, as a rename would.
    PreserveLink(PathBuf),
    /// Later entry of a hardlink pair: link to the first landed
    /// destination instead of an independent copy. Runs after
    /// the copy pool, so the first destination is settled.
    HardlinkTo(PathBuf),
}

/// Shared progress counters for one parallel job.
struct ParallelShared {
    files_done: std::sync::atomic::AtomicU64,
    bytes_done: std::sync::atomic::AtomicU64,
    files_total: u64,
    bytes_total: u64,
    /// Millis since job start of the last progress event sent.
    last_report_ms: std::sync::atomic::AtomicU64,
    started: std::time::Instant,
}

impl ParallelShared {
    fn report(
        &self,
        id: u64,
        current: &Path,
        verifying: bool,
        events: &Sender<OpEvent>,
        force: bool,
    ) {
        if !force {
            // Throttle: 10k small files would otherwise flood the UI
            // channel with an event per file.
            let now = self.started.elapsed().as_millis() as u64;
            let last = self.last_report_ms.load(Ordering::SeqCst);
            if now.saturating_sub(last) < 30 {
                return;
            }
            if self
                .last_report_ms
                .compare_exchange(last, now, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                return; // another worker just reported
            }
        }
        // item/items_total are 0/1: progress is job-wide, so the UI's
        // (item + fraction) / items_total math yields the overall
        // fraction directly.
        let _ = events.send(OpEvent::Progress {
            id,
            item: 0,
            items_total: 1,
            progress: OpProgress {
                current_file: current.to_path_buf(),
                files_done: self.files_done.load(Ordering::SeqCst),
                files_total: self.files_total,
                bytes_done: self.bytes_done.load(Ordering::SeqCst),
                bytes_total: self.bytes_total,
            },
            verifying,
        });
    }
}

/// Resolve one top-level item's destination, prompting on conflict.
/// Shared by the sequential and parallel paths so semantics match
/// exactly. Returns the planned destination, or the terminal result.
#[allow(clippy::too_many_arguments)]
fn plan_item(
    id: u64,
    job: &OpJob,
    src: &Path,
    control: &JobControl,
    remembered: &mut Option<ConflictChoice>,
    events: &Sender<OpEvent>,
) -> Result<PathBuf, ItemResult> {
    let Some(name) = src.file_name() else {
        return Err(ItemResult::Error(format!(
            "{}: no file name",
            src.display()
        )));
    };
    let mut dest = job.dest_dir.join(name);
    if dest != src && crate::ops::is_same_or_descendant(&dest, src) {
        return Err(ItemResult::Error(format!(
            "{}: destination {} is inside the source",
            src.display(),
            dest.display()
        )));
    }
    if dest == src {
        if job.kind == JobKind::Move {
            return Err(ItemResult::Skipped);
        }
        // Copy onto itself: keep both, no prompt (Explorer does same).
        dest = unique_destination(&dest);
    } else if dest.exists() || std::fs::symlink_metadata(&dest).is_ok() {
        let choice = match remembered {
            Some(c) => *c,
            None => {
                let (reply_tx, reply_rx) = channel();
                let _ = events.send(OpEvent::Conflict {
                    id,
                    source: src.to_path_buf(),
                    dest: dest.clone(),
                    reply: reply_tx,
                });
                match reply_rx.recv() {
                    Ok(answer) => {
                        if answer.apply_to_all {
                            *remembered = Some(answer.choice);
                        }
                        answer.choice
                    }
                    // UI went away: safest is to skip.
                    Err(_) => ConflictChoice::Skip,
                }
            }
        };
        match choice {
            ConflictChoice::Skip => return Err(ItemResult::Skipped),
            ConflictChoice::KeepBoth => dest = unique_destination(&dest),
            ConflictChoice::Replace => {}
        }
    }
    if !control.wait_while_paused() {
        return Err(ItemResult::Cancelled);
    }
    Ok(dest)
}

/// Conservative destination-name collision key for deciding
/// whether parallel planning is safe: names that could collide
/// on a case- or normalization-insensitive volume (Windows,
/// default APFS) must not be planned concurrently, because
/// neither destination exists yet at prompt time and the copies
/// would race onto one file. Over-detection only costs
/// parallelism (the job runs sequentially with prompts), so the
/// key folds case expansions (ß, final sigma, ligatures,
/// fullwidth) and strips combining marks (NFC vs NFD spellings
/// of the same name key alike).
fn destination_collision_key(name: &std::ffi::OsStr) -> String {
    let mut out = String::new();
    for ch in name.to_string_lossy().chars() {
        match ch {
            'ß' | 'ẞ' => out.push_str("ss"),
            'ς' => out.push('σ'),
            'ﬀ' => out.push_str("ff"),
            'ﬁ' => out.push_str("fi"),
            'ﬂ' => out.push_str("fl"),
            'ﬃ' => out.push_str("ffi"),
            'ﬄ' => out.push_str("ffl"),
            'ﬅ' | 'ﬆ' => out.push_str("st"),
            '\u{300}'..='\u{36f}'
            | '\u{1ab0}'..='\u{1aff}'
            | '\u{1dc0}'..='\u{1dff}'
            | '\u{20d0}'..='\u{20ff}'
            | '\u{fe20}'..='\u{fe2f}' => {}
            '\u{ff01}'..='\u{ff5e}' => {
                out.extend(char::from_u32(ch as u32 - 0xfee0).unwrap().to_lowercase())
            }
            _ => {
                for lc in ch.to_lowercase() {
                    // Precomposed letters fold to their base, so
                    // NFC and NFD spellings key alike.
                    match lc {
                        'à'..='å'
                        | 'ā'
                        | 'ă'
                        | 'ą'
                        | 'ǎ'
                        | 'ȁ'
                        | 'ȃ'
                        | 'ạ'
                        | 'ả'
                        | 'ấ'
                        | 'ầ'
                        | 'ẩ'
                        | 'ẫ'
                        | 'ậ'
                        | 'ắ'
                        | 'ằ'
                        | 'ẳ'
                        | 'ẵ'
                        | 'ặ' => out.push('a'),
                        'æ' => out.push_str("ae"),
                        'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => out.push('c'),
                        'ď' | 'đ' | 'ð' => out.push('d'),
                        'è'..='ë'
                        | 'ē'
                        | 'ĕ'
                        | 'ė'
                        | 'ę'
                        | 'ě'
                        | 'ȅ'
                        | 'ȇ'
                        | 'ẹ'
                        | 'ẻ'
                        | 'ẽ'
                        | 'ế'
                        | 'ề'
                        | 'ể'
                        | 'ễ'
                        | 'ệ' => out.push('e'),
                        'ĝ' | 'ğ' | 'ġ' | 'ģ' => out.push('g'),
                        'ĥ' | 'ħ' => out.push('h'),
                        'ì'..='ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' | 'ǐ' | 'ȉ' | 'ȋ' | 'ị' | 'ỉ' => {
                            out.push('i')
                        }
                        'ĵ' => out.push('j'),
                        'ķ' => out.push('k'),
                        'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => out.push('l'),
                        'ñ' | 'ń' | 'ņ' | 'ň' | 'ŋ' => out.push('n'),
                        'ò'..='ö'
                        | 'ø'
                        | 'ō'
                        | 'ŏ'
                        | 'ő'
                        | 'ǒ'
                        | 'ȍ'
                        | 'ȏ'
                        | 'ọ'
                        | 'ỏ'
                        | 'ố'
                        | 'ồ'
                        | 'ổ'
                        | 'ỗ'
                        | 'ộ'
                        | 'ớ'
                        | 'ờ'
                        | 'ở'
                        | 'ỡ'
                        | 'ợ' => out.push('o'),
                        'œ' => out.push_str("oe"),
                        'ŕ' | 'ŗ' | 'ř' | 'ȑ' | 'ȓ' => out.push('r'),
                        'ś' | 'ŝ' | 'ş' | 'š' | 'ș' | 'ſ' => out.push('s'),
                        'ţ' | 'ť' | 'ŧ' | 'ț' => out.push('t'),
                        'þ' => out.push_str("th"),
                        'ù'..='ü'
                        | 'ũ'
                        | 'ū'
                        | 'ŭ'
                        | 'ů'
                        | 'ű'
                        | 'ų'
                        | 'ǔ'
                        | 'ȕ'
                        | 'ȗ'
                        | 'ụ'
                        | 'ủ'
                        | 'ứ'
                        | 'ừ'
                        | 'ử'
                        | 'ữ'
                        | 'ự' => out.push('u'),
                        'ý' | 'ÿ' | 'ŷ' | 'ỳ' | 'ỵ' | 'ỷ' | 'ỹ' => out.push('y'),
                        'ź' | 'ż' | 'ž' => out.push('z'),
                        '\u{300}'..='\u{36f}' => {}
                        _ => out.push(lc),
                    }
                }
            }
        }
    }
    out
}

/// Parallel Copy/Move job. Phase 1 resolves conflicts sequentially
/// (prompts stay one-at-a-time); phase 2 expands the planned items
/// into file tasks and copies small files on a thread pool while
/// large files stream sequentially on this thread.
fn run_job_parallel(queued: Queued, events: &Sender<OpEvent>) {
    let Queued { id, job, control } = queued;
    let _ = events.send(OpEvent::Started { id });
    let mut outcome = JobOutcome::default();
    let mut remembered: Option<ConflictChoice> = None;

    // Duplicate destination names would race in parallel (and prompt
    // differently than sequential); keep those jobs sequential.
    {
        let mut names = std::collections::HashSet::new();
        let duplicate = job
            .sources
            .iter()
            .filter_map(|s| s.file_name().map(destination_collision_key))
            .any(|n| !names.insert(n));
        if duplicate {
            run_job_sequential(id, &job, &control, events, &mut outcome, &mut remembered);
            let _ = events.send(OpEvent::Finished {
                id,
                kind: job.kind,
                outcome,
            });
            return;
        }
    }

    // Phase 1: conflict resolution.
    let mut planned: Vec<PlannedItem> = Vec::new();
    for (item, src) in job.sources.iter().enumerate() {
        if !control.wait_while_paused() {
            outcome.cancelled = true;
            break;
        }
        match plan_item(id, &job, src, &control, &mut remembered, events) {
            Ok(dest) => match prepare_replace(src, &dest, job.kind == JobKind::Move) {
                Ok(replace) => planned.push(PlannedItem {
                    item,
                    src: src.clone(),
                    dest,
                    replace,
                }),
                Err(e) => outcome.errors.push(format!(
                    "{}: could not stage replaced item: {e}",
                    src.display()
                )),
            },
            Err(ItemResult::Skipped) => outcome.skipped += 1,
            Err(ItemResult::Cancelled) => {
                outcome.cancelled = true;
                break;
            }
            Err(ItemResult::Error(e)) => outcome.errors.push(e),
            Err(ItemResult::Done(_)) => unreachable!(),
        }
    }
    if outcome.cancelled {
        // Items already staged for Replace must not stay staged:
        // restore every destination before reporting.
        for plan in &planned {
            if let Err(e) = plan.replace.rollback(&plan.dest) {
                outcome.errors.push(format!(
                    "{}: rollback after cancel failed: {e}",
                    plan.src.display()
                ));
            }
        }
        let _ = events.send(OpEvent::Finished {
            id,
            kind: job.kind,
            outcome,
        });
        return;
    }

    // Move fast path: rename what we can (same volume = instant);
    // only cross-device failures enter the copy engine.
    let mut to_copy: Vec<PlannedItem> = Vec::new();
    if job.kind == JobKind::Move {
        let mut planned = planned.into_iter().peekable();
        while let Some(plan) = planned.next() {
            if !control.wait_while_paused() {
                outcome.cancelled = true;
                // Restore this item, everything not yet started,
                // and every cross-device item staged so far.
                for pending in std::iter::once(plan)
                    .chain(planned)
                    .chain(to_copy.drain(..))
                {
                    if let Err(e) = pending.replace.rollback(&pending.dest) {
                        outcome.errors.push(format!(
                            "{}: rollback after cancel failed: {e}",
                            pending.src.display()
                        ));
                    }
                }
                break;
            }
            if let Some(parent) = plan.dest.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = std::fs::create_dir_all(parent);
                }
            }
            // The replaced item is already staged in the plan's
            // stash (phase 1); a same-volume rename lands into
            // the absent name and the stash becomes the undo
            // record. A cross-device failure keeps the plan for
            // rollback if the copy leg fails.
            match std::fs::rename(&plan.src, &plan.dest) {
                Ok(()) => {
                    outcome.done += 1;
                    outcome
                        .undo
                        .push(plan.replace.undo_action(true, &plan.src, &plan.dest));
                }
                Err(_) => to_copy.push(plan),
            }
        }
        if outcome.cancelled {
            let _ = events.send(OpEvent::Finished {
                id,
                kind: job.kind,
                outcome,
            });
            return;
        }
    } else {
        to_copy = planned;
    }

    if !to_copy.is_empty() {
        copy_planned_parallel(id, &job, &control, to_copy, events, &mut outcome);
    }

    let _ = events.send(OpEvent::Finished {
        id,
        kind: job.kind,
        outcome,
    });
}

fn remove_any_pub(path: &Path) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.is_dir() && !meta.file_type().is_symlink() {
        std::fs::remove_dir_all(path)
    } else {
        std::fs::remove_file(path)
    }
}

/// Expand planned items into tasks and execute the parallel copy,
/// folding results into `outcome`.
fn copy_planned_parallel(
    id: u64,
    job: &OpJob,
    control: &JobControl,
    planned: Vec<PlannedItem>,
    events: &Sender<OpEvent>,
    outcome: &mut JobOutcome,
) {
    let items_total = job.sources.len();
    // Per-item bookkeeping indexed by source position.
    let item_failed: Vec<AtomicBool> = (0..items_total).map(|_| AtomicBool::new(false)).collect();
    let item_remaining: Vec<std::sync::atomic::AtomicUsize> = (0..items_total)
        .map(|_| std::sync::atomic::AtomicUsize::new(0))
        .collect();
    let item_errors: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    let fail_item = |item: usize, message: String| {
        item_failed[item].store(true, Ordering::SeqCst);
        item_errors.lock().unwrap().push(message);
    };

    // Expansion walk (snapshot before creating anything, so copying
    // a folder into its own subfolder terminates).
    let mut tasks: Vec<FileTask> = Vec::new();
    let mut dirs: Vec<PathBuf> = Vec::new();
    // First planned destination per hardlink identity (Unix).
    let mut hardlink_first: std::collections::HashMap<(u64, u64), PathBuf> =
        std::collections::HashMap::new();
    for plan in &planned {
        // (src, dest, depth, canonical ancestor dirs): the walk
        // is depth-bounded and cycle-checked, so a directory
        // symlink loop cannot spin the expansion forever.
        let mut stack: Vec<(PathBuf, PathBuf, usize, Vec<PathBuf>)> =
            vec![(plan.src.clone(), plan.dest.clone(), 0, Vec::new())];
        while let Some((src, dest, depth, ancestors)) = stack.pop() {
            if src == plan.dest && src != plan.src {
                continue;
            }
            if depth > crate::ops::MAX_TREE_DEPTH {
                fail_item(
                    plan.item,
                    format!("{}: folder nesting too deep", src.display()),
                );
                continue;
            }
            let meta = match std::fs::symlink_metadata(&src) {
                Ok(m) => m,
                Err(e) => {
                    fail_item(plan.item, format!("{}: {e}", src.display()));
                    continue;
                }
            };
            // A move preserves links as links (file, folder, or
            // broken), exactly as the rename fast path would;
            // only copy dereferences them into real trees/files.
            if meta.file_type().is_symlink() && job.kind == JobKind::Move {
                match std::fs::read_link(&src) {
                    Ok(target) => {
                        tasks.push(FileTask {
                            item: plan.item,
                            src,
                            dest,
                            size: 0,
                            kind: TaskKind::PreserveLink(target),
                        });
                        item_remaining[plan.item].fetch_add(1, Ordering::SeqCst);
                    }
                    Err(e) => fail_item(plan.item, format!("{}: {e}", src.display())),
                }
                continue;
            }
            let is_dir = if meta.file_type().is_symlink() {
                std::fs::metadata(&src).map(|m| m.is_dir()).unwrap_or(false)
            } else {
                meta.is_dir()
            };
            if is_dir {
                let canon = std::fs::canonicalize(&src).unwrap_or_else(|_| src.clone());
                if ancestors.contains(&canon) {
                    fail_item(
                        plan.item,
                        format!("{}: links back to an ancestor folder", src.display()),
                    );
                    continue;
                }
                // Never create/copy a folder through a destination
                // symlink: that writes outside the chosen folder.
                if let Ok(dmeta) = std::fs::symlink_metadata(&dest) {
                    if dmeta.file_type().is_symlink() || !dmeta.is_dir() {
                        fail_item(
                            plan.item,
                            format!("{}: destination is not a real folder", dest.display()),
                        );
                        continue;
                    }
                }
                dirs.push(dest.clone());
                let mut child_ancestors = ancestors.clone();
                child_ancestors.push(canon);
                match std::fs::read_dir(&src) {
                    Ok(read) => {
                        for entry in read {
                            match entry {
                                Ok(entry) => {
                                    stack.push((
                                        entry.path(),
                                        dest.join(entry.file_name()),
                                        depth + 1,
                                        child_ancestors.clone(),
                                    ));
                                }
                                Err(e) => fail_item(plan.item, format!("{}: {e}", src.display())),
                            }
                        }
                    }
                    Err(e) => fail_item(plan.item, format!("{}: {e}", src.display())),
                }
            } else {
                let size = std::fs::metadata(&src).map(|m| m.len()).unwrap_or(0);
                // Later entries of a hardlink pair link to the
                // first destination instead of diverging copies.
                let mut kind = TaskKind::Copy;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if let Ok(m) = std::fs::metadata(&src) {
                        if m.is_file() && m.nlink() > 1 {
                            let key = (m.dev(), m.ino());
                            match hardlink_first.get(&key) {
                                Some(first) if *first != dest => {
                                    kind = TaskKind::HardlinkTo(first.clone());
                                }
                                _ => {
                                    hardlink_first.entry(key).or_insert_with(|| dest.clone());
                                }
                            }
                        }
                    }
                }
                tasks.push(FileTask {
                    item: plan.item,
                    src,
                    dest,
                    size,
                    kind,
                });
                item_remaining[plan.item].fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    // Create destination directories shallow-first. Workers then
    // never contend on directory creation.
    dirs.sort_by_key(|d| d.components().count());
    dirs.dedup();
    for dir in &dirs {
        if let Err(e) = std::fs::create_dir_all(dir) {
            // Attribute to whichever planned item contains it.
            if let Some(plan) = planned.iter().find(|p| dir.starts_with(&p.dest)) {
                fail_item(plan.item, format!("{}: {e}", dir.display()));
            }
        }
    }
    let _ = std::fs::create_dir_all(&job.dest_dir);

    let files_total = tasks.len() as u64;
    let bytes_total: u64 = tasks.iter().fold(0u64, |a, t| a.saturating_add(t.size));
    let shared = ParallelShared {
        files_done: std::sync::atomic::AtomicU64::new(0),
        bytes_done: std::sync::atomic::AtomicU64::new(0),
        files_total,
        bytes_total,
        last_report_ms: std::sync::atomic::AtomicU64::new(0),
        started: std::time::Instant::now(),
    };
    if let Some(first) = planned.first() {
        shared.report(id, &first.src, false, events, true);
    }

    let (hardlink_tasks, tasks): (Vec<FileTask>, Vec<FileTask>) = tasks
        .into_iter()
        .partition(|t| matches!(t.kind, TaskKind::HardlinkTo(_)));
    let (mut small, large): (Vec<FileTask>, Vec<FileTask>) = tasks
        .into_iter()
        .partition(|t| t.size <= SMALL_FILE_THRESHOLD);
    interleave_by_parent(&mut small);

    let workers = if job.workers == 0 {
        default_copy_workers()
    } else {
        job.workers
    }
    .clamp(1, 64)
    .min(small.len().max(1));
    let next = std::sync::atomic::AtomicUsize::new(0);
    let verify = job.verify && job.kind == JobKind::Copy;

    // Destinations that actually landed this job: a hardlink
    // entry may only link to a first destination that succeeded,
    // never to a stale pre-existing file a failed copy left.
    let landed: std::sync::Mutex<std::collections::HashSet<PathBuf>> =
        std::sync::Mutex::new(std::collections::HashSet::new());
    let run_task = |task: &FileTask| {
        if !control.wait_while_paused() {
            return; // cancelled; remaining counts stay nonzero
        }
        let mut owned = task.clone();
        if let TaskKind::HardlinkTo(first) = &owned.kind {
            if !landed.lock().unwrap().contains(first) {
                owned.kind = TaskKind::Copy;
            }
        }
        let task = &owned;
        match copy_one(task, control, verify, &shared, id, events) {
            Ok(()) => {
                landed.lock().unwrap().insert(task.dest.clone());
                item_remaining[task.item].fetch_sub(1, Ordering::SeqCst);
            }
            Err(e) => {
                if control.is_cancelled() {
                    return;
                }
                fail_item(task.item, format!("{}: {e}", task.src.display()));
                item_remaining[task.item].fetch_sub(1, Ordering::SeqCst);
            }
        }
        shared.files_done.fetch_add(1, Ordering::SeqCst);
        shared.report(id, &task.src, verify, events, false);
    };

    std::thread::scope(|scope| {
        for _ in 0..workers {
            if small.is_empty() {
                break;
            }
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::SeqCst);
                if index >= small.len() || control.is_cancelled() {
                    break;
                }
                run_task(&small[index]);
            });
        }
        // Large files: sequential streaming on the coordinator while
        // the pool drains the small ones.
        for task in &large {
            if control.is_cancelled() {
                break;
            }
            run_task(task);
        }
    });

    // Hardlink entries last: their first destination is settled
    // (landed, failed, or cancelled) by now.
    for task in &hardlink_tasks {
        if control.is_cancelled() {
            break;
        }
        run_task(task);
    }

    if let Some(last) = planned.last() {
        shared.report(id, &last.src, false, events, true);
    }
    if control.is_cancelled() {
        outcome.cancelled = true;
    }
    outcome.errors.extend(item_errors.into_inner().unwrap());

    for plan in planned {
        let complete = item_remaining[plan.item].load(Ordering::SeqCst) == 0
            && !item_failed[plan.item].load(Ordering::SeqCst)
            && !outcome.cancelled;
        if !complete {
            // Atomic Replace: an item that did not complete
            // (failed, partial, or cancelled) restores its
            // destination to the pre-operation state instead of
            // leaving a half-merged tree with the old item gone.
            if let Err(e) = plan.replace.rollback(&plan.dest) {
                outcome
                    .errors
                    .push(format!("{}: rollback failed: {e}", plan.src.display()));
            }
            continue;
        }
        if job.kind == JobKind::Move {
            // Cross-device move: copy landed, now remove the source.
            if let Err(e) = remove_any_pub(&plan.src) {
                outcome.errors.push(format!(
                    "{}: copied but could not remove source: {e}",
                    plan.src.display()
                ));
                // The destination landed and the replaced item
                // is staged; record undo even though the move
                // is reported as an error, so neither is stranded.
                outcome
                    .undo
                    .push(plan.replace.undo_action(true, &plan.src, &plan.dest));
                continue;
            }
            outcome.done += 1;
            outcome
                .undo
                .push(plan.replace.undo_action(true, &plan.src, &plan.dest));
        } else {
            outcome.done += 1;
            outcome
                .undo
                .push(plan.replace.undo_action(false, &plan.src, &plan.dest));
        }
    }
}

/// Reorder tasks so consecutive ones target different destination
/// folders (round-robin across parent dirs): threads writing into
/// one folder serialize on directory locks on some filesystems.
fn interleave_by_parent(tasks: &mut Vec<FileTask>) {
    if tasks.len() < 2 {
        return;
    }
    let mut groups: Vec<Vec<FileTask>> = Vec::new();
    let mut index_of: std::collections::HashMap<PathBuf, usize> = std::collections::HashMap::new();
    for task in tasks.drain(..) {
        let parent = task
            .dest
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_default();
        let index = *index_of.entry(parent).or_insert_with(|| {
            groups.push(Vec::new());
            groups.len() - 1
        });
        groups[index].push(task);
    }
    if groups.len() < 2 {
        *tasks = groups.pop().unwrap_or_default();
        return;
    }
    // Reverse each group so pop() takes from the front logically.
    for group in &mut groups {
        group.reverse();
    }
    let mut remaining: usize = groups.iter().map(|g| g.len()).sum();
    let mut cursor = 0usize;
    while remaining > 0 {
        let group_index = cursor % groups.len();
        if let Some(task) = groups[group_index].pop() {
            tasks.push(task);
            remaining -= 1;
        }
        cursor += 1;
    }
}

/// Copy one file (small: `fs::copy`, which uses copy_file_range /
/// sendfile where available; large: manual streaming with progress,
/// pause and cancel between chunks). Verifies by hash when asked.
fn copy_one(
    task: &FileTask,
    control: &JobControl,
    verify: bool,
    shared: &ParallelShared,
    id: u64,
    events: &Sender<OpEvent>,
) -> Result<(), String> {
    match &task.kind {
        TaskKind::PreserveLink(target) => {
            return preserve_link(task, target, control, shared);
        }
        TaskKind::HardlinkTo(first) => {
            if std::fs::symlink_metadata(first).is_ok() && hardlink_over(first, &task.dest) {
                shared.bytes_done.fetch_add(task.size, Ordering::SeqCst);
                if verify {
                    verify_file_pair(task, control)?;
                }
                return Ok(());
            }
            // First copy failed or this filesystem cannot
            // hardlink: fall through to an honest byte copy.
        }
        TaskKind::Copy => {}
    }
    // Route every file through ops::copy_path: partial-file +
    // rename-over (never writes through a destination symlink,
    // a cancelled copy never leaves a torn file under the final
    // name), special-file refusal (no fifo hang), broken-link
    // recreation, and pause/cancel between chunks. The previous
    // fs::copy / File::create path had none of those.
    let mut counted: u64 = 0;
    let mut progress = |p: &OpProgress| {
        if p.bytes_done > counted {
            shared
                .bytes_done
                .fetch_add(p.bytes_done - counted, Ordering::SeqCst);
            counted = p.bytes_done;
        }
        shared.report(id, &task.src, false, events, false);
        control.wait_while_paused();
    };
    let result = copy_path(
        &task.src,
        &task.dest,
        ConflictPolicy::Overwrite,
        &control.cancelled,
        &mut progress,
    );
    match result {
        Ok(Some(_)) => {}
        Ok(None) => return Err("copy was skipped".into()),
        Err(e) => {
            if counted > 0 {
                shared.bytes_done.fetch_sub(counted, Ordering::SeqCst);
            }
            return Err(e.to_string());
        }
    }
    if verify {
        verify_file_pair(task, control)?;
    }
    Ok(())
}

/// Recreate a symlink at the destination (move jobs). An
/// existing destination file/link is replaced (merge-replace
/// semantics); a real folder is never removed to make room.
fn preserve_link(
    task: &FileTask,
    target: &Path,
    control: &JobControl,
    shared: &ParallelShared,
) -> Result<(), String> {
    if !control.wait_while_paused() {
        return Err("cancelled".into());
    }
    if let Ok(meta) = std::fs::symlink_metadata(&task.dest) {
        if meta.is_dir() && !meta.file_type().is_symlink() {
            return Err(format!("destination is a folder: {}", task.dest.display()));
        }
        std::fs::remove_file(&task.dest).map_err(|e| e.to_string())?;
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, &task.dest).map_err(|e| e.to_string())?;
    #[cfg(windows)]
    {
        match std::fs::metadata(&task.src) {
            Ok(meta) if meta.is_dir() => std::os::windows::fs::symlink_dir(target, &task.dest),
            Ok(_) => std::os::windows::fs::symlink_file(target, &task.dest),
            Err(_) => {
                return Err(format!(
                    "broken link cannot be recreated on this platform: {}",
                    task.src.display()
                ))
            }
        }
        .map_err(|e| e.to_string())?;
    }
    #[cfg(not(any(unix, windows)))]
    return Err(format!(
        "link cannot be recreated on this platform: {}",
        task.src.display()
    ));
    let _ = shared;
    Ok(())
}

/// Hardlink `first` onto `dest` via a partial sibling name +
/// rename, so an existing destination survives until the link
/// is known-good and a destination symlink is replaced, never
/// followed. False means: byte-copy instead.
fn hardlink_over(first: &Path, dest: &Path) -> bool {
    if let Ok(meta) = std::fs::symlink_metadata(dest) {
        if meta.is_dir() && !meta.file_type().is_symlink() {
            return false;
        }
    }
    for attempt in 0..16 {
        let partial = dest.with_file_name(format!(
            ".crabby-partial-{}-link-{attempt}",
            std::process::id()
        ));
        match std::fs::hard_link(first, &partial) {
            Ok(()) => match std::fs::rename(&partial, dest) {
                Ok(()) => return true,
                Err(_) => {
                    let _ = std::fs::remove_file(&partial);
                    return false;
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return false,
        }
    }
    false
}

/// SHA-256 a file in chunks, honouring pause/cancel between
/// chunks (hashing a huge file must not ignore the controls
/// until it finishes).
fn hash_file_controlled(path: &Path, control: &JobControl) -> Result<[u8; 32], String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 128 * 1024];
    loop {
        if !control.wait_while_paused() {
            return Err("cancelled".into());
        }
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

fn verify_file_pair(task: &FileTask, control: &JobControl) -> Result<(), String> {
    // Broken links verify by target; plain files by hash.
    if std::fs::metadata(&task.src).is_err() {
        let want = std::fs::read_link(&task.src).map_err(|e| e.to_string())?;
        let got = std::fs::read_link(&task.dest).map_err(|e| e.to_string())?;
        if want != got {
            return Err("verification failed: link target mismatch".into());
        }
        return Ok(());
    }
    let a = hash_file_controlled(&task.src, control)?;
    let b = hash_file_controlled(&task.dest, control)?;
    if a != b {
        return Err(format!(
            "verification failed: hash mismatch (copy kept at {})",
            task.dest.display()
        ));
    }
    Ok(())
}

/// Compare two trees file-by-file by SHA-256. Extra files in `dest`
/// (e.g. from a merge-replace) are ignored, matching the parallel
/// engine's per-file verification; every source file must have an
/// identical counterpart.
#[cfg(test)]
fn verify_tree(src: &Path, dest: &Path) -> Result<(), String> {
    verify_tree_controlled(src, dest, &JobControl::default())
}

fn verify_tree_controlled(src: &Path, dest: &Path, control: &JobControl) -> Result<(), String> {
    verify_tree_depth(src, dest, 0, control)
}

/// Post-copy verification. Bounded depth (a pathological tree
/// must not overflow the stack); missing destination entries
/// fail, extra destination entries are merge leftovers and pass.
/// Broken links compare by target, since the copy recreates them
/// as links; a folder link copies as a real tree, so it verifies
/// as a folder. Pause/cancel are honoured between entries and
/// hash chunks.
fn verify_tree_depth(
    src: &Path,
    dest: &Path,
    depth: usize,
    control: &JobControl,
) -> Result<(), String> {
    if depth > crate::ops::MAX_TREE_DEPTH {
        return Err(format!("tree too deep to verify: {}", src.display()));
    }
    if !control.wait_while_paused() {
        return Err("cancelled".into());
    }
    let meta = std::fs::symlink_metadata(src).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() && std::fs::metadata(src).is_err() {
        let want = std::fs::read_link(src).map_err(|e| e.to_string())?;
        let got = std::fs::read_link(dest)
            .map_err(|_| format!("broken link not recreated at {}", dest.display()))?;
        if want != got {
            return Err(format!("link target mismatch for {}", src.display()));
        }
        return Ok(());
    }
    let src_is_dir = std::fs::metadata(src).map(|m| m.is_dir()).unwrap_or(false);
    if !src_is_dir {
        let a = hash_file_controlled(src, control)?;
        let b = hash_file_controlled(dest, control)?;
        if a != b {
            return Err(format!("hash mismatch for {}", src.display()));
        }
        return Ok(());
    }
    let names = |dir: &Path| -> Result<std::collections::BTreeSet<std::ffi::OsString>, String> {
        let mut out = std::collections::BTreeSet::new();
        for entry in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
            out.insert(entry.map_err(|e| e.to_string())?.file_name());
        }
        Ok(out)
    };
    let src_names = names(src)?;
    let dest_names = names(dest)?;
    let missing: Vec<_> = src_names.difference(&dest_names).collect();
    if !missing.is_empty() {
        return Err(format!(
            "entry mismatch in {}: missing {missing:?}",
            src.display()
        ));
    }
    for name in &src_names {
        verify_tree_depth(&src.join(name), &dest.join(name), depth + 1, control)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::testutil::TempDir;

    fn drain_until_finished(rx: &Receiver<OpEvent>, id: u64) -> JobOutcome {
        loop {
            match rx.recv_timeout(Duration::from_secs(10)) {
                Ok(OpEvent::Finished {
                    id: fid, outcome, ..
                }) if fid == id => return outcome,
                Ok(_) => {}
                Err(e) => panic!("waiting for finish: {e}"),
            }
        }
    }

    #[test]
    fn copy_job_with_verify_and_undo() {
        let dir = TempDir::new("opqueue-copy");
        let src = dir.write("a.txt", b"hello queue");
        dir.write("tree/sub/b.txt", b"nested");
        let dest_dir = dir.mkdir("dest");
        let (mut queue, rx) = OpQueue::spawn();
        let mut job = OpJob::new(
            JobKind::Copy,
            vec![src.clone(), dir.path().join("tree")],
            dest_dir.clone(),
        );
        job.verify = true;
        let (id, _ctl) = queue.submit(job);
        let outcome = drain_until_finished(&rx, id);
        assert_eq!(outcome.done, 2, "{:?}", outcome.errors);
        assert!(outcome.errors.is_empty());
        assert_eq!(
            std::fs::read(dest_dir.join("a.txt")).unwrap(),
            b"hello queue"
        );
        assert_eq!(
            std::fs::read(dest_dir.join("tree/sub/b.txt")).unwrap(),
            b"nested"
        );
        // Undo removes the copies, source untouched.
        let mut stack = crate::ops::UndoStack::new();
        for action in outcome.undo {
            stack.push(action);
        }
        stack.undo().unwrap();
        stack.undo().unwrap();
        assert!(!dest_dir.join("a.txt").exists());
        assert!(!dest_dir.join("tree").exists());
        assert!(src.exists());
        // Redo re-copies.
        stack.redo().unwrap();
        assert!(dest_dir.join("a.txt").exists());
    }

    #[test]
    fn conflict_prompt_choices_and_apply_to_all() {
        let dir = TempDir::new("opqueue-conflict");
        let src_dir = dir.mkdir("src");
        let dest_dir = dir.mkdir("dest");
        for name in ["one.txt", "two.txt", "three.txt"] {
            std::fs::write(src_dir.join(name), b"new").unwrap();
            std::fs::write(dest_dir.join(name), b"old").unwrap();
        }
        let sources: Vec<PathBuf> = ["one.txt", "two.txt", "three.txt"]
            .iter()
            .map(|n| src_dir.join(n))
            .collect();
        let (mut queue, rx) = OpQueue::spawn();
        let (id, _ctl) = queue.submit(OpJob::new(JobKind::Copy, sources, dest_dir.clone()));
        // Answer first conflict Skip, second KeepBoth+apply-all; the
        // third must reuse the remembered choice without prompting.
        let mut prompts = 0;
        let outcome = loop {
            match rx.recv_timeout(Duration::from_secs(10)).unwrap() {
                OpEvent::Conflict { reply, .. } => {
                    prompts += 1;
                    let answer = if prompts == 1 {
                        ConflictAnswer::once(ConflictChoice::Skip)
                    } else {
                        ConflictAnswer::all(ConflictChoice::KeepBoth)
                    };
                    reply.send(answer).unwrap();
                }
                OpEvent::Finished { outcome, .. } => break outcome,
                _ => {}
            }
        };
        assert_eq!(prompts, 2, "apply-to-all must suppress the third prompt");
        assert_eq!(outcome.done, 2);
        assert_eq!(outcome.skipped, 1);
        assert_eq!(std::fs::read(dest_dir.join("one.txt")).unwrap(), b"old");
        assert_eq!(std::fs::read(dest_dir.join("two (1).txt")).unwrap(), b"new");
        assert_eq!(
            std::fs::read(dest_dir.join("three (1).txt")).unwrap(),
            b"new"
        );
        let _ = id;
    }

    #[test]
    fn conflict_replace_and_move_undo() {
        let dir = TempDir::new("opqueue-replace");
        let src = dir.write("a.txt", b"new");
        let dest_dir = dir.mkdir("dest");
        std::fs::write(dest_dir.join("a.txt"), b"old").unwrap();
        let (mut queue, rx) = OpQueue::spawn();
        let (id, _ctl) = queue.submit(OpJob::new(
            JobKind::Move,
            vec![src.clone()],
            dest_dir.clone(),
        ));
        let outcome = loop {
            match rx.recv_timeout(Duration::from_secs(10)).unwrap() {
                OpEvent::Conflict { reply, .. } => {
                    reply
                        .send(ConflictAnswer::once(ConflictChoice::Replace))
                        .unwrap();
                }
                OpEvent::Finished { outcome, .. } => break outcome,
                _ => {}
            }
        };
        assert_eq!(outcome.done, 1);
        assert!(!src.exists());
        assert_eq!(std::fs::read(dest_dir.join("a.txt")).unwrap(), b"new");
        let mut stack = crate::ops::UndoStack::new();
        for action in outcome.undo {
            stack.push(action);
        }
        stack.undo().unwrap();
        assert_eq!(std::fs::read(&src).unwrap(), b"new");
        assert_eq!(
            std::fs::read(dest_dir.join("a.txt")).unwrap(),
            b"old",
            "undo of a replace-move restores the replaced item"
        );
        stack.redo().unwrap();
        assert!(!src.exists());
        assert_eq!(std::fs::read(dest_dir.join("a.txt")).unwrap(), b"new");
        let _ = id;
    }

    #[test]
    fn jobs_run_sequentially_and_cancel_works() {
        let dir = TempDir::new("opqueue-seq");
        let big = dir.write("big.bin", &vec![7u8; 4_000_000]);
        let small = dir.write("small.txt", b"s");
        let dest_dir = dir.mkdir("dest");
        let (mut queue, rx) = OpQueue::spawn();
        // Submit job 1 already paused: pausing after submit races
        // the worker, and on a fast runner the 4 MB copy finishes
        // (letting job 2 legitimately start) before pause lands.
        let (id1, ctl1) =
            queue.submit_paused(OpJob::new(JobKind::Copy, vec![big], dest_dir.clone()));
        let (id2, _ctl2) = queue.submit(OpJob::new(JobKind::Copy, vec![small], dest_dir.clone()));
        // Confirm job 2 has not started, then cancel job 1 and
        // let job 2 run.
        std::thread::sleep(Duration::from_millis(150));
        let mut saw_started2 = false;
        loop {
            match rx.try_recv() {
                Ok(OpEvent::Started { id }) if id == id2 => saw_started2 = true,
                Ok(_) => {}
                Err(_) => break,
            }
        }
        assert!(!saw_started2, "second job must wait for the first");
        ctl1.cancel();
        let outcome1 = drain_until_finished(&rx, id1);
        assert!(outcome1.cancelled);
        let outcome2 = drain_until_finished(&rx, id2);
        assert_eq!(outcome2.done, 1);
        assert!(dest_dir.join("small.txt").exists());
    }

    #[test]
    fn trash_job_reports_undo() {
        let dir = TempDir::new("opqueue-trash");
        // Isolate the fallback trash dir.
        let trash = dir.mkdir("trashbin");
        std::env::set_var("CRABBY_TRASH_DIR", &trash);
        let src = dir.write("gone.txt", b"bye");
        let (mut queue, rx) = OpQueue::spawn();
        let (id, _ctl) = queue.submit(OpJob::new(
            JobKind::Trash,
            vec![src.clone()],
            dir.path().into(),
        ));
        let outcome = drain_until_finished(&rx, id);
        std::env::remove_var("CRABBY_TRASH_DIR");
        assert_eq!(outcome.done, 1, "{:?}", outcome.errors);
        assert!(!src.exists());
        let mut stack = crate::ops::UndoStack::new();
        for action in outcome.undo {
            stack.push(action);
        }
        stack.undo().unwrap();
        assert_eq!(std::fs::read(&src).unwrap(), b"bye");
    }

    #[test]
    fn parallel_copy_many_small_files_with_verify_and_undo() {
        let dir = TempDir::new("opqueue-parallel");
        // 20 folders x 25 small files + one large file + empty dir.
        for f in 0..20 {
            for i in 0..25 {
                dir.write(
                    &format!("src/folder{f:02}/file{i:02}.txt"),
                    format!("content {f}-{i}").as_bytes(),
                );
            }
        }
        dir.write("src/big.bin", &vec![9u8; 2_000_000]);
        dir.mkdir("src/empty");
        let dest_dir = dir.mkdir("dest");
        let (mut queue, rx) = OpQueue::spawn();
        let mut job = OpJob::new(
            JobKind::Copy,
            vec![dir.path().join("src")],
            dest_dir.clone(),
        )
        .with_workers(8);
        job.verify = true;
        let (id, _ctl) = queue.submit(job);
        let outcome = drain_until_finished(&rx, id);
        assert_eq!(outcome.done, 1, "{:?}", outcome.errors);
        assert!(outcome.errors.is_empty());
        for f in 0..20 {
            for i in 0..25 {
                assert_eq!(
                    std::fs::read(dest_dir.join(format!("src/folder{f:02}/file{i:02}.txt")))
                        .unwrap(),
                    format!("content {f}-{i}").as_bytes()
                );
            }
        }
        assert_eq!(
            std::fs::metadata(dest_dir.join("src/big.bin"))
                .unwrap()
                .len(),
            2_000_000
        );
        assert!(dest_dir.join("src/empty").is_dir());
        let mut stack = crate::ops::UndoStack::new();
        for action in outcome.undo {
            stack.push(action);
        }
        stack.undo().unwrap();
        assert!(!dest_dir.join("src").exists());
        assert!(dir.path().join("src").exists());
    }

    #[test]
    fn parallel_conflicts_still_prompt_once_with_apply_to_all() {
        let dir = TempDir::new("opqueue-parallel-conflict");
        let src_dir = dir.mkdir("src");
        let dest_dir = dir.mkdir("dest");
        let mut sources = Vec::new();
        for i in 0..30 {
            let name = format!("f{i:02}.txt");
            std::fs::write(src_dir.join(&name), b"new").unwrap();
            std::fs::write(dest_dir.join(&name), b"old").unwrap();
            sources.push(src_dir.join(name));
        }
        let (mut queue, rx) = OpQueue::spawn();
        let (_id, _ctl) = queue.submit(OpJob::new(JobKind::Copy, sources, dest_dir.clone()));
        let mut prompts = 0;
        let outcome = loop {
            match rx.recv_timeout(Duration::from_secs(10)).unwrap() {
                OpEvent::Conflict { reply, .. } => {
                    prompts += 1;
                    reply
                        .send(ConflictAnswer::all(ConflictChoice::KeepBoth))
                        .unwrap();
                }
                OpEvent::Finished { outcome, .. } => break outcome,
                _ => {}
            }
        };
        assert_eq!(prompts, 1);
        assert_eq!(outcome.done, 30);
        assert!(dest_dir.join("f00 (1).txt").exists());
        assert!(dest_dir.join("f29 (1).txt").exists());
        assert_eq!(std::fs::read(dest_dir.join("f00.txt")).unwrap(), b"old");
    }

    #[test]
    fn parallel_cancel_stops_job() {
        let dir = TempDir::new("opqueue-parallel-cancel");
        for f in 0..10 {
            for i in 0..100 {
                dir.write(&format!("src/f{f}/file{i:03}.bin"), &vec![3u8; 8192]);
            }
        }
        let dest_dir = dir.mkdir("dest");
        let (mut queue, rx) = OpQueue::spawn();
        let (id, ctl) = queue.submit_paused(
            OpJob::new(JobKind::Copy, vec![dir.path().join("src")], dest_dir).with_workers(4),
        );
        std::thread::sleep(Duration::from_millis(100));
        ctl.cancel();
        let outcome = drain_until_finished(&rx, id);
        assert!(outcome.cancelled);
        assert_eq!(outcome.done, 0);
    }

    /// Benchmark: 10,000 small files in 100 folders (the rustyfiles
    /// fixture shape), sequential vs parallel pool sizes.
    /// Run: cargo test --release -p crabby-core bench_parallel -- --ignored --nocapture
    #[test]
    #[ignore]
    fn bench_parallel_copy_10k_small_files() {
        let dir = TempDir::new("opqueue-bench");
        let payload = vec![b'x'; 4096];
        for f in 0..100 {
            let folder = dir.mkdir(&format!("src/folder{f:03}"));
            for i in 0..100 {
                std::fs::write(folder.join(format!("file{i:03}.txt")), &payload).unwrap();
            }
        }
        let src = dir.path().join("src");
        for (label, parallel, workers) in [
            ("sequential", false, 0),
            ("parallel-4", true, 4),
            ("parallel-8", true, 8),
            ("parallel-16", true, 16),
            ("parallel-auto", true, 0),
        ] {
            let dest_dir = dir.mkdir(&format!("dest-{label}"));
            let (mut queue, rx) = OpQueue::spawn();
            let job = OpJob::new(JobKind::Copy, vec![src.clone()], dest_dir.clone())
                .with_parallel(parallel)
                .with_workers(workers);
            let started = std::time::Instant::now();
            let (id, _ctl) = queue.submit(job);
            let outcome = drain_until_finished(&rx, id);
            let elapsed = started.elapsed();
            assert_eq!(outcome.done, 1, "{label}: {:?}", outcome.errors);
            let count = std::fs::read_dir(dest_dir.join("src")).unwrap().count();
            assert_eq!(count, 100);
            eprintln!(
                "bench {label}: {:.3}s ({:.0} files/s)",
                elapsed.as_secs_f64(),
                10_000.0 / elapsed.as_secs_f64()
            );
            drop(queue);
            std::fs::remove_dir_all(&dest_dir).unwrap();
        }
    }

    #[test]
    fn verify_tree_detects_mismatch() {
        let dir = TempDir::new("opqueue-verify");
        let a = dir.write("a.txt", b"aaa");
        let b = dir.write("b.txt", b"bbb");
        assert!(verify_tree(&a, &b).is_err());
        assert!(verify_tree(&a, &a).is_ok());
    }

    #[test]
    fn verify_tree_detects_extra_and_missing_entries() {
        // Extra destination entries are merge-replace leftovers:
        // verification passes (matching the parallel engine);
        // missing entries fail.
        let dir = TempDir::new("opqueue-verify-extra");
        dir.write("src/one.txt", b"1");
        dir.write("dst/one.txt", b"1");
        dir.write("dst/stale.txt", b"old");
        assert!(verify_tree(&dir.path().join("src"), &dir.path().join("dst")).is_ok());
        std::fs::remove_file(dir.path().join("dst/one.txt")).unwrap();
        let err = verify_tree(&dir.path().join("src"), &dir.path().join("dst")).unwrap_err();
        assert!(err.contains("missing"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn verify_tree_broken_link_by_target() {
        let dir = TempDir::new("opqueue-verify-link");
        dir.write("src/good.txt", b"g");
        std::os::unix::fs::symlink("gone/target", dir.path().join("src/dangling")).unwrap();
        dir.write("dst/good.txt", b"g");
        std::os::unix::fs::symlink("gone/target", dir.path().join("dst/dangling")).unwrap();
        assert!(verify_tree(&dir.path().join("src"), &dir.path().join("dst")).is_ok());
        std::fs::remove_file(dir.path().join("dst/dangling")).unwrap();
        std::os::unix::fs::symlink("other/target", dir.path().join("dst/dangling")).unwrap();
        assert!(verify_tree(&dir.path().join("src"), &dir.path().join("dst")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn chief_lane1_parallel_copy_does_not_write_through_dest_symlink() {
        let dir = TempDir::new("lane1-parlink");
        dir.write("src/a.txt", b"new");
        let outside = dir.write("outside.txt", b"old");
        dir.mkdir("dest/src");
        std::os::unix::fs::symlink(&outside, dir.path().join("dest/src/a.txt")).unwrap();
        let (mut queue, rx) = OpQueue::spawn();
        let (id, _c) = queue.submit(OpJob::new(
            JobKind::Copy,
            vec![dir.path().join("src")],
            dir.path().join("dest"),
        ));
        // Answer any conflict prompt with Replace.
        let outcome = loop {
            match rx.recv_timeout(Duration::from_secs(10)).unwrap() {
                OpEvent::Conflict { reply, .. } => {
                    let _ = reply.send(ConflictAnswer::all(ConflictChoice::Replace));
                }
                OpEvent::Finished { outcome, .. } => break outcome,
                _ => {}
            }
        };
        let _ = id;
        assert_eq!(
            std::fs::read(&outside).unwrap(),
            b"old",
            "symlink target must not be truncated: {:?}",
            outcome.errors
        );
        assert_eq!(
            std::fs::read(dir.path().join("dest/src/a.txt")).unwrap(),
            b"new"
        );
    }
    #[test]
    fn chief_lane1_parallel_copy_into_own_subfolder_refused() {
        let dir = TempDir::new("lane1-parself");
        dir.write("src/a.txt", b"a");
        let src = dir.path().join("src");
        let (mut queue, rx) = OpQueue::spawn();
        let (_id, _c) = queue.submit(OpJob::new(JobKind::Copy, vec![src.clone()], src.clone()));
        let outcome = drain_until_finished(&rx, _id);
        assert_eq!(outcome.done, 0, "{:?}", outcome.errors);
        assert!(!src.join("src").exists());
    }
    #[cfg(unix)]
    #[test]
    fn chief_lane1_parallel_broken_link_recreated() {
        let dir = TempDir::new("lane1-parbroken");
        dir.mkdir("src");
        std::os::unix::fs::symlink("gone/target", dir.path().join("src/dangling")).unwrap();
        let dest = dir.mkdir("dest");
        let (mut queue, rx) = OpQueue::spawn();
        let (id, _c) = queue.submit(OpJob::new(
            JobKind::Copy,
            vec![dir.path().join("src")],
            dest.clone(),
        ));
        let outcome = drain_until_finished(&rx, id);
        assert_eq!(outcome.done, 1, "{:?}", outcome.errors);
        assert_eq!(
            std::fs::read_link(dest.join("src/dangling")).unwrap(),
            PathBuf::from("gone/target")
        );
    }

    #[test]
    fn chief2041_collision_key_folds_case_and_normalization() {
        use std::ffi::OsStr;
        let key = |n: &str| destination_collision_key(OsStr::new(n));
        assert_eq!(key("FILE.txt"), key("file.txt"));
        // NFC vs NFD spellings of the same name.
        assert_eq!(key("caf\u{e9}.txt"), key("cafe\u{301}.txt"));
        assert_eq!(key("straße.txt"), key("STRASSE.txt"));
        assert_eq!(key("ﬁle.txt"), key("file.txt"));
        assert_ne!(key("cafe.txt"), key("caff.txt"));
    }

    #[cfg(unix)]
    #[test]
    fn chief2041_parallel_hardlink_copy_stays_linked_and_verifies() {
        use std::os::unix::fs::MetadataExt;
        let dir = TempDir::new("lane2041-par-hardlink");
        dir.write("src/a.txt", b"shared-bytes");
        std::fs::hard_link(dir.path().join("src/a.txt"), dir.path().join("src/b.txt")).unwrap();
        let dest = dir.mkdir("dest");
        let (mut queue, rx) = OpQueue::spawn();
        let mut job = OpJob::new(JobKind::Copy, vec![dir.path().join("src")], dest.clone());
        job.verify = true;
        let (id, _c) = queue.submit(job);
        let outcome = drain_until_finished(&rx, id);
        assert_eq!(outcome.done, 1, "{:?}", outcome.errors);
        let ma = std::fs::metadata(dest.join("src/a.txt")).unwrap();
        let mb = std::fs::metadata(dest.join("src/b.txt")).unwrap();
        assert_eq!((ma.dev(), ma.ino()), (mb.dev(), mb.ino()));
    }

    #[cfg(unix)]
    #[test]
    fn chief2041_parallel_cross_volume_move_preserves_links() {
        use std::os::unix::fs::MetadataExt;
        let dir = TempDir::new("lane2041-par-xvol");
        let shm = Path::new("/dev/shm");
        if !shm.is_dir()
            || std::fs::metadata(shm).map(|m| m.dev()).ok()
                == std::fs::metadata(dir.path()).map(|m| m.dev()).ok()
        {
            return;
        }
        dir.write("src/real.txt", b"real");
        std::os::unix::fs::symlink("real.txt", dir.path().join("src/file-link")).unwrap();
        dir.mkdir("src/sub");
        std::os::unix::fs::symlink("sub", dir.path().join("src/dir-link")).unwrap();
        std::os::unix::fs::symlink("gone", dir.path().join("src/broken")).unwrap();
        let dest_dir = shm.join(format!("crabby2041-par-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dest_dir);
        std::fs::create_dir_all(&dest_dir).unwrap();
        let (mut queue, rx) = OpQueue::spawn();
        let (id, _c) = queue.submit(OpJob::new(
            JobKind::Move,
            vec![dir.path().join("src")],
            dest_dir.clone(),
        ));
        let outcome = drain_until_finished(&rx, id);
        assert_eq!(outcome.done, 1, "{:?}", outcome.errors);
        assert_eq!(
            std::fs::read_link(dest_dir.join("src/file-link")).unwrap(),
            PathBuf::from("real.txt")
        );
        assert_eq!(
            std::fs::read_link(dest_dir.join("src/dir-link")).unwrap(),
            PathBuf::from("sub")
        );
        assert_eq!(
            std::fs::read_link(dest_dir.join("src/broken")).unwrap(),
            PathBuf::from("gone")
        );
        assert!(!dir.path().join("src").exists());
        let _ = std::fs::remove_dir_all(&dest_dir);
    }

    #[test]
    fn chief2041_sequential_merge_replace_with_verify_keeps_stale_and_passes() {
        let dir = TempDir::new("lane2041-seq-merge-verify");
        dir.write("src/one.txt", b"new");
        dir.mkdir("dest");
        dir.write("dest/src/one.txt", b"old");
        dir.write("dest/src/stale.txt", b"stale");
        let (mut queue, rx) = OpQueue::spawn();
        let mut job = OpJob::new(
            JobKind::Copy,
            vec![dir.path().join("src")],
            dir.path().join("dest"),
        )
        .with_parallel(false);
        job.verify = true;
        let (id, _c) = queue.submit(job);
        let outcome = loop {
            match rx.recv_timeout(Duration::from_secs(10)).unwrap() {
                OpEvent::Conflict { reply, .. } => {
                    reply
                        .send(ConflictAnswer::once(ConflictChoice::Replace))
                        .unwrap();
                }
                OpEvent::Finished { outcome, .. } => break outcome,
                _ => {}
            }
        };
        let _ = id;
        assert_eq!(outcome.done, 1, "{:?}", outcome.errors);
        assert_eq!(
            std::fs::read(dir.path().join("dest/src/one.txt")).unwrap(),
            b"new"
        );
        assert_eq!(
            std::fs::read(dir.path().join("dest/src/stale.txt")).unwrap(),
            b"stale",
            "merge-replace keeps extra destination files"
        );
    }

    #[test]
    fn chief2041_paused_delete_waits_then_resumes() {
        let dir = TempDir::new("lane2041-paused-delete");
        dir.write("tree/a.txt", b"a");
        dir.write("tree/b.txt", b"b");
        let (mut queue, rx) = OpQueue::spawn();
        let (id, ctl) = queue.submit_paused(OpJob::new(
            JobKind::Delete,
            vec![dir.path().join("tree")],
            PathBuf::new(),
        ));
        // While paused nothing is deleted and no Finished arrives.
        std::thread::sleep(Duration::from_millis(300));
        assert!(dir.path().join("tree/a.txt").exists());
        ctl.resume();
        let outcome = drain_until_finished(&rx, id);
        assert_eq!(outcome.done, 1, "{:?}", outcome.errors);
        assert!(!dir.path().join("tree").exists());
    }
    // ---- Atomic Replace through the queue (chief 0111 lane1) ----

    fn run_answering_replace(
        queue: &mut OpQueue,
        rx: &Receiver<OpEvent>,
        job: OpJob,
    ) -> JobOutcome {
        let (_id, _ctl) = queue.submit(job);
        loop {
            match rx.recv_timeout(Duration::from_secs(10)).unwrap() {
                OpEvent::Conflict { reply, .. } => {
                    reply
                        .send(ConflictAnswer::all(ConflictChoice::Replace))
                        .unwrap();
                }
                OpEvent::Finished { outcome, .. } => return outcome,
                _ => {}
            }
        }
    }

    #[test]
    fn parallel_merge_replace_undo_keeps_extras() {
        let dir = TempDir::new("opqueue-merge-replace");
        dir.write("src/tree/keep.txt", b"new-keep");
        dir.write("src/tree/added.txt", b"added");
        let dest_dir = dir.mkdir("dest");
        dir.write("dest/tree/keep.txt", b"old-keep");
        dir.write("dest/tree/extra.txt", b"extra");
        let src = dir.path().join("src/tree");
        let (mut queue, rx) = OpQueue::spawn();
        let outcome = run_answering_replace(
            &mut queue,
            &rx,
            OpJob::new(JobKind::Copy, vec![src], dest_dir.clone()),
        );
        assert_eq!(outcome.done, 1, "{:?}", outcome.errors);
        let dest = dest_dir.join("tree");
        assert_eq!(std::fs::read(dest.join("keep.txt")).unwrap(), b"new-keep");
        let mut stack = crate::ops::UndoStack::new();
        for action in outcome.undo {
            stack.push(action);
        }
        stack.undo().unwrap();
        assert_eq!(std::fs::read(dest.join("keep.txt")).unwrap(), b"old-keep");
        assert_eq!(
            std::fs::read(dest.join("extra.txt")).unwrap(),
            b"extra",
            "extra destination child survives merge undo"
        );
        assert!(!dest.join("added.txt").exists());
        stack.redo().unwrap();
        assert_eq!(std::fs::read(dest.join("keep.txt")).unwrap(), b"new-keep");
        assert_eq!(std::fs::read(dest.join("added.txt")).unwrap(), b"added");
        assert_eq!(std::fs::read(dest.join("extra.txt")).unwrap(), b"extra");
    }

    #[test]
    fn sequential_copy_replace_undo_restores_replaced() {
        let dir = TempDir::new("opqueue-seq-replace");
        let src = dir.write("src/a.txt", b"new");
        let dest_dir = dir.mkdir("dest");
        std::fs::write(dest_dir.join("a.txt"), b"old").unwrap();
        let (mut queue, rx) = OpQueue::spawn();
        let outcome = run_answering_replace(
            &mut queue,
            &rx,
            OpJob::new(JobKind::Copy, vec![src], dest_dir.clone()).with_parallel(false),
        );
        assert_eq!(outcome.done, 1, "{:?}", outcome.errors);
        assert_eq!(std::fs::read(dest_dir.join("a.txt")).unwrap(), b"new");
        let mut stack = crate::ops::UndoStack::new();
        for action in outcome.undo {
            stack.push(action);
        }
        stack.undo().unwrap();
        assert_eq!(
            std::fs::read(dest_dir.join("a.txt")).unwrap(),
            b"old",
            "sequential replace undo restores the replaced file"
        );
        stack.redo().unwrap();
        assert_eq!(std::fs::read(dest_dir.join("a.txt")).unwrap(), b"new");
    }

    #[cfg(unix)]
    #[test]
    fn sequential_merge_partial_failure_rolls_back() {
        // A fifo child makes the merge copy fail partway; the
        // destination must return to its pre-operation state
        // instead of keeping a half-merge with the old file gone.
        let dir = TempDir::new("opqueue-merge-rollback");
        dir.write("src/tree/keep.txt", b"new-keep");
        dir.write("src/tree/added.txt", b"added");
        let fifo = dir.path().join("src/tree/pipe");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        let dest_dir = dir.mkdir("dest");
        dir.write("dest/tree/keep.txt", b"old-keep");
        dir.write("dest/tree/extra.txt", b"extra");
        let src = dir.path().join("src/tree");
        let (mut queue, rx) = OpQueue::spawn();
        let outcome = run_answering_replace(
            &mut queue,
            &rx,
            OpJob::new(JobKind::Copy, vec![src], dest_dir.clone()).with_parallel(false),
        );
        assert_eq!(outcome.done, 0, "{:?}", outcome.errors);
        assert!(!outcome.errors.is_empty());
        let dest = dest_dir.join("tree");
        assert_eq!(
            std::fs::read(dest.join("keep.txt")).unwrap(),
            b"old-keep",
            "overwritten child restored after partial merge"
        );
        assert_eq!(std::fs::read(dest.join("extra.txt")).unwrap(), b"extra");
        assert!(
            !dest.join("added.txt").exists(),
            "added partial copy rolled back"
        );
    }
}
