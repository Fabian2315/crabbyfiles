//! Bounded directory-snapshot collection for the polling watch
//! fallback, plus the per-OS stable `file_id` source that lets
//! [`crate::watch_coalesce::diff_snapshots`] pair renames.
//!
//! [`crate::watch_coalesce`] deliberately does no I/O: it diffs
//! snapshots the caller collected. This module is that collector.
//! It is the piece that makes the polling fallback real on
//! platforms without a native watcher (see
//! [`crate::watch::native_backend`]), and it is equally usable
//! when a native watcher fails at runtime (inotify descriptor
//! limits, exotic filesystems, a Windows/macOS stream error).
//!
//! Honest bounds, because a snapshot runs on a timer against
//! folders the user merely has open:
//!
//! - The walk is iterative (no recursion depth to blow), capped
//!   by entry count and depth, and never follows symlinked
//!   directories (a symlink is recorded as a non-directory entry;
//!   following it could walk the whole filesystem or loop).
//! - Hitting the entry cap sets `truncated` instead of silently
//!   pretending the snapshot is complete; the caller escalates
//!   to a rescan (see `watch_session`) rather than diffing a
//!   partial view into phantom deletions.
//! - Per-entry errors (permission denied, vanished mid-walk) are
//!   counted and a bounded sample is kept; one unreadable entry
//!   never fails the whole snapshot. A missing/unreadable root
//!   is reported as `root_error`, which the session turns into a
//!   rescan so the view shows its normal load error instead of
//!   an empty folder.
//! - Output is sorted by path, so diffs and truncation are
//!   deterministic across runs.
//!
//! `file_id` sources, per OS:
//!
//! - Unix (Linux, macOS, BSD): `(st_dev, st_ino)` mixed into one
//!   non-zero `u64`. Inode alone collides across filesystems;
//!   the device half prevents inventing renames between mounts.
//!   The file's birth time is mixed in too, where the platform
//!   reports one: filesystems such as ext4 promptly reuse a
//!   freed inode for the next file created in the same
//!   directory, and without the incarnation half a delete plus
//!   an unrelated create between polls would pair as a rename
//!   (the `Deleted`/`Created` changes would vanish). A real
//!   rename keeps its birth time, so pairing still works.
//! - Windows: `(dwVolumeSerialNumber, file index)` plus the
//!   creation time from
//!   `GetFileInformationByHandle` via direct FFI (the std
//!   `MetadataExt` accessors for these are unstable), mixed the
//!   same way. The handle is opened with zero desired access
//!   and `FILE_FLAG_OPEN_REPARSE_POINT`, so identity is the
//!   link's own and no read permission is needed. Any failure
//!   yields 0 (unknown) and renames honestly degrade to
//!   delete+create in the differ.
//! - Anything else: 0 (unknown), same honest degradation.
//!
//! No telemetry, no new dependencies: std only. Collection
//! itself is a pure bounded walk; [`SnapshotWorker`] runs it on
//! one background thread so polling cycles and recursive
//! index-root baselines never block the UI tick.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::watch_coalesce::SnapshotEntry;

/// Default cap on entries in one collected snapshot. Matches the
/// coalescer's tracked-path cap: past this, detail is dropped and
/// the caller rescans instead of growing without limit.
pub const DEFAULT_MAX_SNAPSHOT_ENTRIES: usize = 50_000;
/// Default walk depth below the root. 1 = root + immediate
/// children, which is exactly what an Explorer listing shows;
/// deeper walks are available for index-style consumers.
pub const DEFAULT_SNAPSHOT_DEPTH: usize = 1;
/// Hard ceiling on recorded per-entry errors (the count stays
/// exact; only the retained sample is bounded).
pub const MAX_RECORDED_SNAPSHOT_ERRORS: usize = 64;

/// Options for [`collect_snapshot`]. All limits are clamped to at
/// least 1 rather than panicking on a zero from a settings file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotOptions {
    /// Maximum entries retained (root included when present).
    pub max_entries: usize,
    /// Maximum depth below the root to descend. 0 = root only,
    /// 1 = root + immediate children, and so on.
    pub max_depth: usize,
    /// Record the root itself as an entry. The differ needs it to
    /// notice the root being replaced (kind flip / new inode).
    pub include_root: bool,
    /// Paths pruned from the walk: an excluded entry is neither
    /// recorded nor descended into, and does not consume the
    /// entry cap. Index roots pass their exclusion list (cache
    /// dirs, the index database itself) here so a huge excluded
    /// tree cannot truncate the snapshot of everything else, and
    /// churn inside it is never even diffed. Exclusions are
    /// matched as path prefixes exactly as given (no
    /// canonicalization, like every other path in this module);
    /// nested/duplicate exclusions are harmless. An exclusion
    /// equal to the root prunes the whole snapshot (empty, not an
    /// error). Open-folder listing snapshots pass none: the user
    /// must see the cache folder they opened.
    pub exclusions: Vec<PathBuf>,
}

impl Default for SnapshotOptions {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_SNAPSHOT_ENTRIES,
            max_depth: DEFAULT_SNAPSHOT_DEPTH,
            include_root: true,
            exclusions: Vec::new(),
        }
    }
}

impl SnapshotOptions {
    /// Root + immediate children, capped — the Explorer-listing
    /// shape the watch session polls.
    pub fn listing() -> Self {
        Self::default()
    }

    /// Recursive walk to `max_depth`, capped — for consumers
    /// that track a subtree rather than one listing.
    pub fn recursive(max_depth: usize, max_entries: usize) -> Self {
        Self {
            max_entries,
            max_depth,
            include_root: true,
            exclusions: Vec::new(),
        }
    }

    /// Builder: prune `exclusions` from the walk (see the field).
    pub fn with_exclusions(mut self, exclusions: Vec<PathBuf>) -> Self {
        self.exclusions = exclusions;
        self
    }

    /// True when `path` is at or under an exclusion.
    pub fn is_excluded(&self, path: &Path) -> bool {
        self.exclusions.iter().any(|e| path.starts_with(e))
    }

    fn clamped(self) -> Self {
        Self {
            max_entries: self.max_entries.max(1),
            max_depth: self.max_depth,
            include_root: self.include_root,
            exclusions: self.exclusions,
        }
    }
}

/// One bounded sample of a per-entry collection error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotEntryError {
    pub path: PathBuf,
    pub message: String,
}

/// Result of one [`collect_snapshot`] walk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CollectedSnapshot {
    /// Root the walk started from (as given, not canonicalized:
    /// paths must compare equal to the view's folder paths).
    pub root: PathBuf,
    /// Entries sorted by path; includes the root when
    /// `include_root` was set and the root could be stat'ed.
    pub entries: Vec<SnapshotEntry>,
    /// True when the entry cap stopped the walk early. The
    /// snapshot is partial; diffing it as if complete would
    /// invent deletions, so callers must escalate to a rescan.
    pub truncated: bool,
    /// Set when the root itself could not be stat'ed/read
    /// (deleted, permission denied, not a directory). Entries
    /// may still hold the root record when only reading failed.
    pub root_error: Option<String>,
    /// Directories actually read during the walk.
    pub scanned_dirs: usize,
    /// Symlinked directories recorded but not descended into.
    pub skipped_symlink_dirs: usize,
    /// Entries pruned by `SnapshotOptions::exclusions` (each
    /// excluded child counts once; its subtree is never walked,
    /// so this is a lower bound on work avoided, not a file
    /// count). Excluded entries never consume the entry cap.
    pub pruned_excluded: usize,
    /// Exact count of per-entry errors (stat/read failures below
    /// the root); `errors` keeps only a bounded sample.
    pub error_count: usize,
    pub errors: Vec<SnapshotEntryError>,
}

impl CollectedSnapshot {
    /// True when this snapshot cannot be diffed as a complete
    /// view of the root (partial walk or unreadable root).
    pub fn is_partial(&self) -> bool {
        self.truncated || self.root_error.is_some()
    }
}

/// Split a modification time into the `(unix_secs, nanos)` pair
/// [`SnapshotEntry`] carries, preserving pre-1970 times instead
/// of clamping them to the epoch (a preserved-timestamp file
/// edited in place must still diff as changed).
pub fn modified_parts(meta: &fs::Metadata) -> (i64, u32) {
    let Ok(t) = meta.modified() else {
        return (0, 0);
    };
    match t.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            if d.subsec_nanos() == 0 {
                (-(d.as_secs() as i64), 0)
            } else {
                // e.g. 0.25s before the epoch is secs=-1,
                // nanos=750_000_000, so ordering by (secs, nanos)
                // stays chronological.
                (-(d.as_secs() as i64) - 1, 1_000_000_000 - d.subsec_nanos())
            }
        }
    }
}

/// Mix a (device, inode)-style identity pair into one non-zero
/// `u64`. SplitMix64 finalizer over both halves: deterministic
/// across runs (snapshots taken minutes apart must agree) and
/// avalanche-y enough that adjacent inodes do not collide in
/// the low bits a hash map would bucket on. 0 is reserved for
/// "unknown", so a zero mix is bumped to 1.
pub fn mix_file_id(device: u64, inode: u64) -> u64 {
    mix_file_id_incarnation(device, inode, 0)
}

/// [`mix_file_id`] plus a birth/creation-time incarnation
/// discriminator (0 = platform reports none, degrading to the
/// plain device+inode identity). See the module docs for why
/// inode reuse makes the incarnation half load-bearing.
fn mix_file_id_incarnation(device: u64, inode: u64, incarnation: u64) -> u64 {
    let mut z = device
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(inode.wrapping_add(0x9E37_79B9_7F4A_7C15))
        .wrapping_add(incarnation.wrapping_mul(0xD1B5_4A32_D192_ED03));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    if z == 0 {
        1
    } else {
        z
    }
}

/// Birth time of `meta` as a non-zero incarnation value, or 0
/// where the platform/filesystem does not report one. Edits,
/// chmods and renames do not move the birth time, so the
/// identity stays stable for the life of the file.
#[cfg(unix)]
fn birth_incarnation(meta: &fs::Metadata) -> u64 {
    let Ok(created) = meta.created() else {
        return 0;
    };
    let nanos = match created.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i128) * 1_000_000_000 + i128::from(d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            -((d.as_secs() as i128) * 1_000_000_000 + i128::from(d.subsec_nanos()))
        }
    };
    // 0 is reserved for "unknown"; a file born exactly at the
    // epoch is indistinguishable from unknown, which only
    // loses the reuse guard for that one instant.
    nanos as u64
}

/// Stable file identity for `meta`, or 0 when the platform does
/// not provide one through std. See the module docs for the
/// per-OS sources. Identity is of the link itself (callers pass
/// `symlink_metadata`), so replacing a symlink diffs as a change
/// even when its target is untouched.
pub fn file_id_for_metadata(meta: &fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        mix_file_id_incarnation(meta.dev(), meta.ino(), birth_incarnation(meta))
    }
    #[cfg(windows)]
    {
        // Metadata alone cannot yield the identity on stable
        // Rust (the std accessors are unstable); the path-based
        // FFI in `file_id_for_path` is the Windows source, and
        // `snapshot_entry` routes through it.
        let _ = meta;
        0
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = meta;
        0
    }
}

/// Stable file identity for `path` (link itself, not target),
/// or 0 when unknown/unreadable.
pub fn file_id_for_path(path: &Path) -> u64 {
    #[cfg(windows)]
    {
        windows_file_id(path)
    }
    #[cfg(not(windows))]
    {
        fs::symlink_metadata(path)
            .map(|meta| file_id_for_metadata(&meta))
            .unwrap_or(0)
    }
}

/// Windows identity via `GetFileInformationByHandle`: volume
/// serial + 64-bit file index, the NTFS equivalent of
/// (device, inode). Direct FFI, no crates, mirroring the
/// inotify and NTFS-ACL FFI already in core. Zero desired
/// access + full sharing means this neither needs read
/// permission nor blocks writers; `OPEN_REPARSE_POINT` keeps
/// symlink identity on the link itself.
#[cfg(windows)]
fn windows_file_id(path: &Path) -> u64 {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    #[repr(C)]
    #[derive(Default)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time: [u32; 2],
        last_access_time: [u32; 2],
        last_write_time: [u32; 2],
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *mut c_void,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: *mut c_void,
        ) -> *mut c_void;
        fn GetFileInformationByHandle(
            file: *mut c_void,
            information: *mut ByHandleFileInformation,
        ) -> i32;
        fn CloseHandle(object: *mut c_void) -> i32;
    }

    const FILE_SHARE_ALL: u32 = 0x1 | 0x2 | 0x4; // READ|WRITE|DELETE
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let handle = CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_ALL,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        );
        if handle.is_null() || handle as isize == -1 {
            return 0;
        }
        let mut info = ByHandleFileInformation::default();
        let ok = GetFileInformationByHandle(handle, &mut info);
        CloseHandle(handle);
        if ok == 0 {
            return 0;
        }
        let index = (u64::from(info.file_index_high) << 32) | u64::from(info.file_index_low);
        // NTFS file indexes are likewise reused after deletion;
        // the creation FILETIME distinguishes incarnations.
        let created = (u64::from(info.creation_time[1]) << 32) | u64::from(info.creation_time[0]);
        mix_file_id_incarnation(u64::from(info.volume_serial_number), index, created)
    }
}

/// Build one [`SnapshotEntry`] from metadata already in hand.
/// `is_dir` is the link's own dir-ness: a symlink to a directory
/// is recorded as a non-directory so the walk never descends
/// through it and the differ never treats it as a folder.
pub fn snapshot_entry(path: PathBuf, meta: &fs::Metadata) -> SnapshotEntry {
    let is_dir = meta.is_dir();
    let (modified_unix, modified_nanos) = modified_parts(meta);
    // Windows identity needs the path (handle FFI); Unix reads
    // it from metadata already in hand.
    #[cfg(windows)]
    let file_id = file_id_for_path(&path);
    #[cfg(not(windows))]
    let file_id = file_id_for_metadata(meta);
    SnapshotEntry {
        path,
        is_dir,
        size: if is_dir { 0 } else { meta.len() },
        modified_unix,
        modified_nanos,
        file_id,
    }
}

/// Collect a bounded snapshot of `root`.
///
/// The walk is breadth-deterministic: each directory's children
/// are sorted by file name before descending, and the final
/// entry list is sorted by path, so two walks of an unchanged
/// tree produce byte-identical snapshots (and a truncated walk
/// truncates at the same place every time).
pub fn collect_snapshot(root: &Path, options: SnapshotOptions) -> CollectedSnapshot {
    let options = options.clamped();
    let mut out = CollectedSnapshot {
        root: root.to_path_buf(),
        ..Default::default()
    };

    if options.is_excluded(root) {
        out.pruned_excluded = 1;
        return out;
    }
    let root_meta = match fs::symlink_metadata(root) {
        Ok(meta) => meta,
        Err(e) => {
            out.root_error = Some(e.to_string());
            return out;
        }
    };
    if options.include_root {
        out.entries
            .push(snapshot_entry(root.to_path_buf(), &root_meta));
    }
    if !root_meta.is_dir() {
        // A file (or symlink) as root: the snapshot is just the
        // root record. Not an error — a watched path replaced by
        // a file is exactly what the differ should report.
        return out;
    }
    if options.max_depth == 0 {
        return out;
    }

    // Iterative DFS with an explicit stack of (dir, depth).
    // Children are pushed in reverse sorted order so popping
    // visits them in sorted order.
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut visited_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    while let Some((dir, depth)) = stack.pop() {
        if depth >= options.max_depth {
            continue;
        }
        if !visited_dirs.insert(dir.clone()) {
            continue; // defensive: never read one dir twice
        }
        let read = match fs::read_dir(&dir) {
            Ok(read) => read,
            Err(e) => {
                if dir == root {
                    out.root_error = Some(e.to_string());
                } else {
                    record_error(&mut out, dir.clone(), e.to_string());
                }
                continue;
            }
        };
        out.scanned_dirs += 1;
        let mut children: Vec<PathBuf> = Vec::new();
        for item in read {
            match item {
                Ok(entry) => children.push(entry.path()),
                Err(e) => record_error(&mut out, dir.clone(), e.to_string()),
            }
        }
        children.sort();
        // Record entries in sorted order; collect subdirs to
        // descend afterwards so the cap cuts deterministically.
        let mut subdirs: Vec<PathBuf> = Vec::new();
        for child in children {
            // Prune before the cap check and before stat: an
            // excluded tree must neither truncate the snapshot
            // nor cost a syscall per entry inside it.
            if options.is_excluded(&child) {
                out.pruned_excluded += 1;
                continue;
            }
            if out.entries.len() >= options.max_entries {
                out.truncated = true;
                break;
            }
            let meta = match fs::symlink_metadata(&child) {
                Ok(meta) => meta,
                Err(e) => {
                    // Vanished mid-walk is normal churn, counted
                    // like any other per-entry error.
                    record_error(&mut out, child.clone(), e.to_string());
                    continue;
                }
            };
            let is_symlink = meta.file_type().is_symlink();
            if meta.is_dir() {
                subdirs.push(child.clone());
            } else if is_symlink && fs::metadata(&child).map(|m| m.is_dir()).unwrap_or(false) {
                out.skipped_symlink_dirs += 1;
            }
            out.entries.push(snapshot_entry(child, &meta));
        }
        if out.truncated {
            break;
        }
        if depth + 1 < options.max_depth {
            for sub in subdirs.into_iter().rev() {
                stack.push((sub, depth + 1));
            }
        }
    }

    out.entries.sort_by(|a, b| a.path.cmp(&b.path));
    out.entries.dedup_by(|a, b| a.path == b.path);
    out
}

fn record_error(out: &mut CollectedSnapshot, path: PathBuf, message: String) {
    out.error_count += 1;
    if out.errors.len() < MAX_RECORDED_SNAPSHOT_ERRORS {
        out.errors.push(SnapshotEntryError { path, message });
    }
}

// ---------------------------------------------------------------------
// Background snapshot worker: one thread, coalescing queue.
// ---------------------------------------------------------------------

/// One unit of snapshot work. `id` is caller-chosen and echoed
/// back so stale results (folder closed, superseded request)
/// can be discarded; `tag` is an opaque caller classification
/// (baseline vs poll cycle vs index root) carried through.
#[derive(Debug, Clone)]
pub struct SnapshotJob {
    pub id: u64,
    pub tag: u64,
    pub root: PathBuf,
    pub options: SnapshotOptions,
}

/// A finished [`SnapshotJob`].
#[derive(Debug, Clone)]
pub struct SnapshotResult {
    pub id: u64,
    pub tag: u64,
    pub root: PathBuf,
    pub snapshot: CollectedSnapshot,
}

/// Counters for honest diagnostics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SnapshotWorkerStats {
    pub submitted: u64,
    /// Submissions that replaced a still-queued job for the
    /// same root instead of queueing behind it.
    pub coalesced: u64,
    pub completed: u64,
    /// Jobs whose collection panicked and was reported as a
    /// root error instead of killing the worker thread.
    pub panicked: u64,
}

struct WorkerQueue {
    jobs: std::collections::VecDeque<SnapshotJob>,
    shutdown: bool,
    stats: SnapshotWorkerStats,
}

/// Runs [`collect_snapshot`] jobs on a single background
/// thread, off the UI tick.
///
/// Why one thread with a coalescing queue, not a pool: polling
/// snapshots are background noise by design — one walker keeps
/// disk/CPU contention bounded, and coalescing (a queued job
/// for a root is replaced by a newer submission for the same
/// root) means a slow walk of a huge folder can never build up
/// a backlog of stale cycles behind it. Results arrive on a
/// channel the caller drains with `try_recv` per tick; the
/// caller decides what is stale via job ids.
///
/// Shutdown: [`SnapshotWorker::shutdown`] joins the thread;
/// plain drop closes the queue and detaches, so window close
/// never blocks the UI on a walk already in flight (the walk
/// is entry-capped, so the thread exits promptly after).
pub struct SnapshotWorker {
    queue: std::sync::Arc<(std::sync::Mutex<WorkerQueue>, std::sync::Condvar)>,
    results: std::sync::mpsc::Receiver<SnapshotResult>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl SnapshotWorker {
    /// Spawn the worker thread. Fails only if the OS refuses
    /// the thread; callers then fall back to synchronous
    /// collection (correct, just on the UI tick).
    pub fn spawn() -> std::io::Result<Self> {
        let queue = std::sync::Arc::new((
            std::sync::Mutex::new(WorkerQueue {
                jobs: std::collections::VecDeque::new(),
                shutdown: false,
                stats: SnapshotWorkerStats::default(),
            }),
            std::sync::Condvar::new(),
        ));
        let (tx, rx) = std::sync::mpsc::channel::<SnapshotResult>();
        let worker_queue = queue.clone();
        let thread = std::thread::Builder::new()
            .name("crabby-watch-snapshot".to_string())
            .spawn(move || snapshot_worker_loop(worker_queue, tx))?;
        Ok(Self {
            queue,
            results: rx,
            thread: Some(thread),
        })
    }

    /// Queue a job, replacing any still-queued job for the
    /// same root and tag (the replaced job's result will never
    /// arrive; its id is simply never answered). Same root
    /// under a different tag (an open folder that is also an
    /// index root) queues separately. Returns false after
    /// shutdown.
    pub fn submit(&self, job: SnapshotJob) -> bool {
        let (lock, ready) = &*self.queue;
        let Ok(mut queue) = lock.lock() else {
            return false;
        };
        if queue.shutdown {
            return false;
        }
        queue.stats.submitted += 1;
        if let Some(existing) = queue
            .jobs
            .iter_mut()
            .find(|j| j.root == job.root && j.tag == job.tag)
        {
            *existing = job;
            queue.stats.coalesced += 1;
        } else {
            queue.jobs.push_back(job);
        }
        ready.notify_one();
        true
    }

    /// Non-blocking result drain for the UI tick.
    pub fn try_recv(&self) -> Option<SnapshotResult> {
        self.results.try_recv().ok()
    }

    /// Jobs queued but not yet started.
    pub fn queued(&self) -> usize {
        self.queue.0.lock().map(|q| q.jobs.len()).unwrap_or(0)
    }

    pub fn stats(&self) -> SnapshotWorkerStats {
        self.queue.0.lock().map(|q| q.stats).unwrap_or_default()
    }

    /// Close the queue and join the thread, waiting for any
    /// walk in flight (entry-capped, so bounded).
    pub fn shutdown(mut self) {
        self.close_queue();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }

    fn close_queue(&self) {
        let (lock, ready) = &*self.queue;
        if let Ok(mut queue) = lock.lock() {
            queue.shutdown = true;
            queue.jobs.clear();
            ready.notify_all();
        }
    }
}

impl Drop for SnapshotWorker {
    fn drop(&mut self) {
        // Detach, do not join: window close must not block on a
        // walk in flight. The thread sees the closed queue
        // after its current job and exits on its own.
        self.close_queue();
    }
}

fn snapshot_worker_loop(
    queue: std::sync::Arc<(std::sync::Mutex<WorkerQueue>, std::sync::Condvar)>,
    tx: std::sync::mpsc::Sender<SnapshotResult>,
) {
    let (lock, ready) = &*queue;
    loop {
        let job = {
            let mut guard = match lock.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            loop {
                if guard.shutdown {
                    return;
                }
                if let Some(job) = guard.jobs.pop_front() {
                    break job;
                }
                guard = match ready.wait(guard) {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
            }
        };
        // A panicking walk must not kill the only snapshot
        // thread and silently stop all polling; report it as a
        // root error, which the session turns into a rescan.
        let root = job.root.clone();
        let options = job.options;
        let collected = std::panic::catch_unwind(move || collect_snapshot(&root, options));
        let (snapshot, panicked) = match collected {
            Ok(snapshot) => (snapshot, false),
            Err(_) => (
                CollectedSnapshot {
                    root: job.root.clone(),
                    root_error: Some("snapshot collection panicked".to_string()),
                    ..Default::default()
                },
                true,
            ),
        };
        if let Ok(mut guard) = lock.lock() {
            guard.stats.completed += 1;
            if panicked {
                guard.stats.panicked += 1;
            }
        }
        let result = SnapshotResult {
            id: job.id,
            tag: job.tag,
            root: job.root,
            snapshot,
        };
        if tx.send(result).is_err() {
            return; // receiver gone; nothing left to serve
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::watch_coalesce::{diff_snapshots, Change};
    use std::io::Write;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-watch-snapshot-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(path: &Path, bytes: &[u8]) {
        let mut f = fs::File::create(path).unwrap();
        f.write_all(bytes).unwrap();
    }

    #[test]
    fn listing_snapshot_is_root_plus_children_sorted() {
        let dir = temp_dir("listing");
        write(&dir.join("b.txt"), b"bb");
        write(&dir.join("a.txt"), b"a");
        fs::create_dir(dir.join("sub")).unwrap();
        write(&dir.join("sub").join("deep.txt"), b"deep");

        let snap = collect_snapshot(&dir, SnapshotOptions::listing());
        assert!(!snap.truncated);
        assert!(snap.root_error.is_none());
        let paths: Vec<PathBuf> = snap.entries.iter().map(|e| e.path.clone()).collect();
        let mut sorted = paths.clone();
        sorted.sort();
        assert_eq!(paths, sorted);
        // Root + 3 children; the grandchild is below depth 1.
        assert_eq!(snap.entries.len(), 4);
        assert!(!paths.contains(&dir.join("sub").join("deep.txt")));
        let a = snap
            .entries
            .iter()
            .find(|e| e.path == dir.join("a.txt"))
            .unwrap();
        assert_eq!(a.size, 1);
        assert!(!a.is_dir);
        assert!(a.modified_unix > 0);
        #[cfg(unix)]
        assert_ne!(a.file_id, 0, "unix inode identity must be present");
        let sub = snap
            .entries
            .iter()
            .find(|e| e.path == dir.join("sub"))
            .unwrap();
        assert!(sub.is_dir);
        assert_eq!(sub.size, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recursive_snapshot_walks_to_depth_and_caps() {
        let dir = temp_dir("recursive");
        fs::create_dir_all(dir.join("a").join("b").join("c")).unwrap();
        write(&dir.join("a").join("b").join("c").join("leaf.txt"), b"x");
        write(&dir.join("a").join("mid.txt"), b"y");

        let deep = collect_snapshot(&dir, SnapshotOptions::recursive(8, 1000));
        assert!(deep.entries.iter().any(|e| e.path.ends_with("leaf.txt")));
        assert_eq!(deep.scanned_dirs, 4);

        let shallow = collect_snapshot(&dir, SnapshotOptions::recursive(2, 1000));
        assert!(!shallow.entries.iter().any(|e| e.path.ends_with("leaf.txt")));

        // Cap: truncation is flagged, never silent, and the
        // retained prefix is deterministic across walks.
        let capped1 = collect_snapshot(&dir, SnapshotOptions::recursive(8, 3));
        let capped2 = collect_snapshot(&dir, SnapshotOptions::recursive(8, 3));
        assert!(capped1.truncated && capped1.is_partial());
        assert_eq!(capped1.entries.len(), 3);
        assert_eq!(capped1.entries, capped2.entries);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exclusions_prune_before_cap_and_never_descend() {
        let dir = temp_dir("exclusions");
        fs::create_dir_all(dir.join("cache").join("deep")).unwrap();
        for i in 0..20 {
            write(&dir.join("cache").join(format!("blob{i}.bin")), b"x");
        }
        write(&dir.join("cache").join("deep").join("leaf.bin"), b"x");
        write(&dir.join("index.db"), b"db");
        write(&dir.join("keep.txt"), b"keep");
        fs::create_dir(dir.join("docs")).unwrap();
        write(&dir.join("docs").join("note.txt"), b"note");

        // Cap of 5 would truncate on cache blobs alone without
        // pruning; with exclusions the whole real tree fits.
        let options = SnapshotOptions::recursive(8, 5)
            .with_exclusions(vec![dir.join("cache"), dir.join("index.db")]);
        let snap = collect_snapshot(&dir, options);
        assert!(!snap.truncated, "excluded tree must not eat the cap");
        assert_eq!(snap.pruned_excluded, 2, "cache dir + index.db");
        assert!(snap.entries.iter().any(|e| e.path.ends_with("keep.txt")));
        assert!(snap.entries.iter().any(|e| e.path.ends_with("note.txt")));
        assert!(!snap
            .entries
            .iter()
            .any(|e| e.path.starts_with(dir.join("cache"))));
        // Only root + docs were read; cache was never descended.
        assert_eq!(snap.scanned_dirs, 2);

        // Churn inside the exclusion diffs to nothing.
        let before = collect_snapshot(
            &dir,
            SnapshotOptions::recursive(8, 1000).with_exclusions(vec![dir.join("cache")]),
        );
        write(&dir.join("cache").join("new-blob.bin"), b"churn");
        let after = collect_snapshot(
            &dir,
            SnapshotOptions::recursive(8, 1000).with_exclusions(vec![dir.join("cache")]),
        );
        assert!(diff_snapshots(&before.entries, &after.entries)
            .changes
            .is_empty());

        // Excluding the root itself: empty snapshot, not an error.
        let root_gone = collect_snapshot(
            &dir,
            SnapshotOptions::recursive(8, 1000).with_exclusions(vec![dir.clone()]),
        );
        assert!(root_gone.entries.is_empty());
        assert!(root_gone.root_error.is_none());
        assert_eq!(root_gone.pruned_excluded, 1);

        // Nested/duplicate exclusions are harmless.
        let dup = collect_snapshot(
            &dir,
            SnapshotOptions::recursive(8, 1000).with_exclusions(vec![
                dir.join("cache"),
                dir.join("cache").join("deep"),
                dir.join("cache"),
            ]),
        );
        assert!(!dup.truncated);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_root_and_file_root_are_honest() {
        let dir = temp_dir("roots");
        let missing = collect_snapshot(&dir.join("nope"), SnapshotOptions::listing());
        assert!(missing.root_error.is_some());
        assert!(missing.entries.is_empty());
        assert!(missing.is_partial());

        let file = dir.join("plain.txt");
        write(&file, b"hi");
        let snap = collect_snapshot(&file, SnapshotOptions::listing());
        assert!(snap.root_error.is_none());
        assert_eq!(snap.entries.len(), 1);
        assert_eq!(snap.entries[0].path, file);
        assert!(!snap.entries[0].is_dir);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_dirs_are_recorded_not_followed() {
        let dir = temp_dir("symlink");
        let real = dir.join("real");
        fs::create_dir(&real).unwrap();
        write(&real.join("inside.txt"), b"z");
        std::os::unix::fs::symlink(&real, dir.join("link")).unwrap();
        // A self-loop symlink must not hang or error the walk.
        std::os::unix::fs::symlink(&dir, dir.join("loop")).unwrap();

        let snap = collect_snapshot(&dir, SnapshotOptions::recursive(8, 1000));
        assert!(snap.root_error.is_none());
        assert_eq!(snap.skipped_symlink_dirs, 2);
        let link = snap
            .entries
            .iter()
            .find(|e| e.path == dir.join("link"))
            .unwrap();
        assert!(!link.is_dir, "symlink recorded as non-dir");
        // inside.txt appears once (via real/), never via link/.
        let inside: Vec<_> = snap
            .entries
            .iter()
            .filter(|e| e.path.ends_with("inside.txt"))
            .collect();
        assert_eq!(inside.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_id_is_stable_and_distinct() {
        let dir = temp_dir("ids");
        write(&dir.join("one.txt"), b"1");
        write(&dir.join("two.txt"), b"2");
        let id1 = file_id_for_path(&dir.join("one.txt"));
        let id1_again = file_id_for_path(&dir.join("one.txt"));
        let id2 = file_id_for_path(&dir.join("two.txt"));
        assert_eq!(id1, id1_again);
        #[cfg(unix)]
        {
            assert_ne!(id1, 0);
            assert_ne!(id1, id2);
        }
        assert_eq!(file_id_for_path(&dir.join("missing")), 0);
        // Mixer: device matters, zero is never produced.
        assert_ne!(mix_file_id(1, 42), mix_file_id(2, 42));
        assert_ne!(mix_file_id(0, 0), 0);
        // Inode reuse: same (device, inode), new incarnation
        // (birth time) must not pair as the same file.
        assert_ne!(
            mix_file_id_incarnation(1, 42, 1_700_000_000_000_000_000),
            mix_file_id_incarnation(1, 42, 1_700_000_001_000_000_000)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn collected_snapshots_diff_into_changes_end_to_end() {
        let dir = temp_dir("diff");
        write(&dir.join("keep.txt"), b"same");
        write(&dir.join("edit.txt"), b"before");
        write(&dir.join("gone.txt"), b"bye");
        write(&dir.join("old-name.txt"), b"rename me");
        let before = collect_snapshot(&dir, SnapshotOptions::listing());

        write(&dir.join("edit.txt"), b"after, longer");
        fs::remove_file(dir.join("gone.txt")).unwrap();
        write(&dir.join("new.txt"), b"hello");
        fs::rename(dir.join("old-name.txt"), dir.join("new-name.txt")).unwrap();
        let after = collect_snapshot(&dir, SnapshotOptions::listing());

        let diff = diff_snapshots(&before.entries, &after.entries);
        assert!(!diff.truncated);
        assert!(diff.changes.contains(&Change::ContentModified {
            path: dir.join("edit.txt")
        }));
        assert!(diff.changes.contains(&Change::Deleted {
            path: dir.join("gone.txt"),
            is_dir: false
        }));
        assert!(diff.changes.contains(&Change::Created {
            path: dir.join("new.txt"),
            is_dir: false
        }));
        #[cfg(unix)]
        assert!(
            diff.changes.contains(&Change::Renamed {
                from: dir.join("old-name.txt"),
                to: dir.join("new-name.txt"),
                is_dir: false
            }),
            "inode identity must pair the rename: {:?}",
            diff.changes
        );
        assert!(!diff
            .changes
            .iter()
            .any(|c| c.path() == dir.join("keep.txt")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unchanged_tree_diffs_empty() {
        let dir = temp_dir("unchanged");
        write(&dir.join("a.txt"), b"a");
        fs::create_dir(dir.join("sub")).unwrap();
        let one = collect_snapshot(&dir, SnapshotOptions::recursive(4, 100));
        let two = collect_snapshot(&dir, SnapshotOptions::recursive(4, 100));
        assert_eq!(one.entries, two.entries);
        assert!(diff_snapshots(&one.entries, &two.entries)
            .changes
            .is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    fn recv_result(worker: &SnapshotWorker) -> SnapshotResult {
        for _ in 0..200 {
            if let Some(result) = worker.try_recv() {
                return result;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("snapshot result within 2s");
    }

    #[test]
    fn background_worker_collects_off_thread() {
        let dir = temp_dir("worker");
        write(&dir.join("a.txt"), b"a");
        let worker = SnapshotWorker::spawn().unwrap();
        assert!(worker.submit(SnapshotJob {
            id: 7,
            tag: 3,
            root: dir.clone(),
            options: SnapshotOptions::listing(),
        }));
        let result = recv_result(&worker);
        assert_eq!(result.id, 7);
        assert_eq!(result.tag, 3);
        assert_eq!(result.root, dir);
        assert!(result
            .snapshot
            .entries
            .iter()
            .any(|e| e.path == dir.join("a.txt")));
        let stats = worker.stats();
        assert_eq!(stats.submitted, 1);
        assert_eq!(stats.completed, 1);
        worker.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn background_worker_coalesces_queued_jobs_per_root() {
        let dir = temp_dir("worker-coalesce");
        // Deterministic queue-level test: a worker with no
        // thread draining it, so submissions stay queued and
        // coalescing is exact, not a race against the walker.
        let (_tx, rx) = std::sync::mpsc::channel::<SnapshotResult>();
        let worker = SnapshotWorker {
            queue: std::sync::Arc::new((
                std::sync::Mutex::new(WorkerQueue {
                    jobs: std::collections::VecDeque::new(),
                    shutdown: false,
                    stats: SnapshotWorkerStats::default(),
                }),
                std::sync::Condvar::new(),
            )),
            results: rx,
            thread: None,
        };
        for id in 1..=3u64 {
            assert!(worker.submit(SnapshotJob {
                id,
                tag: 0,
                root: dir.clone(),
                options: SnapshotOptions::listing(),
            }));
        }
        // Same root, different tag: queues separately (an open
        // folder that is also an index root).
        assert!(worker.submit(SnapshotJob {
            id: 4,
            tag: 1,
            root: dir.clone(),
            options: SnapshotOptions::listing(),
        }));
        assert_eq!(worker.queued(), 2);
        let stats = worker.stats();
        assert_eq!(stats.submitted, 4);
        assert_eq!(stats.coalesced, 2);
        {
            let queue = worker.queue.0.lock().unwrap();
            let ids: Vec<u64> = queue.jobs.iter().map(|j| j.id).collect();
            assert_eq!(ids, vec![3, 4], "newest job per root+tag survives");
        }
        drop(worker);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn background_worker_reports_missing_root_not_death() {
        let dir = temp_dir("worker-missing");
        let worker = SnapshotWorker::spawn().unwrap();
        assert!(worker.submit(SnapshotJob {
            id: 1,
            tag: 0,
            root: dir.join("nope"),
            options: SnapshotOptions::listing(),
        }));
        let result = recv_result(&worker);
        assert!(result.snapshot.root_error.is_some());
        // Thread still alive for the next job.
        write(&dir.join("b.txt"), b"b");
        assert!(worker.submit(SnapshotJob {
            id: 2,
            tag: 0,
            root: dir.clone(),
            options: SnapshotOptions::listing(),
        }));
        assert_eq!(recv_result(&worker).id, 2);
        worker.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }
}
