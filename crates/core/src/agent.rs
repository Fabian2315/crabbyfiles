//! Safe typed semantic API for agents (AI assistants, scripts, plugins).
//!
//! This is the *only* surface an untrusted or semi-trusted agent should
//! drive. Instead of handing an agent raw paths plus the full [`crate::ops`]
//! toolbox, the host constructs an [`Agent`] with an explicit
//! [`AgentPolicy`] and the agent submits typed [`AgentRequest`] values.
//! Every request is validated against the policy before anything touches
//! the disk, every attempt (allowed, denied, dry-run, failed) is written
//! to an audit log, and every mutation records an inverse action so it
//! can be undone (and redone).
//!
//! Safety properties, by construction:
//!
//! - **Deny by default.** No granted roots means no access at all. A path
//!   is usable only when its canonical form lies inside a granted root.
//!   `..` traversal and symlinks that escape a root are denied, including
//!   symlinks buried inside a folder being copied.
//! - **Read-only is real.** A [`Access::ReadOnly`] root can be listed,
//!   searched, stat'ed and read, never mutated. When roots nest, the
//!   longest (most specific) matching root decides, so a read-only
//!   subfolder inside a read-write root stays read-only.
//! - **No destructive verbs.** There is no permanent-delete request and
//!   no overwrite conflict policy ([`AgentConflict`] has no `Overwrite`
//!   variant). Deletion is trash-only, and trash itself needs the
//!   separate `allow_trash` grant. The granted roots themselves can
//!   never be moved, renamed, or trashed.
//! - **Bounded work.** Listings, search walks/results, file reads, and
//!   copies all have policy caps, checked *before* the operation runs.
//! - **Content search is opt-in.** Name search is allowed under a read
//!   grant; `content:` phrases (which read file bodies) additionally
//!   need `allow_content_search`.
//! - **Dry-run plans.** [`Agent::plan`] runs the full validation and
//!   describes the effect without mutating anything, so a host UI can
//!   show an approval prompt for exactly what would happen.
//! - **Audit + undo.** [`Agent::audit_log`] records actor, request kind,
//!   paths, and outcome for every attempt. With
//!   [`AgentPolicy::with_audit_file`] the trail is also persisted as a
//!   hash-chained, fsynced, head-anchored append-only log
//!   (`foundation::audit`; see `docs/AGENT_AUDIT_PERSISTENCE.md`) whose
//!   sequence continues across sessions, and sink failures fail closed
//!   instead of being swallowed. Mutations push an inverse onto the undo stack;
//!   undoing a copy trashes the copy rather than deleting it, so a
//!   mistaken undo is itself recoverable.
//!
//! Non-goals: this is not an OS sandbox. Code running in-process with
//! direct filesystem access can bypass it; the API protects against a
//! *requesting* agent (model, script, plugin) that only has this
//! surface. Validation and execution are not atomic, so a hostile local
//! process racing symlink swaps (TOCTOU) is out of scope.
//!
//! See `docs/AGENT_API.md` for the full guide.

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use foundation::audit::{Anchor as AuditAnchor, AuditConfig, AuditRecord, PersistentAuditLog};

use crate::entry::{list_directory, now_unix, Entry};
use crate::ops::{copy_path, move_path, rename_path, ConflictPolicy, OpError};
use crate::search::{
    parse_query, read_text_file, text_matches_phrases, IndexEntry, MAX_CONTENT_BYTES,
};

/// Access level granted for one root directory: the shared suite
/// [`crabby_agent_types::PermissionLevel`] under its historical name.
/// File grants use `Deny` (explicit carve-out inside a broader grant),
/// `ReadOnly`, and `ReadWrite`; `Operator`/`Admin` also satisfy
/// `ReadWrite` if a host grants them.
pub type Access = crabby_agent_types::PermissionLevel;

/// Shared plan/audit/error vocabulary (crabby-agent-types),
/// re-exported under the historical names.
pub type AgentPlan = crabby_agent_types::Plan;
pub use crabby_agent_types::{AgentError, AuditEntry, AuditOutcome, SessionQuota};

/// One granted root directory. Construct via [`AgentPolicy`] helpers or
/// directly; the path is canonicalized when the [`Agent`] is created and
/// must exist and be a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootGrant {
    pub path: PathBuf,
    pub access: Access,
}

/// What to do when a copy/move destination already exists.
///
/// Deliberately has **no `Overwrite` variant**: an agent can never
/// destroy an existing file through this API. The host can still do so
/// through [`crate::ops`] after explicit user approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AgentConflict {
    /// Fail with [`AgentError::Conflict`]. The default.
    #[default]
    Fail,
    /// Leave the destination alone; report `dest: None`.
    Skip,
    /// Pick a free name like `file (1).txt`.
    Rename,
}

impl AgentConflict {
    fn to_ops(self) -> ConflictPolicy {
        match self {
            AgentConflict::Fail => ConflictPolicy::Fail,
            AgentConflict::Skip => ConflictPolicy::Skip,
            AgentConflict::Rename => ConflictPolicy::Rename,
        }
    }
}

/// Policy bounding everything an [`Agent`] may do. Build with
/// [`AgentPolicy::read_only`] / [`AgentPolicy::read_write`], add roots
/// with [`AgentPolicy::grant`], then tune caps with the `with_*` methods.
#[derive(Debug, Clone)]
pub struct AgentPolicy {
    pub roots: Vec<RootGrant>,
    /// Separate grant for trash (the only deletion verb). Default false.
    pub allow_trash: bool,
    /// Allow `content:` search phrases, which read file bodies.
    /// Default false.
    pub allow_content_search: bool,
    /// Cap on entries returned by one list/search. Default 1,000.
    pub max_entries: usize,
    /// Cap on filesystem entries visited by one search walk.
    /// Default 50,000.
    pub max_search_visited: usize,
    /// Cap on total bytes one copy may move. Default 1 GiB.
    pub max_copy_bytes: u64,
    /// Cap on files one copy may move. Default 10,000.
    pub max_copy_files: u64,
    /// Cap on bytes returned by one text read. Default 1 MiB.
    pub max_read_bytes: usize,
    /// Optional persistent audit sink: a hash-chained, fsynced,
    /// head-anchored append-only log (`foundation::audit`). Keep it
    /// outside the granted roots so the agent cannot tamper with its
    /// own trail (enforced at construction). A sibling
    /// `<audit_file>.head` anchor file is maintained beside it.
    pub audit_file: Option<PathBuf>,
    /// Host override: allow reading credential-named files (`.env`,
    /// `*.pem`, `id_rsa*`, ...) that are denied by default even under
    /// a read grant. Default false.
    pub allow_sensitive_read: bool,
    /// Per-session request/mutation caps and optional grant expiry.
    pub quota: SessionQuota,
    /// In-memory audit retention cap (oldest entries dropped, `seq`
    /// keeps increasing). Default 10,000; 0 = unbounded. The JSONL
    /// sink, when configured, still receives every entry.
    pub max_audit_entries: usize,
    /// Durability/rotation tunables for `audit_file`.
    pub audit_config: AuditConfig,
}

impl Default for AgentPolicy {
    fn default() -> Self {
        AgentPolicy {
            roots: Vec::new(),
            allow_trash: false,
            allow_content_search: false,
            max_entries: 1_000,
            max_search_visited: 50_000,
            max_copy_bytes: 1 << 30,
            max_copy_files: 10_000,
            max_read_bytes: 1 << 20,
            audit_file: None,
            allow_sensitive_read: false,
            quota: SessionQuota::default(),
            max_audit_entries: 10_000,
            audit_config: AuditConfig::default(),
        }
    }
}

impl AgentPolicy {
    /// Policy granting read-only access to one root.
    pub fn read_only(root: impl Into<PathBuf>) -> AgentPolicy {
        AgentPolicy::default().grant(root, Access::ReadOnly)
    }

    /// Policy granting read-write access to one root. Trash still needs
    /// [`AgentPolicy::with_trash`].
    pub fn read_write(root: impl Into<PathBuf>) -> AgentPolicy {
        AgentPolicy::default().grant(root, Access::ReadWrite)
    }

    pub fn grant(mut self, root: impl Into<PathBuf>, access: Access) -> AgentPolicy {
        self.roots.push(RootGrant {
            path: root.into(),
            access,
        });
        self
    }

    pub fn with_trash(mut self, allow: bool) -> AgentPolicy {
        self.allow_trash = allow;
        self
    }

    pub fn with_content_search(mut self, allow: bool) -> AgentPolicy {
        self.allow_content_search = allow;
        self
    }

    pub fn with_sensitive_read(mut self, allow: bool) -> AgentPolicy {
        self.allow_sensitive_read = allow;
        self
    }

    pub fn with_quota(mut self, quota: SessionQuota) -> AgentPolicy {
        self.quota = quota;
        self
    }

    /// Grant expiry: every request at/after `unix_time` is `Expired`.
    pub fn with_expiry(mut self, unix_time: i64) -> AgentPolicy {
        self.quota.expires_at_unix = Some(unix_time);
        self
    }

    pub fn with_audit_file(mut self, path: impl Into<PathBuf>) -> AgentPolicy {
        self.audit_file = Some(path.into());
        self
    }

    pub fn with_audit_config(mut self, config: AuditConfig) -> AgentPolicy {
        self.audit_config = config;
        self
    }

    pub fn with_limits(
        mut self,
        max_entries: usize,
        max_search_visited: usize,
        max_copy_bytes: u64,
        max_copy_files: u64,
        max_read_bytes: usize,
    ) -> AgentPolicy {
        self.max_entries = max_entries;
        self.max_search_visited = max_search_visited;
        self.max_copy_bytes = max_copy_bytes;
        self.max_copy_files = max_copy_files;
        self.max_read_bytes = max_read_bytes;
        self
    }
}

/// One typed request from an agent. There is intentionally no variant
/// for permanent deletion, overwriting, executing programs, or writing
/// arbitrary file contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentRequest {
    /// List a directory (non-recursive), sorted by name.
    List {
        path: PathBuf,
        include_hidden: bool,
        /// Requested cap; the policy cap still applies.
        limit: Option<usize>,
    },
    /// Metadata for one path.
    Stat { path: PathBuf },
    /// Recursive name search under `root` using the CrabbyFiles query
    /// syntax (`ext:pdf`, `size:>1mb`, `!draft`, ...). `content:`
    /// phrases need the content-search grant.
    Search {
        root: PathBuf,
        query: String,
        include_hidden: bool,
        limit: Option<usize>,
    },
    /// Read a text file, capped by policy. Lossy UTF-8; `truncated`
    /// in the response says whether the cap cut the file.
    ReadText {
        path: PathBuf,
        max_bytes: Option<usize>,
    },
    /// SHA-256 of one regular file (streamed, never loaded
    /// whole), capped by the policy copy-byte limit so hashing
    /// cannot be used as unbounded disk work. Credential-named
    /// files are denied like reads: a hash is a content oracle.
    Hash { path: PathBuf },
    /// Recursive folder totals (files/dirs/symlinks/bytes)
    /// without returning entries. Denied, credential-named, and
    /// (unless asked) hidden subtrees are skipped and counted
    /// in `skipped`; symlinked dirs are never descended. The
    /// walk is capped by the search-visited policy limit and
    /// reports `truncated` instead of silently undercounting.
    Usage { path: PathBuf, include_hidden: bool },
    /// Copy a file or folder tree to the full destination path
    /// (including the new name). The destination parent must exist.
    Copy {
        src: PathBuf,
        dest: PathBuf,
        conflict: AgentConflict,
    },
    /// Move a file or folder tree to the full destination path.
    Move {
        src: PathBuf,
        dest: PathBuf,
        conflict: AgentConflict,
    },
    /// Rename in place; `new_name` must be a bare file name.
    Rename { path: PathBuf, new_name: String },
    /// Plan an explicit-mapping batch rename (Leap-11,
    /// read-only): validates chains/cycles/collisions and
    /// returns the ordered plan without touching anything.
    /// Each entry is `(path, new_name)` with a bare file name.
    /// Execution stays with the host/GUI, which owns the
    /// journal; the agent verb is preview-only by design.
    BatchRenamePlan { renames: Vec<(PathBuf, String)> },
    /// Create one directory; its parent must exist.
    CreateDir { path: PathBuf },
    /// Create a checksum manifest in a folder (Leap-8):
    /// bounded recursive hashing of every regular file with
    /// `algorithm` (SHA-256 unless explicitly named; weak
    /// algorithms only when named, and labelled weak in the
    /// response), written under the algorithm's conventional
    /// name (`SHA256SUMS`, `B2SUMS`, `MD5SUMS`,
    /// `checksums.sfv`, ...) in GNU/SFV format. A bounded
    /// write, gated
    /// like the other mutations: the folder must be in a
    /// read-write root, an existing manifest is never
    /// overwritten, and a truncated (partial-coverage) build
    /// writes nothing. Credential-named and denied-subtree
    /// entries are excluded and counted as skipped, never
    /// hashed into the manifest. Undoable (the manifest is
    /// trashed, never permanently deleted).
    ChecksumCreate {
        path: PathBuf,
        include_hidden: bool,
        algorithm: crate::checksum::ChecksumAlg,
    },
    /// Verify a folder against its checksum manifest
    /// (Leap-8, read-only). `path` is either the folder
    /// (conventional manifest name probed inside it) or the
    /// manifest file itself. Malformed/unsafe lines and
    /// credential-named or denied-subtree entries count as
    /// failures and are never hashed, so a manifest cannot
    /// become a content oracle.
    ChecksumVerify { path: PathBuf },
    /// Find duplicate files under a folder (Leap-9, read-only):
    /// size pre-filter, then SHA-256, grouped with a keep/remove
    /// plan under `rule`. Returns the plan preview only — nothing
    /// is removed; an agent that wants cleanup trashes individual
    /// `remove` paths through the trash verb (separate grant,
    /// undoable), so there is still no bulk-delete verb.
    /// Credential-named, denied-subtree, and (unless asked)
    /// hidden copies are excluded and counted, never disclosed;
    /// a group left with fewer than two visible copies is dropped.
    DuplicatesFind {
        path: PathBuf,
        include_hidden: bool,
        rule: crate::dup_plan::KeepRule,
    },
    /// Plan duplicate detection under a folder (Leap-12,
    /// read-only): metadata-only size+name pre-grouping with a
    /// hash-tier escalation schedule, keeper policy, reclaimable
    /// vs potential accounting, and delete-safety gates
    /// (`crate::dup_detect`). No file content is read and nothing
    /// is removed; groups are pending until a host runs the
    /// scheduled hashes (or `DuplicatesFind`). Credential-named,
    /// denied-subtree, and (unless asked) hidden entries are
    /// excluded before planning and counted, never named;
    /// symlinks escaping the grant are excluded entirely, visible
    /// symlinks are reported as excluded candidates, never
    /// followed or grouped. `limit` caps returned groups.
    DuplicatesDetectPlan {
        path: PathBuf,
        include_hidden: bool,
        keeper: crate::dup_detect::KeeperPolicy,
        limit: Option<usize>,
    },
    /// Storage analytics for a folder (Leap-10, read-only):
    /// per-folder rollup, category/extension breakdown, largest
    /// and stale files, from one bounded metadata-only walk
    /// (`crate::storage`). Credential-named, denied-subtree, and
    /// (unless asked) hidden entries are excluded before
    /// counting, so their names and sizes never enter the
    /// numbers; symlinks are never followed and a link whose
    /// target escapes the grant (or is credential-named) is
    /// excluded entirely. `stale_days` sets the stale horizon
    /// (default 365); `limit` caps each returned list, with the
    /// policy cap still applying. Nothing is removed or written:
    /// cleanup stays with the trash verb, one path at a time.
    StorageAnalyze {
        path: PathBuf,
        include_hidden: bool,
        stale_days: Option<u32>,
        limit: Option<usize>,
    },
    /// Plan an organize-by-rules run under a folder (Leap-13,
    /// read-only): validated rules, collision analysis against
    /// the visible snapshot, chain/cycle ordering, dry-run diff,
    /// undo plan and confirmation token
    /// (`crate::organize_plan`). Nothing is moved; execution
    /// stays with the host after confirmation, or with the
    /// individual move verb. Destination templates are relative
    /// to `path` and cannot traverse out of it. Credential-named,
    /// denied-subtree, and (unless asked) hidden entries are
    /// excluded before planning and counted, never named;
    /// candidates are files only, symlinks are never planned as moves and a link escaping
    /// the grant is excluded entirely. `limit` caps listed moves.
    OrganizePlan {
        path: PathBuf,
        include_hidden: bool,
        rules: Vec<crate::organize_plan::OrganizeRuleSpec>,
        collision: crate::organize_plan::OrganizeCollision,
        limit: Option<usize>,
    },
    /// Plan a transfer of a folder tree into a destination folder
    /// (Leap-14, read-only): batch conflict pre-resolution against
    /// the destination snapshot, worker-lane scheduling with
    /// optional bandwidth ETAs, checkpoint offsets and a
    /// verification plan (`crate::transfer_plan`). Nothing is
    /// copied; execution stays with the host after confirmation,
    /// or with the individual copy verb. Both folders must exist
    /// inside the grant (read-only suffices: this is a preview)
    /// and neither may contain the other. Credential-named,
    /// denied-subtree, and (unless asked) hidden entries are
    /// excluded on both sides before planning and counted, never
    /// named, so a sensitive destination file cannot be probed
    /// through conflict results; symlinks are never planned as
    /// copies and a link escaping the grant is excluded entirely.
    /// `workers`/`bandwidth_bps` are clamped/validated; `limit`
    /// caps listed entries.
    TransferPlan {
        path: PathBuf,
        dest: PathBuf,
        include_hidden: bool,
        conflict: crate::transfer_plan::TransferConflict,
        verify: crate::transfer_plan::VerifyMode,
        workers: Option<usize>,
        bandwidth_bps: Option<u64>,
        limit: Option<usize>,
    },
    /// Plan a cleanup under a folder (read-only preview over
    /// `crate::cleanup`): temporary/cache/old-log/installer/
    /// old-large/empty/broken-link candidates with honest
    /// hard-link reclaimable accounting and a report
    /// fingerprint a host can bind confirmation to. Nothing
    /// is trashed; execution stays with the host/GUI plan
    /// executor, or with the individual trash verb (separate
    /// grant, undoable), so there is still no bulk-delete
    /// verb. `categories` optionally restricts the returned
    /// candidates/totals to those categories (empty = all).
    /// Credential-named, denied-subtree, Windows-unsafe, and
    /// (unless asked) hidden entries are excluded during the
    /// walk and counted only, never named; a symlink whose
    /// target escapes the grant, lands in a denied subtree,
    /// or is credential-named is excluded entirely, and a
    /// broken link is shown only when its lexical target
    /// stays inside the grant. `limit` caps listed candidates
    /// (totals stay complete for the scanned portion).
    CleanupPlan {
        path: PathBuf,
        include_hidden: bool,
        categories: Vec<crate::cleanup::CleanupCategory>,
        limit: Option<usize>,
    },
    /// Read-only status of a persisted search-index file inside
    /// a granted root (the file the Explorer index/cache dialog
    /// manages). Counts only: indexed root paths are never
    /// disclosed, only how many roots the index covers.
    IndexStatus { path: PathBuf },
    /// Read-only list of saved searches / collections in a
    /// library sidecar file inside a granted root. Names,
    /// queries, and root counts; root paths stay undisclosed.
    SavedSearches { path: PathBuf },
    /// Read-only property snapshot for one path inside the
    /// grant (Explorer Properties dialog model): kind, size,
    /// dates, mode, link state, embedded-tag format/fields.
    /// Credential-named paths are refused like reads.
    Properties { path: PathBuf },
    /// Read-only folder customization for one folder inside
    /// the grant (Windows `desktop.ini` + KDE `.directory`
    /// merged, `crate::folder_custom`): display name/tooltip
    /// (resource references reported, never resolved), icon
    /// reference classified without loading it, folder type
    /// and flags, parse diagnostics. Symlinked customization
    /// files are refused, never followed.
    FolderCustomization { path: PathBuf },
    /// Read-only preview-handler document for one file:
    /// handler identity, capped lines/fields. The core
    /// handlers redact private-key material before lines
    /// exist; credential-named paths are refused outright.
    Preview {
        path: PathBuf,
        max_lines: Option<usize>,
    },
    /// Read-only status of a trash root directory inside the
    /// grant: item/size stats, structural health counts, and
    /// how many items a retention prune would take. Counts
    /// only: original names/paths are never disclosed.
    TrashStatus {
        path: PathBuf,
        max_age_days: Option<i64>,
    },
    /// Read-only drop validation (keyboard-drag / drag-drop
    /// planner): which sources may drop into `dest` under
    /// `effect`, and why the rest were rejected. Nothing is
    /// copied, moved, or linked.
    DropPlan {
        sources: Vec<PathBuf>,
        dest: PathBuf,
        effect: crate::drag_drop::DropEffect,
    },
    /// Read-only folder comparison (Explorer Compare/Sync dialog
    /// model, `crate::folder_compare`): both roots inside the
    /// grant, neither containing the other. Entries whose
    /// relative path touches a credential-named component are
    /// excluded and counted, never named; `limit` caps listed
    /// difference entries (summary counts stay exact).
    CompareFolders {
        left: PathBuf,
        right: PathBuf,
        hash: crate::folder_compare::FolderHashMode,
        include_hidden: bool,
        limit: Option<usize>,
    },
    /// Read-only sync plan over a fresh comparison: the exact
    /// copy/delete/conflict/skip actions a mode would take.
    /// Nothing is copied or deleted; execution stays with the
    /// host/GUI after confirmation. Same exclusion rules as
    /// `CompareFolders`.
    SyncPlan {
        left: PathBuf,
        right: PathBuf,
        mode: crate::folder_compare::FolderSyncMode,
        hash: crate::folder_compare::FolderHashMode,
        include_hidden: bool,
        limit: Option<usize>,
    },
    /// Read-only filename-portability audit of one folder tree
    /// (`crate::namecheck`): issue tags, names, and safe-rename
    /// suggestions. Credential-named entries are excluded and
    /// counted, never named; nothing is renamed.
    NameAudit { path: PathBuf, limit: Option<usize> },
    /// Read-only broken/looping link scan of one folder tree
    /// (`crate::links`): problem links with stored/final
    /// targets. Credential-named links and links whose target
    /// is credential-named are excluded and counted, never
    /// named; nothing is repointed or removed.
    LinkScan { path: PathBuf, limit: Option<usize> },
    /// Read-only status of an operation-journal file inside a
    /// granted root (the file the Explorer journal dialog
    /// manages, `crate::opjournal`). Counts and recent
    /// transaction metadata only: recorded paths and labels are
    /// never disclosed, and a transaction touching a
    /// credential-named path is excluded from the list and
    /// counted. Recovery/undo execution stays with the host/GUI.
    JournalStatus { path: PathBuf, limit: Option<usize> },
    /// Move to the agent trash. Needs the trash grant. Undoable.
    Trash { path: PathBuf },
    /// Undo the most recent mutation by this agent.
    Undo,
    /// Redo the most recently undone mutation.
    Redo,
}

impl AgentRequest {
    /// Stable machine-readable kind name, used in the audit log.
    pub fn kind(&self) -> &'static str {
        match self {
            AgentRequest::List { .. } => "list",
            AgentRequest::Stat { .. } => "stat",
            AgentRequest::Search { .. } => "search",
            AgentRequest::ReadText { .. } => "read_text",
            AgentRequest::Hash { .. } => "hash",
            AgentRequest::Usage { .. } => "usage",
            AgentRequest::Copy { .. } => "copy",
            AgentRequest::Move { .. } => "move",
            AgentRequest::Rename { .. } => "rename",
            AgentRequest::BatchRenamePlan { .. } => "batch_rename_plan",
            AgentRequest::CreateDir { .. } => "create_dir",
            AgentRequest::ChecksumCreate { .. } => "checksum_create",
            AgentRequest::ChecksumVerify { .. } => "checksum_verify",
            AgentRequest::DuplicatesFind { .. } => "duplicates_find",
            AgentRequest::DuplicatesDetectPlan { .. } => "duplicates_detect_plan",
            AgentRequest::StorageAnalyze { .. } => "storage_analyze",
            AgentRequest::OrganizePlan { .. } => "organize_plan",
            AgentRequest::TransferPlan { .. } => "transfer_plan",
            AgentRequest::CleanupPlan { .. } => "cleanup_plan",
            AgentRequest::IndexStatus { .. } => "index_status",
            AgentRequest::SavedSearches { .. } => "saved_searches",
            AgentRequest::Properties { .. } => "properties",
            AgentRequest::FolderCustomization { .. } => "folder_customization",
            AgentRequest::Preview { .. } => "preview",
            AgentRequest::TrashStatus { .. } => "trash_status",
            AgentRequest::DropPlan { .. } => "drop_plan",
            AgentRequest::CompareFolders { .. } => "compare_folders",
            AgentRequest::SyncPlan { .. } => "sync_plan",
            AgentRequest::NameAudit { .. } => "name_audit",
            AgentRequest::LinkScan { .. } => "link_scan",
            AgentRequest::JournalStatus { .. } => "journal_status",
            AgentRequest::Trash { .. } => "trash",
            AgentRequest::Undo => "undo",
            AgentRequest::Redo => "redo",
        }
    }

    /// Whether the request mutates the filesystem.
    pub fn is_mutation(&self) -> bool {
        !matches!(
            self,
            AgentRequest::List { .. }
                | AgentRequest::Stat { .. }
                | AgentRequest::Search { .. }
                | AgentRequest::ReadText { .. }
                | AgentRequest::Hash { .. }
                | AgentRequest::Usage { .. }
                | AgentRequest::ChecksumVerify { .. }
                | AgentRequest::DuplicatesFind { .. }
                | AgentRequest::DuplicatesDetectPlan { .. }
                | AgentRequest::StorageAnalyze { .. }
                | AgentRequest::OrganizePlan { .. }
                | AgentRequest::TransferPlan { .. }
                | AgentRequest::CleanupPlan { .. }
                | AgentRequest::IndexStatus { .. }
                | AgentRequest::SavedSearches { .. }
                | AgentRequest::Properties { .. }
                | AgentRequest::FolderCustomization { .. }
                | AgentRequest::Preview { .. }
                | AgentRequest::TrashStatus { .. }
                | AgentRequest::DropPlan { .. }
                | AgentRequest::CompareFolders { .. }
                | AgentRequest::SyncPlan { .. }
                | AgentRequest::NameAudit { .. }
                | AgentRequest::LinkScan { .. }
                | AgentRequest::JournalStatus { .. }
                | AgentRequest::BatchRenamePlan { .. }
        )
    }

    fn audit_paths(&self) -> Vec<PathBuf> {
        match self {
            AgentRequest::List { path, .. }
            | AgentRequest::Stat { path }
            | AgentRequest::Hash { path }
            | AgentRequest::Usage { path, .. }
            | AgentRequest::ReadText { path, .. }
            | AgentRequest::CreateDir { path }
            | AgentRequest::ChecksumCreate { path, .. }
            | AgentRequest::ChecksumVerify { path }
            | AgentRequest::DuplicatesFind { path, .. }
            | AgentRequest::DuplicatesDetectPlan { path, .. }
            | AgentRequest::StorageAnalyze { path, .. }
            | AgentRequest::OrganizePlan { path, .. }
            | AgentRequest::CleanupPlan { path, .. }
            | AgentRequest::IndexStatus { path }
            | AgentRequest::SavedSearches { path }
            | AgentRequest::Properties { path }
            | AgentRequest::FolderCustomization { path }
            | AgentRequest::Preview { path, .. }
            | AgentRequest::TrashStatus { path, .. }
            | AgentRequest::NameAudit { path, .. }
            | AgentRequest::LinkScan { path, .. }
            | AgentRequest::JournalStatus { path, .. }
            | AgentRequest::Trash { path } => vec![path.clone()],
            AgentRequest::CompareFolders { left, right, .. }
            | AgentRequest::SyncPlan { left, right, .. } => {
                vec![left.clone(), right.clone()]
            }
            AgentRequest::DropPlan { sources, dest, .. } => {
                let mut paths = sources.clone();
                paths.push(dest.clone());
                paths
            }
            AgentRequest::TransferPlan { path, dest, .. } => {
                vec![path.clone(), dest.clone()]
            }
            AgentRequest::Search { root, .. } => vec![root.clone()],
            AgentRequest::Copy { src, dest, .. } | AgentRequest::Move { src, dest, .. } => {
                vec![src.clone(), dest.clone()]
            }
            AgentRequest::Rename { path, new_name } => {
                vec![path.clone(), PathBuf::from(new_name)]
            }
            AgentRequest::BatchRenamePlan { renames } => {
                renames.iter().map(|(path, _)| path.clone()).collect()
            }
            AgentRequest::Undo | AgentRequest::Redo => Vec::new(),
        }
    }
}

/// Metadata for one entry, as returned to the agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentEntry {
    pub name: String,
    pub path: PathBuf,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub is_hidden: bool,
    pub size: u64,
    pub modified_unix: i64,
    /// Human kind label (`Folder`, `Image`, `Document`, ...).
    pub kind: &'static str,
    pub extension: String,
}

impl From<&Entry> for AgentEntry {
    fn from(e: &Entry) -> AgentEntry {
        AgentEntry {
            name: e.name.clone(),
            path: e.path.clone(),
            is_dir: e.is_dir,
            is_symlink: e.is_symlink,
            is_hidden: e.is_hidden,
            size: e.size,
            modified_unix: e.modified_unix,
            kind: e.kind.label(),
            extension: e.extension.clone(),
        }
    }
}

/// One duplicate group in a `DuplicatesFind` plan preview: the
/// copy the rule keeps and the copies a cleanup would trash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentDuplicateGroup {
    pub size: u64,
    pub sha256_hex: String,
    pub keep: PathBuf,
    pub remove: Vec<PathBuf>,
}

/// One folder in a `StorageAnalyze` rollup (recursive totals).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentFolderUsage {
    pub path: PathBuf,
    pub total_files: u64,
    pub total_logical_bytes: u64,
    pub total_unique_bytes: u64,
}

/// One file in a `StorageAnalyze` largest/stale list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentStorageFile {
    pub path: PathBuf,
    pub size: u64,
    pub modified_unix: i64,
    /// True when another hard link already holds the unique-byte
    /// credit; trashing this link alone reclaims nothing.
    pub hardlink_duplicate: bool,
}

/// One saved search / collection as reported to the agent:
/// name and query (the caller can already read the sidecar
/// inside its grant), root count only, never root paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSavedSearch {
    pub name: String,
    pub query: String,
    pub root_count: usize,
}

/// One recent journal transaction as reported to the agent:
/// identity/state/step tallies only. Labels and recorded paths
/// stay host-side (a label can embed a path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentJournalTransaction {
    pub id: u64,
    pub created_unix: i64,
    pub state: crate::opjournal::TransactionState,
    pub steps: usize,
    pub done_steps: usize,
    pub failed_steps: usize,
    /// `(kind label, count)` sorted by label; fixed vocabulary.
    pub kinds: Vec<(&'static str, usize)>,
}

/// Typed result of a successful request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentResponse {
    Listing {
        path: PathBuf,
        entries: Vec<AgentEntry>,
        /// True when the cap cut the listing short.
        truncated: bool,
    },
    Entry(AgentEntry),
    SearchResults {
        root: PathBuf,
        entries: Vec<AgentEntry>,
        /// Entries examined during the walk.
        visited: usize,
        truncated: bool,
    },
    Text {
        path: PathBuf,
        text: String,
        truncated: bool,
    },
    Hashed {
        path: PathBuf,
        sha256_hex: String,
        size: u64,
    },
    Usage {
        path: PathBuf,
        files: u64,
        dirs: u64,
        symlinks: u64,
        bytes: u64,
        visited: usize,
        /// Entries skipped (denied/sensitive/hidden/unreadable).
        skipped: u64,
        truncated: bool,
    },
    /// `dest` is `None` when skipped by the conflict policy.
    Copied {
        src: PathBuf,
        dest: Option<PathBuf>,
    },
    Moved {
        src: PathBuf,
        dest: Option<PathBuf>,
    },
    Renamed {
        from: PathBuf,
        to: PathBuf,
    },
    /// Read-only batch rename plan (Leap-11): per-row analysis
    /// plus ordered execution steps; nothing was renamed.
    BatchRenamePlanned {
        plan: crate::opjournal::BatchRenamePlan,
    },
    CreatedDir {
        path: PathBuf,
    },
    /// Manifest written by `ChecksumCreate`. Skipped entries
    /// are counts by stable tag only: skipped names (hidden,
    /// credential-named, denied) are never disclosed.
    ChecksumCreated {
        /// Folder the manifest covers.
        root: PathBuf,
        /// Manifest file written (the algorithm's conventional
        /// name under `root`, e.g. `<root>/SHA256SUMS`).
        manifest: PathBuf,
        /// Algorithm every entry was hashed with.
        algorithm: crate::checksum::ChecksumAlg,
        /// Files hashed into the manifest.
        entries: usize,
        /// Entries left out (symlink/hidden/sensitive/denied/...).
        skipped: usize,
        /// Skip count per tag, sorted by tag.
        skipped_by_tag: Vec<(String, usize)>,
    },
    /// Outcome of `ChecksumVerify`. `failures` carries the
    /// first few `path: label` lines (credential-named and
    /// denied entries are reported generically, without the
    /// name); counts are complete even when examples cap.
    ChecksumVerified {
        root: PathBuf,
        manifest: PathBuf,
        /// Entries that verified OK.
        ok: usize,
        /// Failed entries + malformed lines + denied entries.
        failed: usize,
        /// Malformed/unsafe manifest lines.
        parse_errors: usize,
        /// True only when every entry verified and the
        /// manifest was non-empty.
        clean: bool,
        /// Entries that verified OK under a weak algorithm
        /// (SHA-1/MD5/CRC-32). `weak_ok == ok` means the clean
        /// result proves only accidental-corruption detection.
        weak_ok: usize,
        failures: Vec<String>,
    },
    /// Outcome of `DuplicatesFind` (read-only plan preview).
    DuplicatesFound {
        root: PathBuf,
        rule: crate::dup_plan::KeepRule,
        groups: Vec<AgentDuplicateGroup>,
        /// Files collected by the bounded scan.
        files_scanned: usize,
        /// Copies excluded by policy (sensitive/denied/hidden),
        /// counted only, never named.
        excluded_copies: usize,
        /// Bytes reclaimable by trashing every `remove` copy.
        reclaimable_bytes: u64,
        /// Scan hit the policy file cap or the group list was
        /// capped: results may be incomplete.
        truncated: bool,
        /// Fingerprint of the full plan (see
        /// `dup_plan::DuplicatePlan::fingerprint`), so a host can
        /// bind a confirmation prompt to this exact preview.
        plan_fingerprint: String,
    },
    /// Outcome of `DuplicatesDetectPlan` (read-only, metadata
    /// only). The plan's groups are pending hash confirmation
    /// unless a host supplied hashes, which this verb never
    /// does: reclaim is potential, escalation steps say what to
    /// hash next, and no delete list is releasable from it.
    DuplicatesDetectPlanned {
        root: PathBuf,
        plan: crate::dup_detect::DuplicateDetectPlan,
        /// Entries examined by the bounded walk.
        files_scanned: usize,
        /// Entries excluded by policy (sensitive/denied/hidden/
        /// escaping links), counted only, never named.
        excluded_copies: usize,
        /// Walk or plan hit a bound: results may be incomplete.
        truncated: bool,
    },
    /// Outcome of `StorageAnalyze` (read-only). Breakdown rows
    /// are `(label, files, unique_bytes)`; category labels are
    /// fixed vocabulary and extension labels come only from
    /// counted (visible) files. Excluded entries are a count
    /// only, never named. Lists are capped at the request limit;
    /// `truncated` says when a cap or the scan bound cut them.
    StorageAnalyzed {
        root: PathBuf,
        files: u64,
        dirs: u64,
        symlinks: u64,
        logical_bytes: u64,
        unique_bytes: u64,
        allocated_bytes: u64,
        visited: usize,
        /// Entries excluded by policy (sensitive/denied/hidden/
        /// escaping links) or unreadable, counted only.
        skipped: u64,
        truncated: bool,
        folders: Vec<AgentFolderUsage>,
        categories: Vec<(String, u64, u64)>,
        extensions: Vec<(String, u64, u64)>,
        largest: Vec<AgentStorageFile>,
        stale: Vec<AgentStorageFile>,
        stale_count: u64,
        stale_bytes: u64,
    },
    /// Outcome of `OrganizePlan` (read-only dry run). The plan's
    /// ready moves are released only against its confirmation
    /// token; nothing was moved or created.
    OrganizePlanned {
        root: PathBuf,
        plan: crate::organize_plan::OrganizePlanReport,
        /// Entries examined by the bounded walk.
        files_scanned: usize,
        /// Entries excluded by policy (sensitive/denied/hidden/
        /// escaping links), counted only, never named.
        excluded_entries: usize,
        /// Walk or plan hit a bound: results may be incomplete.
        truncated: bool,
    },
    /// Outcome of `TransferPlan` (read-only dry run). The plan's
    /// actionable entries are released only against its
    /// confirmation token; nothing was copied or created.
    TransferPlanned {
        root: PathBuf,
        dest: PathBuf,
        plan: crate::transfer_plan::TransferPlanReport,
        /// Entries examined by the bounded walks (both sides).
        files_scanned: usize,
        /// Entries excluded by policy (sensitive/denied/hidden/
        /// escaping links, either side), counted only, never named.
        excluded_entries: usize,
        /// Walk or plan hit a bound: results may be incomplete.
        truncated: bool,
    },
    /// Outcome of `CleanupPlan` (read-only preview). Totals
    /// are complete for the scanned portion even when the
    /// candidate list is capped; excluded entries are a count
    /// only, never named. `plan_fingerprint` binds a host
    /// confirmation to this exact reviewed set.
    CleanupPlanned {
        root: PathBuf,
        scanned_at_unix: i64,
        visited: usize,
        files: u64,
        dirs: u64,
        symlinks: u64,
        candidates: Vec<crate::cleanup::CleanupCandidate>,
        totals: Vec<crate::cleanup::CategoryTotal>,
        /// Reclaimable across the returned categories.
        reclaimable_bytes: u64,
        /// Reclaimable from preselected categories only
        /// (installers/old-large never preselect).
        preselected_bytes: u64,
        excluded_entries: u64,
        skipped_hidden: u64,
        depth_limited_dirs: u64,
        error_count: u64,
        truncated: bool,
        plan_fingerprint: String,
    },
    /// Outcome of `IndexStatus` (read-only, counts only).
    IndexStatus {
        path: PathBuf,
        /// Size of the index file itself.
        file_bytes: u64,
        status: crate::index::IndexStatus,
    },
    /// Outcome of `SavedSearches` (read-only).
    SavedSearches {
        path: PathBuf,
        collections: Vec<AgentSavedSearch>,
    },
    /// Outcome of `Properties` (read-only snapshot; the
    /// embedded-tag fields are the file's own metadata).
    Properties {
        path: PathBuf,
        properties: crate::properties::FileProperties,
        /// Embedded tag format label, empty when unsupported.
        tag_format: String,
        tags: Vec<(String, String)>,
    },
    /// Outcome of `FolderCustomization` (read-only merged
    /// `desktop.ini`/`.directory` model).
    FolderCustomization {
        path: PathBuf,
        customization: crate::folder_custom::FolderCustomization,
    },
    /// Outcome of `Preview` (read-only, capped lines).
    Preview {
        path: PathBuf,
        handler: String,
        handler_label: String,
        lines: Vec<String>,
        fields: Vec<(String, String)>,
        truncated: bool,
    },
    /// Outcome of `TrashStatus` (counts only).
    TrashStatus {
        path: PathBuf,
        stats: crate::trash_service::TrashStats,
        healthy_items: usize,
        orphan_files: usize,
        orphan_infos: usize,
        malformed_infos: usize,
        prune_candidates: usize,
        prune_bytes: u64,
        max_age_days: i64,
    },
    /// Outcome of `DropPlan` (read-only validation).
    DropPlan {
        dest: PathBuf,
        effect: crate::drag_drop::DropEffect,
        accepted: Vec<PathBuf>,
        rejected: Vec<(PathBuf, String)>,
        legal: bool,
        description: String,
    },
    /// Outcome of `CompareFolders` (read-only; difference
    /// entries capped, summary exact, sensitive excluded).
    CompareFolders {
        left: PathBuf,
        right: PathBuf,
        summary: crate::folder_compare::FolderCompareSummary,
        entries: Vec<crate::folder_compare::FolderCompareEntry>,
        total_differences: usize,
        excluded_entries: usize,
        failures: usize,
        truncated: bool,
        case_collisions: usize,
        normalization_collisions: usize,
        /// Entries with percent-escaped non-UTF-8 names,
        /// compared byte-exactly (chief1511).
        non_utf8_entries: usize,
    },
    /// Outcome of `SyncPlan` (read-only dry run).
    SyncPlan {
        left: PathBuf,
        right: PathBuf,
        mode: crate::folder_compare::FolderSyncMode,
        summary: crate::folder_compare::FolderSyncSummary,
        actions: Vec<crate::folder_compare::FolderSyncAction>,
        total_actions: usize,
        excluded_entries: usize,
        from_partial_scan: bool,
    },
    /// Outcome of `NameAudit` (read-only).
    NameAudit {
        path: PathBuf,
        scanned: usize,
        truncated: bool,
        issues: Vec<crate::namecheck::NameIssue>,
        total_issues: usize,
        excluded_entries: usize,
        counts_by_tag: Vec<(&'static str, usize)>,
    },
    /// Outcome of `LinkScan` (read-only).
    LinkScan {
        path: PathBuf,
        entries_seen: usize,
        links_seen: usize,
        ok_links: usize,
        problems: Vec<crate::links::LinkInfo>,
        total_problems: usize,
        excluded_entries: usize,
        truncated: bool,
    },
    /// Outcome of `JournalStatus` (read-only, counts/metadata
    /// only; `recent` is newest-first, capped at the limit).
    JournalStatus {
        path: PathBuf,
        file_bytes: u64,
        /// Torn/corrupt tail lines recovery decode dropped.
        dropped_lines: usize,
        summary: crate::opjournal::JournalSummary,
        recent: Vec<AgentJournalTransaction>,
        /// Transactions withheld from `recent` because a step
        /// touches a credential-named path (counted, never named).
        excluded_transactions: usize,
        truncated: bool,
    },
    Trashed {
        original: PathBuf,
        trashed: PathBuf,
    },
    Undone {
        description: String,
    },
    Redone {
        description: String,
    },
}

impl From<OpError> for AgentError {
    fn from(e: OpError) -> AgentError {
        match e {
            OpError::Conflict(p) => AgentError::Conflict { path: p },
            OpError::NotFound(p) => AgentError::NotFound { path: p },
            OpError::InvalidInput(reason) => AgentError::InvalidInput { reason },
            other => AgentError::Io {
                reason: other.to_string(),
            },
        }
    }
}

pub type AgentResult<T> = Result<T, AgentError>;

/// Inverse/forward record for one mutation, for undo/redo.
#[derive(Debug, Clone)]
enum Record {
    Copy {
        src: PathBuf,
        dest: PathBuf,
    },
    Move {
        from: PathBuf,
        to: PathBuf,
    },
    Rename {
        from: PathBuf,
        to: PathBuf,
    },
    CreateDir {
        path: PathBuf,
    },
    ChecksumCreate {
        root: PathBuf,
        manifest: PathBuf,
        include_hidden: bool,
        algorithm: crate::checksum::ChecksumAlg,
    },
    Trash {
        original: PathBuf,
        trashed: PathBuf,
    },
}

impl Record {
    fn describe(&self) -> String {
        match self {
            Record::Copy { src, dest } => {
                format!("Copy {} -> {}", src.display(), dest.display())
            }
            Record::Move { from, to } => format!("Move {} -> {}", from.display(), to.display()),
            Record::Rename { from, to } => {
                format!("Rename {} -> {}", from.display(), to.display())
            }
            Record::CreateDir { path } => format!("Create folder {}", path.display()),
            Record::ChecksumCreate { manifest, .. } => {
                format!("Create checksum manifest {}", manifest.display())
            }
            Record::Trash { original, .. } => format!("Trash {}", original.display()),
        }
    }
}

/// A validated request with canonical paths, ready to execute.
enum Validated {
    List {
        path: PathBuf,
        include_hidden: bool,
        limit: usize,
    },
    Stat {
        path: PathBuf,
    },
    Search {
        root: PathBuf,
        query: String,
        include_hidden: bool,
        limit: usize,
    },
    ReadText {
        path: PathBuf,
        max_bytes: usize,
    },
    Hash {
        path: PathBuf,
    },
    Usage {
        path: PathBuf,
        include_hidden: bool,
    },
    Copy {
        src: PathBuf,
        dest: PathBuf,
        conflict: AgentConflict,
    },
    Move {
        src: PathBuf,
        dest: PathBuf,
        conflict: AgentConflict,
    },
    Rename {
        path: PathBuf,
        new_name: String,
        dest: PathBuf,
    },
    BatchRenamePlan {
        requests: Vec<crate::opjournal::RenameRequest>,
    },
    CreateDir {
        path: PathBuf,
    },
    ChecksumCreate {
        root: PathBuf,
        manifest: PathBuf,
        include_hidden: bool,
        algorithm: crate::checksum::ChecksumAlg,
    },
    ChecksumVerify {
        root: PathBuf,
        manifest: PathBuf,
    },
    DuplicatesFind {
        root: PathBuf,
        include_hidden: bool,
        rule: crate::dup_plan::KeepRule,
    },
    DuplicatesDetectPlan {
        root: PathBuf,
        include_hidden: bool,
        keeper: crate::dup_detect::KeeperPolicy,
        limit: usize,
    },
    StorageAnalyze {
        root: PathBuf,
        include_hidden: bool,
        stale_days: u32,
        limit: usize,
    },
    OrganizePlan {
        root: PathBuf,
        include_hidden: bool,
        rules: Vec<crate::organize_plan::OrganizeRuleSpec>,
        collision: crate::organize_plan::OrganizeCollision,
        limit: usize,
    },
    TransferPlan {
        root: PathBuf,
        dest: PathBuf,
        include_hidden: bool,
        conflict: crate::transfer_plan::TransferConflict,
        verify: crate::transfer_plan::VerifyMode,
        workers: usize,
        bandwidth_bps: Option<u64>,
        limit: usize,
    },
    CleanupPlan {
        root: PathBuf,
        include_hidden: bool,
        categories: Vec<crate::cleanup::CleanupCategory>,
        limit: usize,
    },
    IndexStatus {
        path: PathBuf,
    },
    SavedSearches {
        path: PathBuf,
    },
    Properties {
        path: PathBuf,
    },
    FolderCustomization {
        path: PathBuf,
    },
    Preview {
        path: PathBuf,
        max_lines: usize,
    },
    TrashStatus {
        path: PathBuf,
        max_age_days: i64,
    },
    DropPlan {
        sources: Vec<PathBuf>,
        dest: PathBuf,
        effect: crate::drag_drop::DropEffect,
    },
    CompareFolders {
        left: PathBuf,
        right: PathBuf,
        hash: crate::folder_compare::FolderHashMode,
        include_hidden: bool,
        limit: usize,
    },
    SyncPlan {
        left: PathBuf,
        right: PathBuf,
        mode: crate::folder_compare::FolderSyncMode,
        hash: crate::folder_compare::FolderHashMode,
        include_hidden: bool,
        limit: usize,
    },
    NameAudit {
        path: PathBuf,
        limit: usize,
    },
    LinkScan {
        path: PathBuf,
        limit: usize,
    },
    JournalStatus {
        path: PathBuf,
        limit: usize,
    },
    Trash {
        path: PathBuf,
    },
    Undo,
    Redo,
}

impl Validated {
    fn plan(&self, kind: &'static str, mutates: bool) -> AgentPlan {
        let (description, paths) = match self {
            Validated::List { path, .. } => {
                (format!("List {}", path.display()), vec![path.clone()])
            }
            Validated::Stat { path } => (format!("Stat {}", path.display()), vec![path.clone()]),
            Validated::Search { root, query, .. } => (
                format!("Search {query:?} under {}", root.display()),
                vec![root.clone()],
            ),
            Validated::ReadText { path, max_bytes } => (
                format!("Read up to {max_bytes} bytes of {}", path.display()),
                vec![path.clone()],
            ),
            Validated::Hash { path } => (format!("Hash {}", path.display()), vec![path.clone()]),
            Validated::Usage { path, .. } => (
                format!("Measure folder usage under {}", path.display()),
                vec![path.clone()],
            ),
            Validated::Copy { src, dest, .. } => (
                format!("Copy {} -> {}", src.display(), dest.display()),
                vec![src.clone(), dest.clone()],
            ),
            Validated::Move { src, dest, .. } => (
                format!("Move {} -> {}", src.display(), dest.display()),
                vec![src.clone(), dest.clone()],
            ),
            Validated::Rename { path, dest, .. } => (
                format!("Rename {} -> {}", path.display(), dest.display()),
                vec![path.clone(), dest.clone()],
            ),
            Validated::BatchRenamePlan { requests } => (
                format!(
                    "Plan batch rename of {} item(s) (read-only preview)",
                    requests.len()
                ),
                requests.iter().map(|r| r.from.clone()).collect(),
            ),
            Validated::CreateDir { path } => (
                format!("Create folder {}", path.display()),
                vec![path.clone()],
            ),
            Validated::ChecksumCreate {
                root,
                manifest,
                include_hidden,
                algorithm,
            } => (
                format!(
                    "Create {} checksum manifest {} covering {}{}{} (never overwrites)",
                    algorithm.label(),
                    manifest.display(),
                    root.display(),
                    if algorithm.is_weak() {
                        " (weak algorithm: corruption check only, not authenticity)"
                    } else {
                        ""
                    },
                    if *include_hidden {
                        ", hidden files included"
                    } else {
                        ""
                    }
                ),
                vec![root.clone(), manifest.clone()],
            ),
            Validated::ChecksumVerify { root, manifest } => (
                format!(
                    "Verify {} against {} (read-only)",
                    manifest.display(),
                    root.display()
                ),
                vec![root.clone(), manifest.clone()],
            ),
            Validated::DuplicatesFind { root, rule, .. } => (
                format!(
                    "Find duplicates under {} (keep {}, read-only plan preview)",
                    root.display(),
                    rule.label()
                ),
                vec![root.clone()],
            ),
            Validated::DuplicatesDetectPlan { root, keeper, .. } => (
                format!(
                    "Plan duplicate detection under {} (keeper {}, metadata only, read-only)",
                    root.display(),
                    keeper.label()
                ),
                vec![root.clone()],
            ),
            Validated::StorageAnalyze {
                root, stale_days, ..
            } => (
                format!(
                    "Analyze storage under {} (stale after {stale_days} days, read-only)",
                    root.display()
                ),
                vec![root.clone()],
            ),
            Validated::OrganizePlan { root, rules, .. } => (
                format!(
                    "Plan organize under {} ({} rule(s), read-only dry run)",
                    root.display(),
                    rules.len()
                ),
                vec![root.clone()],
            ),
            Validated::TransferPlan {
                root,
                dest,
                conflict,
                ..
            } => (
                format!(
                    "Plan transfer {} -> {} (conflict {}, read-only dry run)",
                    root.display(),
                    dest.display(),
                    conflict.label()
                ),
                vec![root.clone(), dest.clone()],
            ),
            Validated::CleanupPlan {
                root, categories, ..
            } => (
                format!(
                    "Plan cleanup under {} ({} categor{}, read-only preview)",
                    root.display(),
                    if categories.is_empty() {
                        "all".to_string()
                    } else {
                        categories.len().to_string()
                    },
                    if categories.len() == 1 { "y" } else { "ies" }
                ),
                vec![root.clone()],
            ),
            Validated::IndexStatus { path } => (
                format!(
                    "Report search-index status of {} (read-only)",
                    path.display()
                ),
                vec![path.clone()],
            ),
            Validated::SavedSearches { path } => (
                format!("List saved searches in {} (read-only)", path.display()),
                vec![path.clone()],
            ),
            Validated::Properties { path } => (
                format!("Report properties of {} (read-only)", path.display()),
                vec![path.clone()],
            ),
            Validated::FolderCustomization { path } => (
                format!(
                    "Report folder customization of {} (read-only)",
                    path.display()
                ),
                vec![path.clone()],
            ),
            Validated::Preview { path, max_lines } => (
                format!(
                    "Preview up to {max_lines} lines of {} (read-only)",
                    path.display()
                ),
                vec![path.clone()],
            ),
            Validated::TrashStatus { path, max_age_days } => (
                format!(
                    "Report trash status of {} (prune horizon {max_age_days} days, counts only, read-only)",
                    path.display()
                ),
                vec![path.clone()],
            ),
            Validated::DropPlan {
                sources,
                dest,
                effect,
            } => (
                format!(
                    "Validate {} drop of {} item(s) into {} (read-only)",
                    effect.label(),
                    sources.len(),
                    dest.display()
                ),
                {
                    let mut paths = sources.clone();
                    paths.push(dest.clone());
                    paths
                },
            ),
            Validated::CompareFolders { left, right, .. } => (
                format!(
                    "Compare {} with {} (read-only)",
                    left.display(),
                    right.display()
                ),
                vec![left.clone(), right.clone()],
            ),
            Validated::SyncPlan {
                left, right, mode, ..
            } => (
                format!(
                    "Plan {} sync {} / {} (read-only dry run, nothing copied or deleted)",
                    mode.label(),
                    left.display(),
                    right.display()
                ),
                vec![left.clone(), right.clone()],
            ),
            Validated::NameAudit { path, .. } => (
                format!(
                    "Audit filename portability under {} (read-only)",
                    path.display()
                ),
                vec![path.clone()],
            ),
            Validated::LinkScan { path, .. } => (
                format!(
                    "Scan for broken or looping links under {} (read-only)",
                    path.display()
                ),
                vec![path.clone()],
            ),
            Validated::JournalStatus { path, .. } => (
                format!(
                    "Report operation-journal status of {} (counts only, read-only)",
                    path.display()
                ),
                vec![path.clone()],
            ),
            Validated::Trash { path } => (
                format!("Move {} to trash", path.display()),
                vec![path.clone()],
            ),
            Validated::Undo => ("Undo last mutation".to_string(), Vec::new()),
            Validated::Redo => ("Redo last undone mutation".to_string(), Vec::new()),
        };
        AgentPlan {
            action: kind.to_string(),
            description,
            mutates,
            // Mutations are what a host approval prompt exists for.
            requires_confirmation: mutates,
            paths,
        }
    }
}

/// A policy-bound agent session. One per requesting agent; not `Sync` —
/// serialize requests through one instance so audit sequence and the
/// undo stack stay coherent.

/// Path-free health summary for `files.health`-style reporting:
/// grant counts and caps, quota consumption, audit/undo state.
/// Never includes root or trash paths (existence/location of
/// grants is host information, not health information).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentHealth {
    pub read_only_roots: usize,
    pub read_write_roots: usize,
    pub denied_roots: usize,
    pub allow_trash: bool,
    pub allow_content_search: bool,
    pub allow_sensitive_read: bool,
    pub max_entries: usize,
    pub max_search_visited: usize,
    pub max_copy_bytes: u64,
    pub max_copy_files: u64,
    pub max_read_bytes: usize,
    pub requests_done: u64,
    pub mutations_done: u64,
    pub quota_max_requests: u64,
    pub quota_max_mutations: u64,
    pub quota_expires_at_unix: Option<i64>,
    pub audit_entries: usize,
    pub audit_persistent: bool,
    pub audit_sink_failed: bool,
    pub undo_depth: usize,
    pub redo_depth: usize,
}

pub struct Agent {
    actor: String,
    policy: AgentPolicy,
    /// Canonical granted roots.
    roots: Vec<RootGrant>,
    /// Canonical trash directory (created on construction). Keep it
    /// outside the granted roots.
    trash_dir: PathBuf,
    /// In-memory ring of this session's entries (oldest dropped
    /// past the cap); the persistent log, when configured, is the
    /// complete trail.
    audit: Vec<AuditEntry>,
    next_seq: u64,
    requests_done: u64,
    mutations_done: u64,
    audit_sink: Option<PersistentAuditLog>,
    /// Sticky sink failure: once set, plan/execute refuse new work
    /// (fail closed) until the host rebuilds the agent.
    audit_error: Option<String>,
    undo_stack: Vec<Record>,
    redo_stack: Vec<Record>,
}

/// Resolve a path that may not exist yet: canonicalize the nearest
/// existing ancestor (following symlinks) and append the remaining
/// components with `.`/`..` folded lexically. Used to check host-owned
/// paths (trash, audit file) against the granted roots before creating
/// anything.
fn resolve_lexical(path: &Path) -> AgentResult<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut ancestor: &Path = &absolute;
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    let canonical = loop {
        match fs::canonicalize(ancestor) {
            Ok(c) => break c,
            Err(_) => {
                let name = ancestor.file_name().ok_or_else(|| AgentError::NotFound {
                    path: path.to_path_buf(),
                })?;
                rest.push(name.to_os_string());
                ancestor = ancestor.parent().ok_or_else(|| AgentError::NotFound {
                    path: path.to_path_buf(),
                })?;
            }
        }
    };
    let mut resolved = canonical;
    for component in rest.iter().rev() {
        if component == ".." {
            resolved.pop();
        } else if component != "." {
            resolved.push(component);
        }
    }
    Ok(resolved)
}

/// Validate that a persistent audit log (and the sidecar files
/// `foundation::audit` maintains beside it: `<log>.head` anchor,
/// `<log>.lock`, `<log>.new` rotation staging) lies outside every
/// granted/agent-writable root. Shared by [`Agent::new`] and by
/// hosts that keep the audit sink outside the core agent (the
/// suite bus), which must run the same check against every root
/// they grant — a sink the agent can reach through a file root
/// is a trail the agent can read, move, or trash.
///
/// Roots are resolved lexically-canonical (nearest existing
/// ancestor), so a not-yet-created audit file under a symlinked
/// directory is judged by where it will actually land. Overlap
/// in either direction is refused: a root that *is* a sidecar
/// path (a directory named `audit.jsonl.head`) would collide
/// with the anchor just as surely as an audit file inside a root.
pub fn validate_audit_file_outside_roots(audit_file: &Path, roots: &[PathBuf]) -> AgentResult<()> {
    let audit_resolved = resolve_lexical(audit_file)?;
    let mut guarded = vec![audit_resolved.clone()];
    for suffix in [".head", ".lock", ".new"] {
        let mut name = audit_resolved.as_os_str().to_os_string();
        name.push(suffix);
        guarded.push(PathBuf::from(name));
    }
    for root in roots {
        let root_resolved = resolve_lexical(root)?;
        // Rotation archives (`<log>.<seq>.archive[.n]`) cannot be
        // enumerated as fixed sidecars, but a granted root that
        // *is* an archive path beside the log collides with the
        // next rotation just as a `.head` root collides with the
        // anchor; refuse the pattern in the log's directory.
        if root_resolved.parent() == audit_resolved.parent() {
            if let (Some(root_name), Some(log_name)) = (
                root_resolved.file_name().map(|n| n.to_string_lossy()),
                audit_resolved.file_name().map(|n| n.to_string_lossy()),
            ) {
                if let Some(rest) = root_name
                    .strip_prefix(log_name.as_ref())
                    .and_then(|r| r.strip_prefix('.'))
                {
                    let digits = |v: &str| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit());
                    let parts: Vec<&str> = rest.split('.').collect();
                    let is_archive = (parts.len() == 2 || parts.len() == 3)
                        && digits(parts[0])
                        && parts[1] == "archive"
                        && parts.get(2).is_none_or(|n| digits(n));
                    if is_archive {
                        return Err(AgentError::InvalidInput {
                            reason: format!(
                                "audit file must be outside granted roots: {}                                  rotation archive overlaps root {}",
                                audit_file.display(),
                                root.display()
                            ),
                        });
                    }
                }
            }
        }
        for path in &guarded {
            if path.starts_with(&root_resolved) || root_resolved.starts_with(path) {
                return Err(AgentError::InvalidInput {
                    reason: format!(
                        "audit file must be outside granted roots: {} overlaps root {}",
                        audit_file.display(),
                        root.display()
                    ),
                });
            }
        }
    }
    Ok(())
}

impl Agent {
    /// Create a session. Roots must exist and be directories; they are
    /// canonicalized so later checks compare canonical-to-canonical.
    /// `trash_dir` is created if missing.
    pub fn new(
        actor: impl Into<String>,
        policy: AgentPolicy,
        trash_dir: impl Into<PathBuf>,
    ) -> AgentResult<Agent> {
        let mut roots = Vec::new();
        for grant in &policy.roots {
            let canonical = fs::canonicalize(&grant.path).map_err(|_| AgentError::NotFound {
                path: grant.path.clone(),
            })?;
            if !canonical.is_dir() {
                return Err(AgentError::InvalidInput {
                    reason: format!("granted root is not a directory: {}", grant.path.display()),
                });
            }
            roots.push(RootGrant {
                path: canonical,
                access: grant.access,
            });
        }
        // Duplicate grants for one root with different access would make
        // the longest-match rule order-dependent; reject them outright.
        for (i, a) in roots.iter().enumerate() {
            for b in &roots[i + 1..] {
                if a.path == b.path && a.access != b.access {
                    return Err(AgentError::InvalidInput {
                        reason: format!(
                            "conflicting duplicate grants for root: {}",
                            a.path.display()
                        ),
                    });
                }
            }
        }
        // The trash and audit sink must live outside every granted root
        // (enforced, not just documented): otherwise the agent could
        // trash, move, or read its own trail / trashed items. Overlap in
        // either direction is rejected for the trash directory.
        let trash_dir = trash_dir.into();
        let trash_resolved = resolve_lexical(&trash_dir)?;
        for grant in &roots {
            if trash_resolved.starts_with(&grant.path) || grant.path.starts_with(&trash_resolved) {
                return Err(AgentError::InvalidInput {
                    reason: format!(
                        "trash directory must be outside granted roots: {}",
                        trash_dir.display()
                    ),
                });
            }
        }
        if let Some(audit_file) = &policy.audit_file {
            let root_paths: Vec<PathBuf> = roots.iter().map(|g| g.path.clone()).collect();
            validate_audit_file_outside_roots(audit_file, &root_paths)?;
        }
        // Open (and fully verify) the persistent audit log at
        // construction: a corrupt, truncated, symlinked, or
        // already-open trail fails here, not silently on append.
        let audit_sink = match &policy.audit_file {
            Some(audit_file) => Some(
                PersistentAuditLog::open(audit_file.clone(), policy.audit_config).map_err(|e| {
                    AgentError::Io {
                        reason: format!("audit sink {}: {e}", audit_file.display()),
                    }
                })?,
            ),
            None => None,
        };
        let next_seq = audit_sink.as_ref().map(|s| s.head().seq + 1).unwrap_or(1);
        fs::create_dir_all(&trash_dir)?;
        let trash_dir = fs::canonicalize(&trash_dir)?;
        Ok(Agent {
            actor: actor.into(),
            policy,
            roots,
            trash_dir,
            audit: Vec::new(),
            next_seq,
            requests_done: 0,
            mutations_done: 0,
            audit_sink,
            audit_error: None,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
        })
    }

    pub fn actor(&self) -> &str {
        &self.actor
    }

    pub fn policy(&self) -> &AgentPolicy {
        &self.policy
    }

    pub fn roots(&self) -> &[RootGrant] {
        &self.roots
    }

    pub fn audit_log(&self) -> &[AuditEntry] {
        &self.audit
    }

    /// The sticky persistent-audit sink failure, if one occurred.
    /// While set, [`Agent::plan`] and [`Agent::execute`] refuse new
    /// work: an attempt that cannot be audited must not run. The
    /// host should surface this and rebuild the agent (reopening
    /// re-verifies the log and recovers crash-window states).
    pub fn audit_sink_error(&self) -> Option<&str> {
        self.audit_error.as_deref()
    }

    /// Anchored head (seq + hash) of the persistent audit log, if
    /// one is configured. Hosts can record this externally to
    /// detect even a consistent rewrite of log + anchor.
    pub fn audit_head(&self) -> Option<AuditAnchor> {
        self.audit_sink.as_ref().map(|s| s.head())
    }

    fn audit_gate(&self) -> AgentResult<()> {
        match &self.audit_error {
            Some(reason) => Err(AgentError::Io {
                reason: format!("audit sink failed earlier, refusing unaudited work: {reason}"),
            }),
            None => Ok(()),
        }
    }

    /// Whole audit log as JSON lines (one object per line).
    pub fn audit_jsonl(&self) -> String {
        self.audit
            .iter()
            .map(|e| e.to_json())
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo_stack.is_empty()
    }

    /// Description of the mutation [`AgentRequest::Undo`] would revert.
    pub fn peek_undo(&self) -> Option<String> {
        self.undo_stack.last().map(|r| r.describe())
    }

    /// Validate a request and describe its effect, without mutating
    /// anything. Audited as a dry run (including denials).

    /// [`AgentHealth`] snapshot; see its docs for what is and is
    /// not exposed.
    pub fn health(&self) -> AgentHealth {
        let count = |want: Access| self.roots.iter().filter(|r| r.access == want).count();
        AgentHealth {
            read_only_roots: count(Access::ReadOnly),
            // Operator/Admin grants also satisfy ReadWrite.
            read_write_roots: self
                .roots
                .iter()
                .filter(|r| r.access.allows(Access::ReadWrite))
                .count(),
            denied_roots: count(Access::Deny),
            allow_trash: self.policy.allow_trash,
            allow_content_search: self.policy.allow_content_search,
            allow_sensitive_read: self.policy.allow_sensitive_read,
            max_entries: self.policy.max_entries,
            max_search_visited: self.policy.max_search_visited,
            max_copy_bytes: self.policy.max_copy_bytes,
            max_copy_files: self.policy.max_copy_files,
            max_read_bytes: self.policy.max_read_bytes,
            requests_done: self.requests_done,
            mutations_done: self.mutations_done,
            quota_max_requests: self.policy.quota.max_requests,
            quota_max_mutations: self.policy.quota.max_mutations,
            quota_expires_at_unix: self.policy.quota.expires_at_unix,
            audit_entries: self.audit.len(),
            audit_persistent: self.audit_sink.is_some(),
            audit_sink_failed: self.audit_error.is_some(),
            undo_depth: self.undo_stack.len(),
            redo_depth: self.redo_stack.len(),
        }
    }

    pub fn peek_redo(&self) -> Option<String> {
        self.redo_stack.last().map(|r| r.describe())
    }

    pub fn plan(&mut self, request: &AgentRequest) -> AgentResult<AgentPlan> {
        self.audit_gate()?;
        if let Err(e) = self.charge_quota(false) {
            let _ = self.record_audit(request, AuditOutcome::Denied, e.to_string());
            return Err(e);
        }
        match self.validate(request) {
            Ok(validated) => {
                let plan = validated.plan(request.kind(), request.is_mutation());
                // Audit action+paths only: the plan description can
                // embed free-text query content (e.g. `content:`
                // phrases) that must not leak into the trail. The
                // approver still sees the full description in `plan`.
                // A plan mutates nothing, so a sink failure can be
                // reported as the call's error outright.
                self.record_audit(
                    request,
                    AuditOutcome::DryRun,
                    format!("dry-run {}", request.kind()),
                )?;
                Ok(plan)
            }
            Err(e) => {
                let outcome = if e.is_denial() {
                    AuditOutcome::Denied
                } else {
                    AuditOutcome::Failed
                };
                // The denial is the primary error; a sink failure is
                // sticky and gates the next call (audit_sink_error).
                let _ = self.record_audit(request, outcome, e.to_string());
                Err(e)
            }
        }
    }

    /// Validate and execute a request. Every attempt is audited.
    pub fn execute(&mut self, request: AgentRequest) -> AgentResult<AgentResponse> {
        self.audit_gate()?;
        if let Err(e) = self.charge_quota(request.is_mutation()) {
            let _ = self.record_audit(&request, AuditOutcome::Denied, e.to_string());
            return Err(e);
        }
        let result = self.validate(&request).and_then(|v| self.run(v));
        match &result {
            Ok(response) => {
                // Record actual effect paths (post conflict-resolution /
                // trash placement), not just "ok", so the trail alone
                // can reconstruct what happened.
                let detail = match response {
                    AgentResponse::Undone { description }
                    | AgentResponse::Redone { description } => description.clone(),
                    AgentResponse::Copied { src, dest } => match dest {
                        Some(dest) => format!("Copy {} -> {}", src.display(), dest.display()),
                        None => format!("Copy {} skipped (conflict)", src.display()),
                    },
                    AgentResponse::Moved { src, dest } => match dest {
                        Some(dest) => format!("Move {} -> {}", src.display(), dest.display()),
                        None => format!("Move {} skipped (conflict)", src.display()),
                    },
                    AgentResponse::Renamed { from, to } => {
                        format!("Rename {} -> {}", from.display(), to.display())
                    }
                    AgentResponse::BatchRenamePlanned { plan } => format!(
                        "Plan batch rename: {} ready, {} blocked, {} unchanged (read-only)",
                        plan.summary.ready, plan.summary.blocked, plan.summary.unchanged
                    ),
                    AgentResponse::CreatedDir { path } => {
                        format!("Create folder {}", path.display())
                    }
                    AgentResponse::ChecksumCreated {
                        manifest, entries, ..
                    } => format!(
                        "Create checksum manifest {} ({entries} files)",
                        manifest.display()
                    ),
                    AgentResponse::ChecksumVerified {
                        manifest,
                        ok,
                        failed,
                        ..
                    } => format!("Verify {} ({ok} ok, {failed} failed)", manifest.display()),
                    AgentResponse::DuplicatesFound {
                        root,
                        groups,
                        reclaimable_bytes,
                        ..
                    } => format!(
                        "Find duplicates under {} ({} groups, {reclaimable_bytes} bytes reclaimable)",
                        root.display(),
                        groups.len()
                    ),
                    AgentResponse::DuplicatesDetectPlanned { root, plan, .. } => format!(
                        "Plan duplicate detection under {} ({} groups, {} bytes potential, read-only)",
                        root.display(),
                        plan.summary.groups,
                        plan.summary.potential_reclaimable_bytes
                    ),
                    AgentResponse::StorageAnalyzed {
                        root,
                        files,
                        unique_bytes,
                        ..
                    } => format!(
                        "Analyze storage under {} ({files} files, {unique_bytes} unique bytes)",
                        root.display()
                    ),
                    AgentResponse::OrganizePlanned { root, plan, .. } => format!(
                        "Plan organize under {} ({} ready, {} blocked, read-only)",
                        root.display(),
                        plan.summary.ready,
                        plan.summary.blocked
                    ),
                    AgentResponse::TransferPlanned { root, dest, plan, .. } => format!(
                        "Plan transfer {} -> {} ({} actionable, {} blocked, {} bytes to write, read-only)",
                        root.display(),
                        dest.display(),
                        plan.summary.actionable,
                        plan.summary.blocked,
                        plan.summary.bytes_to_write
                    ),
                    AgentResponse::CleanupPlanned {
                        root,
                        candidates,
                        reclaimable_bytes,
                        ..
                    } => format!(
                        "Plan cleanup under {} ({} candidates listed, {reclaimable_bytes} bytes reclaimable, read-only)",
                        root.display(),
                        candidates.len()
                    ),
                    AgentResponse::Trashed { original, trashed } => {
                        format!("Trash {} -> {}", original.display(), trashed.display())
                    }
                    _ => "ok".to_string(),
                };
                // The mutation already happened; a sink failure
                // cannot un-happen it, so it is surfaced via the
                // sticky audit_sink_error and gates all further
                // work rather than misreporting this call as failed.
                let _ = self.record_audit(&request, AuditOutcome::Completed, detail);
            }
            Err(e) => {
                let outcome = if e.is_denial() {
                    AuditOutcome::Denied
                } else {
                    AuditOutcome::Failed
                };
                let _ = self.record_audit(&request, outcome, e.to_string());
            }
        }
        result
    }

    /// Charge one request against the session quota/expiry. Charged
    /// before validation so refused probing also counts.
    fn charge_quota(&mut self, mutating: bool) -> AgentResult<()> {
        // Request cap/expiry first, and the request is charged even
        // if the mutation cap then refuses it, so probing the
        // mutation cap is not free.
        self.policy
            .quota
            .check(self.requests_done, 0, false, now_unix())?;
        self.requests_done += 1;
        self.policy
            .quota
            .check(0, self.mutations_done, mutating, now_unix())?;
        if mutating {
            self.mutations_done += 1;
        }
        Ok(())
    }

    /// Record one attempt in memory and, when configured, in the
    /// persistent hash-chained log. Sink failures are returned and
    /// made sticky (`audit_error`); the in-memory entry is kept
    /// either way, with `hash: None` marking the unpersisted one.
    fn record_audit(
        &mut self,
        request: &AgentRequest,
        outcome: AuditOutcome,
        detail: String,
    ) -> AgentResult<()> {
        // In-memory retention is bounded by
        // `policy.max_audit_entries` below; the persistent log is
        // the complete trail (subject to its rotation policy).
        let unix_time = now_unix();
        let paths = request.audit_paths();
        // Privacy: search query text is never recorded, only its
        // length (plan descriptions embed the query, so rebuild
        // the detail for search requests instead of trusting it).
        let detail = match request {
            AgentRequest::Search { root, query, .. } => match outcome {
                AuditOutcome::Completed | AuditOutcome::DryRun => format!(
                    "Search under {} (query {} chars)",
                    root.display(),
                    query.chars().count()
                ),
                AuditOutcome::Denied | AuditOutcome::Failed => {
                    if query.is_empty() {
                        detail
                    } else {
                        detail.replace(query.as_str(), "<query>")
                    }
                }
            },
            _ => detail,
        };
        // Detail for the persisted record: paths are part of the
        // trail (as before), file contents and secrets never are.
        // Search query text is recorded by length only.
        let persisted_detail = if paths.is_empty() {
            detail.clone()
        } else {
            let joined = paths
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            format!("{detail} [{joined}]")
        };
        let mut entry = AuditEntry {
            seq: self.next_seq,
            at_unix: unix_time,
            actor: self.actor.clone(),
            action: request.kind().to_string(),
            target: String::new(),
            paths,
            outcome,
            ok: matches!(outcome, AuditOutcome::Completed | AuditOutcome::DryRun),
            detail,
            undo_note: String::new(),
            hash: None,
        };
        let mut result = Ok(());
        let actor = self.actor.clone();
        if let Some(sink) = &mut self.audit_sink {
            match sink.append(AuditRecord {
                unix_time,
                actor: &actor,
                action: request.kind(),
                outcome: outcome.label(),
                detail: &persisted_detail,
            }) {
                Ok(stored) => {
                    entry.seq = stored.seq;
                    entry.hash = Some(stored.hash_hex());
                }
                Err(e) => {
                    let reason = e.to_string();
                    self.audit_error = Some(reason.clone());
                    result = Err(AgentError::Io {
                        reason: format!("audit sink append failed: {reason}"),
                    });
                }
            }
        }
        self.next_seq = entry.seq + 1;
        self.audit.push(entry);
        let cap = self.policy.max_audit_entries;
        if cap > 0 && self.audit.len() > cap {
            let excess = self.audit.len() - cap;
            self.audit.drain(..excess);
        }
        result
    }

    // -- policy resolution -------------------------------------------------

    /// Access granted for a canonical path: the longest matching root
    /// wins, so nested restrictions hold. `None` = outside all roots.
    fn access_for(&self, canonical: &Path) -> Option<Access> {
        self.roots
            .iter()
            .filter(|g| canonical.starts_with(&g.path))
            .max_by_key(|g| g.path.as_os_str().len())
            .map(|g| g.access)
    }

    fn require(&self, canonical: &Path, needed: Access) -> AgentResult<()> {
        match self.access_for(canonical) {
            None => Err(AgentError::OutsideRoot {
                path: canonical.to_path_buf(),
            }),
            Some(granted) if granted.allows(needed) => Ok(()),
            Some(Access::Deny) => Err(AgentError::PermissionDenied {
                reason: format!("{} is in a denied root", canonical.display()),
            }),
            Some(_) => Err(AgentError::PermissionDenied {
                reason: format!("{} is in a read-only root", canonical.display()),
            }),
        }
    }

    /// Resolve an existing path: canonicalize (following symlinks, so a
    /// link escaping its root resolves outside and is denied) and check
    /// the grant.
    fn resolve_existing(&self, path: &Path, needed: Access) -> AgentResult<PathBuf> {
        if fs::symlink_metadata(path).is_err() {
            return Err(AgentError::NotFound {
                path: path.to_path_buf(),
            });
        }
        let canonical = fs::canonicalize(path).map_err(|_| AgentError::NotFound {
            path: path.to_path_buf(),
        })?;
        self.require(&canonical, needed)?;
        self.check_windows_names(&canonical)?;
        Ok(canonical)
    }

    /// Resolve a destination that may not exist yet. The parent must
    /// exist (agents create folders explicitly with `CreateDir`), is
    /// canonicalized (so a symlinked parent cannot smuggle the write
    /// outside a root), and the final component must be a bare name.
    fn resolve_destination(&self, dest: &Path) -> AgentResult<PathBuf> {
        let name = dest.file_name().ok_or_else(|| AgentError::InvalidInput {
            reason: format!("destination has no file name: {}", dest.display()),
        })?;
        let parent = dest.parent().filter(|p| !p.as_os_str().is_empty());
        let parent = match parent {
            Some(p) => p.to_path_buf(),
            None => PathBuf::from("."),
        };
        let canonical_parent =
            fs::canonicalize(&parent).map_err(|_| AgentError::NotFound { path: parent })?;
        if !canonical_parent.is_dir() {
            return Err(AgentError::InvalidInput {
                reason: format!(
                    "destination parent is not a directory: {}",
                    canonical_parent.display()
                ),
            });
        }
        let name_str = name.to_string_lossy();
        if let Some(reason) = crabby_agent_types::windows_unsafe_name_reason(&name_str) {
            return Err(AgentError::InvalidInput {
                reason: format!("unsafe destination name {name_str:?}: {reason}"),
            });
        }
        let resolved = canonical_parent.join(name);
        self.require(&resolved, Access::ReadWrite)?;
        self.check_windows_names(&resolved)?;
        // Planting/renaming-into a credential name is gated like
        // reading one, so copy/rename cannot launder a secret.
        self.check_not_sensitive(&resolved)?;
        Ok(resolved)
    }

    fn reject_root_itself(&self, canonical: &Path, verb: &str) -> AgentResult<()> {
        if self.roots.iter().any(|g| g.path == canonical) {
            return Err(AgentError::PermissionDenied {
                reason: format!(
                    "cannot {verb} a granted root itself: {}",
                    canonical.display()
                ),
            });
        }
        Ok(())
    }

    /// Reject Windows-unsafe components (ADS colon, reserved device
    /// names, trailing dot/space) below the matched grant root, on
    /// every platform. The root itself is host-chosen and exempt.
    fn check_windows_names(&self, canonical: &Path) -> AgentResult<()> {
        let root = self
            .roots
            .iter()
            .filter(|g| canonical.starts_with(&g.path))
            .max_by_key(|g| g.path.as_os_str().len());
        if let Some(root) = root {
            if let Ok(rel) = canonical.strip_prefix(&root.path) {
                for component in rel.components() {
                    let name = component.as_os_str().to_string_lossy();
                    if let Some(reason) = crabby_agent_types::windows_unsafe_name_reason(&name) {
                        return Err(AgentError::InvalidInput {
                            reason: format!("unsafe name {name:?}: {reason}"),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// Credential-named paths are denied to read/copy/move/rename
    /// even under a grant, unless the host opted in. Any component
    /// counts (`credentials/aws.json` is as sensitive as `.env`).
    /// Trash is exempt: removing a secret into the agent trash is
    /// undoable and does not expose its contents.
    fn check_not_sensitive(&self, canonical: &Path) -> AgentResult<()> {
        if self.policy.allow_sensitive_read {
            return Ok(());
        }
        let rel = self
            .roots
            .iter()
            .filter(|g| canonical.starts_with(&g.path))
            .max_by_key(|g| g.path.as_os_str().len())
            .and_then(|g| canonical.strip_prefix(&g.path).ok())
            .unwrap_or(canonical);
        for component in rel.components() {
            let name = component.as_os_str().to_string_lossy();
            if crabby_agent_types::is_sensitive_file_name(&name) {
                return Err(AgentError::PermissionDenied {
                    reason: format!(
                        "sensitive file name {name:?} is denied by default;                          host must grant sensitive read"
                    ),
                });
            }
        }
        Ok(())
    }

    /// A mutation must not relocate a nested grant boundary: moving,
    /// renaming, or trashing an ancestor of a nested root (e.g. a
    /// read-only vault or the audit/trash carve-out inside a
    /// read-write root) would move the protected subtree with it.
    fn reject_ancestor_of_nested_root(&self, canonical: &Path, verb: &str) -> AgentResult<()> {
        if self
            .roots
            .iter()
            .any(|g| g.path != canonical && g.path.starts_with(canonical))
        {
            return Err(AgentError::PermissionDenied {
                reason: format!(
                    "cannot {verb} {}: it contains a nested granted root",
                    canonical.display()
                ),
            });
        }
        Ok(())
    }

    /// Walk a tree about to be copied/moved/trashed. With `caps`,
    /// also enforce the copy size/file limits. Move/trash need
    /// the symlink check too: their cross-device fallback is
    /// copy+delete, which would otherwise materialize content
    /// from a symlink escaping the roots (and delete the
    /// original tree).
    ///
    /// Unless `allow_sensitive` (trash-bound moves only: the
    /// secret lands in the agent trash, outside every root,
    /// still under its sensitive name, and undo restores it),
    /// credential-named descendants and symlinks whose *target*
    /// is credential-named are refused. Checking only the tree
    /// root and the destination name left a laundering path:
    /// copy a folder containing `notes.txt -> ../.env` and the
    /// copy engine materializes the secret as a benign-named
    /// regular file the agent may then read.
    fn preflight_tree(&self, src: &Path, caps: bool, allow_sensitive: bool) -> AgentResult<()> {
        let mut files: u64 = 0;
        let mut bytes: u64 = 0;
        let mut stack = vec![src.to_path_buf()];
        while let Some(path) = stack.pop() {
            // A denied subtree inside the tree blocks copy/move/trash
            // of the whole tree (its contents must not be relocated
            // or materialized elsewhere).
            if self.access_for(&path) == Some(Access::Deny) {
                return Err(AgentError::PermissionDenied {
                    reason: format!("{} is in a denied root", path.display()),
                });
            }
            if path != src {
                if let Some(name) = path.file_name() {
                    let name = name.to_string_lossy();
                    if let Some(reason) = crabby_agent_types::windows_unsafe_name_reason(&name) {
                        return Err(AgentError::InvalidInput {
                            reason: format!("unsafe name {name:?}: {reason}"),
                        });
                    }
                    if !allow_sensitive
                        && !self.policy.allow_sensitive_read
                        && crabby_agent_types::is_sensitive_file_name(&name)
                    {
                        return Err(AgentError::PermissionDenied {
                            reason: format!(
                                "sensitive file name {name:?} inside {} is denied by \
                                 default; host must grant sensitive read",
                                src.display()
                            ),
                        });
                    }
                }
            }
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() {
                let target = fs::canonicalize(&path)
                    .map_err(|_| AgentError::NotFound { path: path.clone() })?;
                // The link itself sits inside a root (checked by the
                // walk); its target must too.
                self.require(&target, Access::ReadOnly)?;
                // A benign-named link to a credential-named target
                // is still the credential: copying/moving the tree
                // would materialize it under the link's name.
                if !allow_sensitive {
                    self.check_not_sensitive(&target)?;
                }
                if target.is_dir() {
                    return Err(AgentError::PermissionDenied {
                        reason: format!(
                            "refusing to copy through directory symlink: {}",
                            path.display()
                        ),
                    });
                }
                files += 1;
                bytes = bytes.saturating_add(fs::metadata(&target).map(|m| m.len()).unwrap_or(0));
            } else if meta.is_dir() {
                for item in fs::read_dir(&path)? {
                    stack.push(item?.path());
                }
            } else {
                files += 1;
                bytes = bytes.saturating_add(meta.len());
            }
            if caps && files > self.policy.max_copy_files {
                return Err(AgentError::LimitExceeded {
                    reason: format!("copy exceeds {} files", self.policy.max_copy_files),
                });
            }
            if caps && bytes > self.policy.max_copy_bytes {
                return Err(AgentError::LimitExceeded {
                    reason: format!("copy exceeds {} bytes", self.policy.max_copy_bytes),
                });
            }
        }
        Ok(())
    }

    fn validate(&self, request: &AgentRequest) -> AgentResult<Validated> {
        match request {
            AgentRequest::List {
                path,
                include_hidden,
                limit,
            } => {
                let path = self.resolve_existing(path, Access::ReadOnly)?;
                // Listing a credential-named directory (or a
                // benign symlink to one) enumerates its contents
                // under benign names; gate it like reading it.
                self.check_not_sensitive(&path)?;
                if !path.is_dir() {
                    return Err(AgentError::InvalidInput {
                        reason: format!("not a directory: {}", path.display()),
                    });
                }
                Ok(Validated::List {
                    path,
                    include_hidden: *include_hidden,
                    limit: self.cap(*limit),
                })
            }
            AgentRequest::Stat { path } => {
                let path = self.resolve_existing(path, Access::ReadOnly)?;
                self.check_not_sensitive(&path)?;
                Ok(Validated::Stat { path })
            }
            AgentRequest::Search {
                root,
                query,
                include_hidden,
                limit,
            } => {
                let root = self.resolve_existing(root, Access::ReadOnly)?;
                self.check_not_sensitive(&root)?;
                if !root.is_dir() {
                    return Err(AgentError::InvalidInput {
                        reason: format!("search root is not a directory: {}", root.display()),
                    });
                }
                if query.trim().is_empty() {
                    return Err(AgentError::InvalidInput {
                        reason: "empty search query".to_string(),
                    });
                }
                let parsed = parse_query(query);
                if parsed.has_content_terms() && !self.policy.allow_content_search {
                    return Err(AgentError::PermissionDenied {
                        reason: "content search is not granted".to_string(),
                    });
                }
                Ok(Validated::Search {
                    root,
                    query: query.clone(),
                    include_hidden: *include_hidden,
                    limit: self.cap(*limit),
                })
            }
            AgentRequest::ReadText { path, max_bytes } => {
                let path = self.resolve_existing(path, Access::ReadOnly)?;
                self.check_not_sensitive(&path)?;
                if !path.is_file() {
                    // Also rejects FIFOs/devices, whose read could block
                    // or stream unboundedly past the cap.
                    return Err(AgentError::InvalidInput {
                        reason: format!("not a regular file: {}", path.display()),
                    });
                }
                let cap = max_bytes
                    .unwrap_or(self.policy.max_read_bytes)
                    .min(self.policy.max_read_bytes);
                Ok(Validated::ReadText {
                    path,
                    max_bytes: cap,
                })
            }
            AgentRequest::Hash { path } => {
                let path = self.resolve_existing(path, Access::ReadOnly)?;
                self.check_not_sensitive(&path)?;
                let meta = fs::metadata(&path)?;
                if !meta.is_file() {
                    return Err(AgentError::InvalidInput {
                        reason: format!("not a regular file: {}", path.display()),
                    });
                }
                if meta.len() > self.policy.max_copy_bytes {
                    return Err(AgentError::LimitExceeded {
                        reason: format!("hash exceeds {} bytes", self.policy.max_copy_bytes),
                    });
                }
                Ok(Validated::Hash { path })
            }
            AgentRequest::Usage {
                path,
                include_hidden,
            } => {
                let path = self.resolve_existing(path, Access::ReadOnly)?;
                self.check_not_sensitive(&path)?;
                if !path.is_dir() {
                    return Err(AgentError::InvalidInput {
                        reason: format!("not a directory: {}", path.display()),
                    });
                }
                Ok(Validated::Usage {
                    path,
                    include_hidden: *include_hidden,
                })
            }
            AgentRequest::Copy {
                src,
                dest,
                conflict,
            } => {
                let src = self.resolve_existing(src, Access::ReadOnly)?;
                self.check_not_sensitive(&src)?;
                let dest = self.resolve_destination(dest)?;
                self.check_not_into_itself(&src, &dest, "copy")?;
                self.preflight_tree(&src, true, false)?;
                Ok(Validated::Copy {
                    src,
                    dest,
                    conflict: *conflict,
                })
            }
            AgentRequest::Move {
                src,
                dest,
                conflict,
            } => {
                let src = self.resolve_existing(src, Access::ReadWrite)?;
                self.check_not_sensitive(&src)?;
                self.reject_root_itself(&src, "move")?;
                self.reject_ancestor_of_nested_root(&src, "move")?;
                let dest = self.resolve_destination(dest)?;
                self.check_not_into_itself(&src, &dest, "move")?;
                self.preflight_tree(&src, false, false)?;
                Ok(Validated::Move {
                    src,
                    dest,
                    conflict: *conflict,
                })
            }
            AgentRequest::Rename { path, new_name } => {
                if new_name.is_empty()
                    || new_name.contains('/')
                    || new_name.contains('\\')
                    || new_name == "."
                    || new_name == ".."
                {
                    return Err(AgentError::InvalidInput {
                        reason: format!("bad name: {new_name:?}"),
                    });
                }
                if let Some(reason) = crabby_agent_types::windows_unsafe_name_reason(new_name) {
                    return Err(AgentError::InvalidInput {
                        reason: format!("unsafe name {new_name:?}: {reason}"),
                    });
                }
                let path = self.resolve_existing(path, Access::ReadWrite)?;
                self.check_not_sensitive(&path)?;
                self.reject_root_itself(&path, "rename")?;
                self.reject_ancestor_of_nested_root(&path, "rename")?;
                let dest = path
                    .parent()
                    .map(|p| p.join(new_name))
                    .unwrap_or_else(|| PathBuf::from(new_name));
                self.require(&dest, Access::ReadWrite)?;
                self.check_not_sensitive(&dest)?;
                if fs::symlink_metadata(&dest).is_ok() {
                    return Err(AgentError::Conflict { path: dest });
                }
                Ok(Validated::Rename {
                    path,
                    new_name: new_name.clone(),
                    dest,
                })
            }
            AgentRequest::BatchRenamePlan { renames } => {
                if renames.is_empty() {
                    return Err(AgentError::InvalidInput {
                        reason: "batch rename plan needs at least one rename".to_string(),
                    });
                }
                if renames.len() > self.policy.max_entries {
                    return Err(AgentError::LimitExceeded {
                        reason: format!(
                            "batch rename plan of {} exceeds cap {}",
                            renames.len(),
                            self.policy.max_entries
                        ),
                    });
                }
                let mut requests = Vec::with_capacity(renames.len());
                for (path, new_name) in renames {
                    if new_name.is_empty()
                        || new_name.contains('/')
                        || new_name.contains('\\')
                        || new_name == "."
                        || new_name == ".."
                    {
                        return Err(AgentError::InvalidInput {
                            reason: format!("bad name: {new_name:?}"),
                        });
                    }
                    if let Some(reason) = crabby_agent_types::windows_unsafe_name_reason(new_name) {
                        return Err(AgentError::InvalidInput {
                            reason: format!("unsafe name {new_name:?}: {reason}"),
                        });
                    }
                    // Preview only: read access suffices, but
                    // sensitive/denied paths stay invisible and
                    // the destination must sit in a granted root.
                    let path = self.resolve_existing(path, Access::ReadOnly)?;
                    self.check_not_sensitive(&path)?;
                    let dest = path
                        .parent()
                        .map(|p| p.join(new_name))
                        .unwrap_or_else(|| PathBuf::from(new_name));
                    self.require(&dest, Access::ReadOnly)?;
                    self.check_not_sensitive(&dest)?;
                    requests.push(crate::opjournal::RenameRequest::new(path, dest));
                }
                Ok(Validated::BatchRenamePlan { requests })
            }
            AgentRequest::CreateDir { path } => {
                let path = self.resolve_destination(path)?;
                if fs::symlink_metadata(&path).is_ok() {
                    return Err(AgentError::Conflict { path });
                }
                Ok(Validated::CreateDir { path })
            }
            AgentRequest::ChecksumCreate {
                path,
                include_hidden,
                algorithm,
            } => {
                // Bounded write: the folder itself must be in a
                // read-write root (a read-only folder can be
                // verified, never given a manifest), and the
                // manifest destination is judged separately so
                // a nested carve-out still wins.
                let root = self.resolve_existing(path, Access::ReadWrite)?;
                self.check_not_sensitive(&root)?;
                if !root.is_dir() {
                    return Err(AgentError::InvalidInput {
                        reason: format!("not a directory: {}", root.display()),
                    });
                }
                let manifest = root.join(algorithm.manifest_name());
                self.require(&manifest, Access::ReadWrite)?;
                self.check_not_sensitive(&manifest)?;
                if fs::symlink_metadata(&manifest).is_ok() {
                    // Never overwrite an existing manifest (GUI
                    // parity): the agent trashes/renames it
                    // first if a fresh one is wanted.
                    return Err(AgentError::Conflict { path: manifest });
                }
                Ok(Validated::ChecksumCreate {
                    root,
                    manifest,
                    include_hidden: *include_hidden,
                    algorithm: *algorithm,
                })
            }
            AgentRequest::ChecksumVerify { path } => {
                let path = self.resolve_existing(path, Access::ReadOnly)?;
                self.check_not_sensitive(&path)?;
                let (root, manifest) = if path.is_dir() {
                    let manifest = crate::checksum::find_manifest(&path).ok_or_else(|| {
                        AgentError::NotFound {
                            path: path.join(crate::checksum::MANIFEST_NAME),
                        }
                    })?;
                    (path, manifest)
                } else if path.is_file() {
                    let root = path.parent().map(|p| p.to_path_buf()).ok_or_else(|| {
                        AgentError::InvalidInput {
                            reason: format!("manifest has no parent folder: {}", path.display()),
                        }
                    })?;
                    (root, path)
                } else {
                    return Err(AgentError::InvalidInput {
                        reason: format!("not a directory or manifest file: {}", path.display()),
                    });
                };
                // The manifest found inside a folder was not
                // itself resolved: judge it (and the root it
                // describes) under the same grants.
                self.require(&root, Access::ReadOnly)?;
                self.require(&manifest, Access::ReadOnly)?;
                self.check_not_sensitive(&manifest)?;
                Ok(Validated::ChecksumVerify { root, manifest })
            }
            AgentRequest::DuplicatesFind {
                path,
                include_hidden,
                rule,
            } => {
                let root = self.resolve_existing(path, Access::ReadOnly)?;
                self.check_not_sensitive(&root)?;
                if !root.is_dir() {
                    return Err(AgentError::InvalidInput {
                        reason: format!("not a directory: {}", root.display()),
                    });
                }
                Ok(Validated::DuplicatesFind {
                    root,
                    include_hidden: *include_hidden,
                    rule: *rule,
                })
            }
            AgentRequest::DuplicatesDetectPlan {
                path,
                include_hidden,
                keeper,
                limit,
            } => {
                let root = self.resolve_existing(path, Access::ReadOnly)?;
                self.check_not_sensitive(&root)?;
                if !root.is_dir() {
                    return Err(AgentError::InvalidInput {
                        reason: format!("not a directory: {}", root.display()),
                    });
                }
                if *limit == Some(0) {
                    return Err(AgentError::InvalidInput {
                        reason: "limit must be at least 1".to_string(),
                    });
                }
                Ok(Validated::DuplicatesDetectPlan {
                    root,
                    include_hidden: *include_hidden,
                    keeper: *keeper,
                    limit: self.cap(*limit),
                })
            }
            AgentRequest::StorageAnalyze {
                path,
                include_hidden,
                stale_days,
                limit,
            } => {
                let root = self.resolve_existing(path, Access::ReadOnly)?;
                self.check_not_sensitive(&root)?;
                if !root.is_dir() {
                    return Err(AgentError::InvalidInput {
                        reason: format!("not a directory: {}", root.display()),
                    });
                }
                let stale_days = stale_days.unwrap_or(365);
                if stale_days > 36_500 {
                    return Err(AgentError::InvalidInput {
                        reason: format!("stale_days too large: {stale_days}"),
                    });
                }
                if *limit == Some(0) {
                    return Err(AgentError::InvalidInput {
                        reason: "limit must be at least 1".to_string(),
                    });
                }
                Ok(Validated::StorageAnalyze {
                    root,
                    include_hidden: *include_hidden,
                    stale_days,
                    limit: self.cap(*limit),
                })
            }
            AgentRequest::OrganizePlan {
                path,
                include_hidden,
                rules,
                collision,
                limit,
            } => {
                let root = self.resolve_existing(path, Access::ReadOnly)?;
                self.check_not_sensitive(&root)?;
                if !root.is_dir() {
                    return Err(AgentError::InvalidInput {
                        reason: format!("not a directory: {}", root.display()),
                    });
                }
                if rules.is_empty() {
                    return Err(AgentError::InvalidInput {
                        reason: "organize plan needs at least one rule".to_string(),
                    });
                }
                if rules.len() > crate::organize_plan::MAX_ORGANIZE_RULES {
                    return Err(AgentError::InvalidInput {
                        reason: format!(
                            "organize plan of {} rules exceeds cap {}",
                            rules.len(),
                            crate::organize_plan::MAX_ORGANIZE_RULES
                        ),
                    });
                }
                if *limit == Some(0) {
                    return Err(AgentError::InvalidInput {
                        reason: "limit must be at least 1".to_string(),
                    });
                }
                Ok(Validated::OrganizePlan {
                    root,
                    include_hidden: *include_hidden,
                    rules: rules.clone(),
                    collision: *collision,
                    limit: self.cap(*limit),
                })
            }
            AgentRequest::TransferPlan {
                path,
                dest,
                include_hidden,
                conflict,
                verify,
                workers,
                bandwidth_bps,
                limit,
            } => {
                let root = self.resolve_existing(path, Access::ReadOnly)?;
                self.check_not_sensitive(&root)?;
                let dest = self.resolve_existing(dest, Access::ReadOnly)?;
                self.check_not_sensitive(&dest)?;
                if !root.is_dir() || !dest.is_dir() {
                    return Err(AgentError::InvalidInput {
                        reason: "transfer plan source and destination must be directories"
                            .to_string(),
                    });
                }
                if root == dest || dest.starts_with(&root) || root.starts_with(&dest) {
                    return Err(AgentError::InvalidInput {
                        reason: "transfer plan source and destination must not contain each other"
                            .to_string(),
                    });
                }
                let workers = workers.unwrap_or(4);
                if workers == 0 || workers > crate::transfer_plan::MAX_TRANSFER_WORKERS {
                    return Err(AgentError::InvalidInput {
                        reason: format!(
                            "workers must be 1..={}",
                            crate::transfer_plan::MAX_TRANSFER_WORKERS
                        ),
                    });
                }
                if *bandwidth_bps == Some(0) {
                    return Err(AgentError::InvalidInput {
                        reason: "bandwidth_bps must be at least 1".to_string(),
                    });
                }
                if *limit == Some(0) {
                    return Err(AgentError::InvalidInput {
                        reason: "limit must be at least 1".to_string(),
                    });
                }
                Ok(Validated::TransferPlan {
                    root,
                    dest,
                    include_hidden: *include_hidden,
                    conflict: *conflict,
                    verify: *verify,
                    workers,
                    bandwidth_bps: *bandwidth_bps,
                    limit: self.cap(*limit),
                })
            }
            AgentRequest::CleanupPlan {
                path,
                include_hidden,
                categories,
                limit,
            } => {
                let root = self.resolve_existing(path, Access::ReadOnly)?;
                self.check_not_sensitive(&root)?;
                if !root.is_dir() {
                    return Err(AgentError::InvalidInput {
                        reason: format!("not a directory: {}", root.display()),
                    });
                }
                if crate::cleanup::is_protected_path(&root) {
                    return Err(AgentError::InvalidInput {
                        reason: format!(
                            "refusing cleanup scan of protected location: {}",
                            root.display()
                        ),
                    });
                }
                if *limit == Some(0) {
                    return Err(AgentError::InvalidInput {
                        reason: "limit must be at least 1".to_string(),
                    });
                }
                let mut categories = categories.clone();
                categories.sort();
                categories.dedup();
                Ok(Validated::CleanupPlan {
                    root,
                    include_hidden: *include_hidden,
                    categories,
                    limit: self.cap(*limit),
                })
            }
            AgentRequest::IndexStatus { path } => {
                let path = self.resolve_existing(path, Access::ReadOnly)?;
                self.check_not_sensitive(&path)?;
                if !path.is_file() {
                    return Err(AgentError::InvalidInput {
                        reason: format!("not a regular file: {}", path.display()),
                    });
                }
                Ok(Validated::IndexStatus { path })
            }
            AgentRequest::SavedSearches { path } => {
                let path = self.resolve_existing(path, Access::ReadOnly)?;
                self.check_not_sensitive(&path)?;
                if !path.is_file() {
                    return Err(AgentError::InvalidInput {
                        reason: format!("not a regular file: {}", path.display()),
                    });
                }
                Ok(Validated::SavedSearches { path })
            }
            AgentRequest::Properties { path } => {
                let path = self.resolve_existing(path, Access::ReadOnly)?;
                self.check_not_sensitive(&path)?;
                Ok(Validated::Properties { path })
            }
            AgentRequest::FolderCustomization { path } => {
                let path = self.resolve_existing(path, Access::ReadOnly)?;
                self.check_not_sensitive(&path)?;
                if !path.is_dir() {
                    return Err(AgentError::InvalidInput {
                        reason: format!("not a directory: {}", path.display()),
                    });
                }
                Ok(Validated::FolderCustomization { path })
            }
            AgentRequest::Preview { path, max_lines } => {
                let path = self.resolve_existing(path, Access::ReadOnly)?;
                self.check_not_sensitive(&path)?;
                if !path.is_file() {
                    return Err(AgentError::InvalidInput {
                        reason: format!("not a regular file: {}", path.display()),
                    });
                }
                if *max_lines == Some(0) {
                    return Err(AgentError::InvalidInput {
                        reason: "max_lines must be at least 1".to_string(),
                    });
                }
                Ok(Validated::Preview {
                    path,
                    max_lines: max_lines.unwrap_or(40).min(200),
                })
            }
            AgentRequest::TrashStatus { path, max_age_days } => {
                let path = self.resolve_existing(path, Access::ReadOnly)?;
                self.check_not_sensitive(&path)?;
                if !path.is_dir() {
                    return Err(AgentError::InvalidInput {
                        reason: format!("trash root is not a directory: {}", path.display()),
                    });
                }
                let max_age_days = max_age_days.unwrap_or(30);
                if !(0..=36_500).contains(&max_age_days) {
                    return Err(AgentError::InvalidInput {
                        reason: format!("max_age_days out of range: {max_age_days}"),
                    });
                }
                Ok(Validated::TrashStatus { path, max_age_days })
            }
            AgentRequest::DropPlan {
                sources,
                dest,
                effect,
            } => {
                if sources.is_empty() {
                    return Err(AgentError::InvalidInput {
                        reason: "drop plan needs at least one source".to_string(),
                    });
                }
                if sources.len() > self.policy.max_entries {
                    return Err(AgentError::LimitExceeded {
                        reason: format!(
                            "drop plan of {} sources exceeds cap {}",
                            sources.len(),
                            self.policy.max_entries
                        ),
                    });
                }
                if *effect == crate::drag_drop::DropEffect::None {
                    return Err(AgentError::InvalidInput {
                        reason: "drop effect must be copy, move, or link".to_string(),
                    });
                }
                let mut resolved = Vec::with_capacity(sources.len());
                for source in sources {
                    let source = self.resolve_existing(source, Access::ReadOnly)?;
                    self.check_not_sensitive(&source)?;
                    resolved.push(source);
                }
                let dest = self.resolve_existing(dest, Access::ReadOnly)?;
                self.check_not_sensitive(&dest)?;
                if !dest.is_dir() {
                    return Err(AgentError::InvalidInput {
                        reason: format!("drop destination is not a directory: {}", dest.display()),
                    });
                }
                Ok(Validated::DropPlan {
                    sources: resolved,
                    dest,
                    effect: *effect,
                })
            }

            AgentRequest::CompareFolders {
                left,
                right,
                hash,
                include_hidden,
                limit,
            } => {
                let (left, right) = self.resolve_compare_roots(left, right)?;
                if *limit == Some(0) {
                    return Err(AgentError::InvalidInput {
                        reason: "limit must be at least 1".to_string(),
                    });
                }
                Ok(Validated::CompareFolders {
                    left,
                    right,
                    hash: *hash,
                    include_hidden: *include_hidden,
                    limit: self.cap(*limit),
                })
            }
            AgentRequest::SyncPlan {
                left,
                right,
                mode,
                hash,
                include_hidden,
                limit,
            } => {
                let (left, right) = self.resolve_compare_roots(left, right)?;
                if *limit == Some(0) {
                    return Err(AgentError::InvalidInput {
                        reason: "limit must be at least 1".to_string(),
                    });
                }
                Ok(Validated::SyncPlan {
                    left,
                    right,
                    mode: *mode,
                    hash: *hash,
                    include_hidden: *include_hidden,
                    limit: self.cap(*limit),
                })
            }
            AgentRequest::NameAudit { path, limit } => {
                let path = self.resolve_existing(path, Access::ReadOnly)?;
                self.check_not_sensitive(&path)?;
                if !path.is_dir() {
                    return Err(AgentError::InvalidInput {
                        reason: format!("name audit root is not a directory: {}", path.display()),
                    });
                }
                if *limit == Some(0) {
                    return Err(AgentError::InvalidInput {
                        reason: "limit must be at least 1".to_string(),
                    });
                }
                Ok(Validated::NameAudit {
                    path,
                    limit: self.cap(*limit),
                })
            }
            AgentRequest::LinkScan { path, limit } => {
                let path = self.resolve_existing(path, Access::ReadOnly)?;
                self.check_not_sensitive(&path)?;
                if !path.is_dir() {
                    return Err(AgentError::InvalidInput {
                        reason: format!("link scan root is not a directory: {}", path.display()),
                    });
                }
                if *limit == Some(0) {
                    return Err(AgentError::InvalidInput {
                        reason: "limit must be at least 1".to_string(),
                    });
                }
                Ok(Validated::LinkScan {
                    path,
                    limit: self.cap(*limit),
                })
            }
            AgentRequest::JournalStatus { path, limit } => {
                let path = self.resolve_existing(path, Access::ReadOnly)?;
                self.check_not_sensitive(&path)?;
                if !path.is_file() {
                    return Err(AgentError::InvalidInput {
                        reason: format!("not a regular file: {}", path.display()),
                    });
                }
                if *limit == Some(0) {
                    return Err(AgentError::InvalidInput {
                        reason: "limit must be at least 1".to_string(),
                    });
                }
                Ok(Validated::JournalStatus {
                    path,
                    limit: self.cap(*limit),
                })
            }
            AgentRequest::Trash { path } => {
                if !self.policy.allow_trash {
                    return Err(AgentError::PermissionDenied {
                        reason: "trash is not granted".to_string(),
                    });
                }
                let path = self.resolve_existing(path, Access::ReadWrite)?;
                self.reject_root_itself(&path, "trash")?;
                self.reject_ancestor_of_nested_root(&path, "trash")?;
                self.preflight_tree(&path, false, true)?;
                Ok(Validated::Trash { path })
            }
            AgentRequest::Undo => {
                if self.undo_stack.is_empty() {
                    Err(AgentError::NothingToUndo)
                } else {
                    Ok(Validated::Undo)
                }
            }
            AgentRequest::Redo => {
                if self.redo_stack.is_empty() {
                    Err(AgentError::NothingToRedo)
                } else {
                    Ok(Validated::Redo)
                }
            }
        }
    }

    /// Resolve both compare roots: existing folders inside the
    /// grant, not credential-named, neither containing the other
    /// (a sync plan over nested roots could delete its own source).
    fn resolve_compare_roots(&self, left: &Path, right: &Path) -> AgentResult<(PathBuf, PathBuf)> {
        let left = self.resolve_existing(left, Access::ReadOnly)?;
        self.check_not_sensitive(&left)?;
        let right = self.resolve_existing(right, Access::ReadOnly)?;
        self.check_not_sensitive(&right)?;
        if !left.is_dir() || !right.is_dir() {
            return Err(AgentError::InvalidInput {
                reason: "compare roots must both be directories".to_string(),
            });
        }
        if left == right || left.starts_with(&right) || right.starts_with(&left) {
            return Err(AgentError::InvalidInput {
                reason: "compare roots must not be the same folder or contain each other"
                    .to_string(),
            });
        }
        Ok((left, right))
    }

    /// True when any component of a relative compare path is
    /// credential-named: such entries are excluded from agent
    /// compare/sync/name-audit results and only counted.
    fn rel_is_sensitive(rel: &str) -> bool {
        // Judge the decoded name (chief1511): a credential file
        // with a non-UTF-8 suffix must not slip the exclusion
        // behind its percent-escaped spelling.
        match crate::folder_compare::decode_compare_rel(rel) {
            Some(decoded) => decoded.components().any(|part| {
                crabby_agent_types::is_sensitive_file_name(&part.as_os_str().to_string_lossy())
            }),
            None => rel
                .split('/')
                .any(|part| crabby_agent_types::is_sensitive_file_name(part)),
        }
    }

    fn compare_report(
        &self,
        left: &Path,
        right: &Path,
        hash: crate::folder_compare::FolderHashMode,
        include_hidden: bool,
    ) -> AgentResult<crate::folder_compare::FolderCompareReport> {
        let opts = crate::folder_compare::FolderCompareOptions {
            hash,
            include_hidden,
            max_entries: self.policy.max_entries.saturating_mul(20).max(1_000),
            ..Default::default()
        };
        crate::folder_compare::compare_folders(
            left,
            right,
            &opts,
            &std::sync::atomic::AtomicBool::new(false),
        )
        .map_err(|e| AgentError::Io {
            reason: e.to_string(),
        })
    }

    fn run_compare_folders(
        &self,
        left: PathBuf,
        right: PathBuf,
        hash: crate::folder_compare::FolderHashMode,
        include_hidden: bool,
        limit: usize,
    ) -> AgentResult<AgentResponse> {
        let report = self.compare_report(&left, &right, hash, include_hidden)?;
        let mut excluded = 0usize;
        let mut entries = Vec::new();
        let mut total_differences = 0usize;
        for entry in report.differences() {
            if Self::rel_is_sensitive(&entry.rel) {
                excluded += 1;
                continue;
            }
            total_differences += 1;
            if entries.len() < limit {
                let mut entry = entry.clone();
                // Digests stay host-side; identity is in the status.
                if let Some(side) = &mut entry.left {
                    side.sha256_hex = None;
                }
                if let Some(side) = &mut entry.right {
                    side.sha256_hex = None;
                }
                entries.push(entry);
            }
        }
        Ok(AgentResponse::CompareFolders {
            left,
            right,
            summary: report.summary,
            entries,
            total_differences,
            excluded_entries: excluded,
            failures: report.total_failures as usize,
            truncated: report.truncated || report.cancelled,
            case_collisions: report.case_collisions.len(),
            normalization_collisions: report.normalization_collisions.len(),
            non_utf8_entries: report.non_utf8_entries,
        })
    }

    fn run_sync_plan(
        &self,
        left: PathBuf,
        right: PathBuf,
        mode: crate::folder_compare::FolderSyncMode,
        hash: crate::folder_compare::FolderHashMode,
        include_hidden: bool,
        limit: usize,
    ) -> AgentResult<AgentResponse> {
        let report = self.compare_report(&left, &right, hash, include_hidden)?;
        let plan = crate::folder_compare::plan_folder_sync(&report, mode);
        let mut excluded = 0usize;
        let mut actions = Vec::new();
        let mut total_actions = 0usize;
        // Summary is recomputed over the disclosed actions only,
        // so excluded sensitive entries cannot be probed through
        // copy/delete counts either.
        let mut summary = crate::folder_compare::FolderSyncSummary::default();
        for action in &plan.actions {
            if Self::rel_is_sensitive(&action.rel) {
                excluded += 1;
                continue;
            }
            total_actions += 1;
            match action.kind {
                crate::folder_compare::FolderSyncActionKind::CopyLeftToRight
                | crate::folder_compare::FolderSyncActionKind::CopyRightToLeft => {
                    summary.copies += 1;
                    summary.copy_bytes = summary.copy_bytes.saturating_add(action.bytes);
                }
                crate::folder_compare::FolderSyncActionKind::DeleteLeft
                | crate::folder_compare::FolderSyncActionKind::DeleteRight => {
                    summary.deletes += 1;
                    summary.delete_bytes = summary.delete_bytes.saturating_add(action.bytes);
                }
                crate::folder_compare::FolderSyncActionKind::Conflict => summary.conflicts += 1,
                crate::folder_compare::FolderSyncActionKind::Skip => summary.skips += 1,
            }
            if actions.len() < limit {
                actions.push(action.clone());
            }
        }
        Ok(AgentResponse::SyncPlan {
            left,
            right,
            mode,
            summary,
            actions,
            total_actions,
            excluded_entries: excluded,
            from_partial_scan: plan.from_partial_scan,
        })
    }

    fn run_name_audit(&self, path: PathBuf, limit: usize) -> AgentResponse {
        let audit = crate::namecheck::audit_tree(
            &path,
            crate::namecheck::NameAuditOptions {
                max_entries: self.policy.max_entries.saturating_mul(20).max(1_000),
                ..Default::default()
            },
            &std::sync::atomic::AtomicBool::new(false),
        );
        let mut excluded = 0usize;
        let mut issues = Vec::new();
        let mut total_issues = 0usize;
        let mut counts: std::collections::HashMap<&'static str, usize> =
            std::collections::HashMap::new();
        for issue in audit.issues {
            let rel = issue
                .path
                .strip_prefix(&path)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| issue.name.clone());
            if Self::rel_is_sensitive(&rel) {
                excluded += 1;
                continue;
            }
            total_issues += 1;
            *counts.entry(issue.kind.tag()).or_default() += 1;
            if issues.len() < limit {
                issues.push(issue);
            }
        }
        let mut counts_by_tag: Vec<(&'static str, usize)> = counts.into_iter().collect();
        counts_by_tag.sort_unstable();
        AgentResponse::NameAudit {
            path,
            scanned: audit.scanned,
            truncated: audit.truncated,
            issues,
            total_issues,
            excluded_entries: excluded,
            counts_by_tag,
        }
    }

    fn run_link_scan(&self, path: PathBuf, limit: usize) -> AgentResult<AgentResponse> {
        let report = crate::links::scan_links(
            &path,
            &crate::links::ScanOptions {
                max_entries: self.policy.max_entries.saturating_mul(20).max(1_000),
                ..Default::default()
            },
            &std::sync::atomic::AtomicBool::new(false),
        )
        .map_err(|e| AgentError::Io {
            reason: e.to_string(),
        })?;
        let mut excluded = 0usize;
        let mut problems = Vec::new();
        let mut total_problems = 0usize;
        for info in report.broken.iter().chain(report.looping.iter()) {
            let rel = info
                .path
                .strip_prefix(&path)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| {
                    info.path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default()
                });
            // A benign-named link pointing at a credential-named
            // target would disclose that target's name and
            // location; exclude and count it instead.
            let target_sensitive = info
                .final_target
                .as_ref()
                .is_some_and(|t| self.check_not_sensitive(t).is_err())
                || info.stored_target.as_ref().is_some_and(|t| {
                    t.components().any(|c| {
                        crabby_agent_types::is_sensitive_file_name(&c.as_os_str().to_string_lossy())
                    })
                });
            if Self::rel_is_sensitive(&rel) || target_sensitive {
                excluded += 1;
                continue;
            }
            total_problems += 1;
            if problems.len() < limit {
                problems.push(info.clone());
            }
        }
        Ok(AgentResponse::LinkScan {
            path,
            entries_seen: report.entries_seen,
            links_seen: report.links_seen,
            ok_links: report.ok_links,
            problems,
            total_problems,
            excluded_entries: excluded,
            truncated: report.truncated,
        })
    }

    fn run_journal_status(&self, path: PathBuf, limit: usize) -> AgentResult<AgentResponse> {
        let file_bytes = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let store = crate::opjournal::JournalStore::new(path.clone());
        let (journal, dropped_lines) = store.load().map_err(|e| AgentError::InvalidInput {
            reason: format!("not a readable operation journal: {e}"),
        })?;
        let summary = journal.summary();
        let mut recent = Vec::new();
        let mut excluded_transactions = 0usize;
        let mut visible = 0usize;
        for txn in journal.transactions.iter().rev() {
            // A step touching a credential-named path withholds
            // the whole transaction from the list: even its kind
            // mix/timing is that file's activity record.
            let sensitive = txn.steps.iter().any(|step| {
                let (before, after) = step.kind.before_after();
                [before, Some(after)].into_iter().flatten().any(|p| {
                    p.components().any(|c| {
                        crabby_agent_types::is_sensitive_file_name(&c.as_os_str().to_string_lossy())
                    })
                })
            });
            if sensitive {
                excluded_transactions += 1;
                continue;
            }
            visible += 1;
            if recent.len() >= limit {
                continue;
            }
            let mut kinds: std::collections::HashMap<&'static str, usize> =
                std::collections::HashMap::new();
            for step in &txn.steps {
                *kinds.entry(step.kind.label()).or_default() += 1;
            }
            let mut kinds: Vec<(&'static str, usize)> = kinds.into_iter().collect();
            kinds.sort_unstable();
            recent.push(AgentJournalTransaction {
                id: txn.id,
                created_unix: txn.created_unix,
                state: txn.state,
                steps: txn.steps.len(),
                done_steps: txn.done_steps(),
                failed_steps: txn
                    .steps
                    .iter()
                    .filter(|s| s.state == crate::opjournal::StepState::Failed)
                    .count(),
                kinds,
            });
        }
        Ok(AgentResponse::JournalStatus {
            path,
            file_bytes,
            dropped_lines,
            summary,
            truncated: visible > recent.len(),
            recent,
            excluded_transactions,
        })
    }

    fn cap(&self, requested: Option<usize>) -> usize {
        requested
            .unwrap_or(self.policy.max_entries)
            .min(self.policy.max_entries)
    }

    fn check_not_into_itself(&self, src: &Path, dest: &Path, verb: &str) -> AgentResult<()> {
        if dest == src {
            return Err(AgentError::InvalidInput {
                reason: format!("cannot {verb} a path onto itself: {}", src.display()),
            });
        }
        if src.is_dir() && dest.starts_with(src) {
            return Err(AgentError::InvalidInput {
                reason: format!(
                    "cannot {verb} a folder into itself: {} -> {}",
                    src.display(),
                    dest.display()
                ),
            });
        }
        Ok(())
    }

    // -- execution ---------------------------------------------------------

    fn run(&mut self, validated: Validated) -> AgentResult<AgentResponse> {
        let cancel = AtomicBool::new(false);
        match validated {
            Validated::List {
                path,
                include_hidden,
                limit,
            } => {
                let listing = list_directory(&path)?;
                let mut entries: Vec<AgentEntry> = listing
                    .entries
                    .iter()
                    .filter(|e| include_hidden || !e.is_hidden)
                    // Denied subtrees, credential names, and
                    // Windows-unsafe names are invisible, not just
                    // unreadable (existence is information).
                    .filter(|e| self.access_for(&e.path) != Some(Access::Deny))
                    .filter(|e| {
                        self.policy.allow_sensitive_read
                            || !crabby_agent_types::is_sensitive_file_name(&e.name)
                    })
                    // A benign-named symlink is judged by its
                    // target: links escaping the roots, into a
                    // denied subtree, or onto a credential-named
                    // file are invisible, matching search. The
                    // link's own path is inside the root either
                    // way, so the lexical filters above cannot
                    // see this.
                    .filter(|e| {
                        !e.is_symlink
                            || fs::canonicalize(&e.path).is_ok_and(|target| {
                                self.access_for(&target)
                                    .is_some_and(|a| a.allows(Access::ReadOnly))
                                    && self.check_not_sensitive(&target).is_ok()
                            })
                    })
                    .filter(|e| crabby_agent_types::windows_unsafe_name_reason(&e.name).is_none())
                    .map(AgentEntry::from)
                    .collect();
                entries.sort_by(|a, b| crate::entry::natural_cmp(&a.name, &b.name));
                let truncated = entries.len() > limit;
                entries.truncate(limit);
                Ok(AgentResponse::Listing {
                    path,
                    entries,
                    truncated,
                })
            }
            Validated::Stat { path } => {
                let entry = Entry::from_path(&path)?;
                Ok(AgentResponse::Entry(AgentEntry::from(&entry)))
            }
            Validated::Search {
                root,
                query,
                include_hidden,
                limit,
            } => self.run_search(root, &query, include_hidden, limit),
            Validated::ReadText { path, max_bytes } => {
                // Bounded read: never load more than cap+1 bytes, so a
                // huge file cannot exhaust memory before truncation.
                let mut bytes = Vec::new();
                fs::File::open(&path)?
                    .take(max_bytes as u64 + 1)
                    .read_to_end(&mut bytes)?;
                let truncated = bytes.len() > max_bytes;
                bytes.truncate(max_bytes);
                let text = String::from_utf8_lossy(&bytes).into_owned();
                Ok(AgentResponse::Text {
                    path,
                    text,
                    truncated,
                })
            }
            Validated::Hash { path } => {
                // Cap enforced while streaming, not only by the
                // validate-time stat: the file may grow between
                // validation and execution.
                match crate::sha256::hash_file_capped(&path, self.policy.max_copy_bytes)? {
                    Some((digest, size)) => Ok(AgentResponse::Hashed {
                        path,
                        sha256_hex: crate::sha256::to_hex(&digest),
                        size,
                    }),
                    None => Err(AgentError::LimitExceeded {
                        reason: format!("hash exceeds {} bytes", self.policy.max_copy_bytes),
                    }),
                }
            }
            Validated::Usage {
                path,
                include_hidden,
            } => Ok(self.run_usage(path, include_hidden)),
            Validated::IndexStatus { path } => {
                let file_bytes = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                let index =
                    crate::index::FileIndex::load(&path).map_err(|e| AgentError::InvalidInput {
                        reason: format!("not a readable search index: {e}"),
                    })?;
                // Counts only: strip root paths before reporting.
                let mut status = index.status();
                status.roots = Vec::new();
                Ok(AgentResponse::IndexStatus {
                    path,
                    file_bytes,
                    status,
                })
            }
            Validated::SavedSearches { path } => {
                let store = crate::library::LibraryStore::load(&path).map_err(|e| {
                    AgentError::InvalidInput {
                        reason: format!("not a readable library sidecar: {e}"),
                    }
                })?;
                Ok(AgentResponse::SavedSearches {
                    path,
                    collections: store
                        .collections
                        .iter()
                        .map(|c| AgentSavedSearch {
                            name: c.name.clone(),
                            query: c.query.clone(),
                            root_count: c.roots.len(),
                        })
                        .collect(),
                })
            }
            Validated::Properties { path } => {
                let properties = crate::properties::properties_for(&path).map_err(|e| {
                    AgentError::InvalidInput {
                        reason: e.to_string(),
                    }
                })?;
                let (tag_format, tags) = if properties.is_dir {
                    (String::new(), Vec::new())
                } else {
                    match crate::properties::read_tags(&path) {
                        Ok(tags) => (
                            tags.format.label().to_string(),
                            tags.fields
                                .iter()
                                .map(|(f, v)| (f.label().to_string(), v.clone()))
                                .collect(),
                        ),
                        Err(_) => (String::new(), Vec::new()),
                    }
                };
                Ok(AgentResponse::Properties {
                    path,
                    properties,
                    tag_format,
                    tags,
                })
            }
            Validated::FolderCustomization { path } => {
                let customization = crate::folder_custom::read_folder_customization(&path)?;
                Ok(AgentResponse::FolderCustomization {
                    path,
                    customization,
                })
            }
            Validated::Preview { path, max_lines } => {
                let doc =
                    crate::preview::preview_document_file(&path, max_lines).ok_or_else(|| {
                        AgentError::InvalidInput {
                            reason: format!("no preview handler for {}", path.display()),
                        }
                    })?;
                // Bound line length as well as count.
                let lines = doc
                    .lines
                    .into_iter()
                    .take(max_lines)
                    .map(|line| line.chars().take(500).collect())
                    .collect();
                Ok(AgentResponse::Preview {
                    path,
                    handler: doc.handler.id().to_string(),
                    handler_label: doc.handler.label().to_string(),
                    lines,
                    fields: doc
                        .fields
                        .into_iter()
                        .take(32)
                        .map(|(k, v)| (k, v.chars().take(500).collect()))
                        .collect(),
                    truncated: doc.truncated,
                })
            }
            Validated::TrashStatus { path, max_age_days } => {
                let trash = crate::trash::Trash::at(&path);
                let stats = trash.stats()?;
                let health = trash.health()?;
                let policy = crate::trash_service::RetentionPolicy {
                    max_age_days: Some(max_age_days),
                    ..Default::default()
                };
                let plan = trash.plan_prune(&policy, crate::entry::now_unix())?;
                Ok(AgentResponse::TrashStatus {
                    path,
                    stats,
                    healthy_items: health.healthy_items,
                    orphan_files: health.orphan_files.len(),
                    orphan_infos: health.orphan_infos.len(),
                    malformed_infos: health.malformed_infos.len(),
                    prune_candidates: plan.candidates.len(),
                    prune_bytes: plan.bytes_to_reclaim,
                    max_age_days,
                })
            }
            Validated::DropPlan {
                sources,
                dest,
                effect,
            } => {
                let plan = crate::drag_drop::plan_drop_with_effect(&sources, &dest, effect);
                Ok(AgentResponse::DropPlan {
                    dest,
                    effect: plan.effect,
                    legal: plan.is_legal(),
                    description: plan.describe(),
                    accepted: plan.sources,
                    rejected: plan
                        .rejected
                        .into_iter()
                        .map(|(p, r)| (p, r.describe().to_string()))
                        .collect(),
                })
            }
            Validated::Copy {
                src,
                dest,
                conflict,
            } => {
                // Agent contract is per-item: Fail/Skip see any
                // existing destination (folder included) as a
                // conflict/skip, even though ops copy merges
                // folder-into-folder for the host UI.
                if std::fs::symlink_metadata(&dest).is_ok() {
                    match conflict {
                        AgentConflict::Fail => {
                            return Err(OpError::Conflict(dest.clone()).into());
                        }
                        AgentConflict::Skip => {
                            return Ok(AgentResponse::Copied { src, dest: None });
                        }
                        AgentConflict::Rename => {}
                    }
                }
                let actual = copy_path(&src, &dest, conflict.to_ops(), &cancel, &mut |_| {})?;
                if let Some(actual) = &actual {
                    self.push_record(Record::Copy {
                        src: src.clone(),
                        dest: actual.clone(),
                    });
                }
                Ok(AgentResponse::Copied { src, dest: actual })
            }
            Validated::Move {
                src,
                dest,
                conflict,
            } => {
                let actual = move_path(&src, &dest, conflict.to_ops(), &cancel, &mut |_| {})?;
                if let Some(actual) = &actual {
                    self.push_record(Record::Move {
                        from: src.clone(),
                        to: actual.clone(),
                    });
                }
                Ok(AgentResponse::Moved { src, dest: actual })
            }
            Validated::Rename {
                path,
                new_name,
                dest,
            } => {
                let actual = rename_path(&path, &new_name)?;
                debug_assert_eq!(actual, dest);
                self.push_record(Record::Rename {
                    from: path.clone(),
                    to: actual.clone(),
                });
                Ok(AgentResponse::Renamed {
                    from: path,
                    to: actual,
                })
            }
            Validated::BatchRenamePlan { requests } => {
                let plan = crate::opjournal::plan_batch_renames_fs(
                    &requests,
                    crate::opjournal::BatchRenameOptions::default(),
                )
                .map_err(|e| AgentError::InvalidInput {
                    reason: e.to_string(),
                })?;
                Ok(AgentResponse::BatchRenamePlanned { plan })
            }
            Validated::CreateDir { path } => {
                fs::create_dir(&path)?;
                self.push_record(Record::CreateDir { path: path.clone() });
                Ok(AgentResponse::CreatedDir { path })
            }
            Validated::ChecksumCreate {
                root,
                manifest,
                include_hidden,
                algorithm,
            } => {
                let response =
                    self.run_checksum_create(&root, &manifest, include_hidden, algorithm)?;
                self.push_record(Record::ChecksumCreate {
                    root,
                    manifest,
                    include_hidden,
                    algorithm,
                });
                Ok(response)
            }
            Validated::ChecksumVerify { root, manifest } => {
                self.run_checksum_verify(root, manifest)
            }
            Validated::DuplicatesFind {
                root,
                include_hidden,
                rule,
            } => Ok(self.run_duplicates_find(root, include_hidden, rule)),
            Validated::DuplicatesDetectPlan {
                root,
                include_hidden,
                keeper,
                limit,
            } => Ok(self.run_duplicates_detect_plan(root, include_hidden, keeper, limit)),
            Validated::StorageAnalyze {
                root,
                include_hidden,
                stale_days,
                limit,
            } => Ok(self.run_storage_analyze(root, include_hidden, stale_days, limit)),
            Validated::OrganizePlan {
                root,
                include_hidden,
                rules,
                collision,
                limit,
            } => Ok(self.run_organize_plan(root, include_hidden, &rules, collision, limit)),
            Validated::TransferPlan {
                root,
                dest,
                include_hidden,
                conflict,
                verify,
                workers,
                bandwidth_bps,
                limit,
            } => Ok(self.run_transfer_plan(
                root,
                dest,
                include_hidden,
                conflict,
                verify,
                workers,
                bandwidth_bps,
                limit,
            )),
            Validated::CleanupPlan {
                root,
                include_hidden,
                categories,
                limit,
            } => Ok(self.run_cleanup_plan(root, include_hidden, &categories, limit)),
            Validated::CompareFolders {
                left,
                right,
                hash,
                include_hidden,
                limit,
            } => Ok(self.run_compare_folders(left, right, hash, include_hidden, limit)?),
            Validated::SyncPlan {
                left,
                right,
                mode,
                hash,
                include_hidden,
                limit,
            } => Ok(self.run_sync_plan(left, right, mode, hash, include_hidden, limit)?),
            Validated::NameAudit { path, limit } => Ok(self.run_name_audit(path, limit)),
            Validated::LinkScan { path, limit } => Ok(self.run_link_scan(path, limit)?),
            Validated::JournalStatus { path, limit } => self.run_journal_status(path, limit),
            Validated::Trash { path } => {
                let trashed = self.move_into_trash(&path)?;
                self.push_record(Record::Trash {
                    original: path.clone(),
                    trashed: trashed.clone(),
                });
                Ok(AgentResponse::Trashed {
                    original: path,
                    trashed,
                })
            }
            Validated::Undo => {
                let record = self.undo_stack.pop().ok_or(AgentError::NothingToUndo)?;
                match self.apply_undo(&record) {
                    Ok(()) => {
                        let description = record.describe();
                        self.redo_stack.push(record);
                        Ok(AgentResponse::Undone { description })
                    }
                    Err(e) => {
                        // Keep the record: a failed undo must not lose
                        // the ability to retry after fixing the cause.
                        self.undo_stack.push(record);
                        Err(e)
                    }
                }
            }
            Validated::Redo => {
                let record = self.redo_stack.pop().ok_or(AgentError::NothingToRedo)?;
                match self.apply_redo(&record) {
                    Ok(()) => {
                        let description = record.describe();
                        self.undo_stack.push(record);
                        Ok(AgentResponse::Redone { description })
                    }
                    Err(e) => {
                        self.redo_stack.push(record);
                        Err(e)
                    }
                }
            }
        }
    }

    /// Why a manifest-relative entry must not be hashed or
    /// disclosed under this policy, as a stable skip/failure
    /// tag. Credential-named components (unless the host
    /// granted sensitive read), denied subtrees, and
    /// Windows-unsafe names are invisible to list/search;
    /// checksum create/verify keep them invisible too, so a
    /// manifest never becomes a hash oracle for them.
    fn checksum_entry_denial(&self, root: &Path, relative: &str) -> Option<&'static str> {
        let mut full = root.to_path_buf();
        for part in relative.split('/') {
            if part.is_empty() || part == "." {
                continue;
            }
            if part == ".." {
                return Some("escapes-root");
            }
            if !self.policy.allow_sensitive_read && crabby_agent_types::is_sensitive_file_name(part)
            {
                return Some("sensitive");
            }
            if crabby_agent_types::windows_unsafe_name_reason(part).is_some() {
                return Some("unsafe-name");
            }
            full.push(part);
        }
        if self.access_for(&full) == Some(Access::Deny) {
            return Some("denied");
        }
        None
    }

    /// Build + write a manifest. Shared by execute and redo
    /// (redo rebuilds from the current tree). Refuses, writing
    /// nothing, when the bounded build truncated or nothing
    /// eligible remains after policy filtering.
    fn run_checksum_create(
        &self,
        root: &Path,
        manifest: &Path,
        include_hidden: bool,
        algorithm: crate::checksum::ChecksumAlg,
    ) -> AgentResult<AgentResponse> {
        let build = crate::checksum::build_manifest(
            root,
            &crate::checksum::ManifestOptions {
                // Bounded like a copy: file count and per-file
                // bytes come from the policy caps.
                max_files: usize::try_from(self.policy.max_copy_files).unwrap_or(usize::MAX),
                include_hidden,
                max_file_bytes: Some(self.policy.max_copy_bytes),
                exclude: Some(manifest.to_path_buf()),
                algorithm,
                // Sibling root manifests excluded like the GUI
                // create path; they surface in skipped_by_tag
                // as `checksum-manifest`.
                exclude_root_manifests: true,
                ..crate::checksum::ManifestOptions::default()
            },
            &AtomicBool::new(false),
        );
        if build.truncated {
            return Err(AgentError::LimitExceeded {
                reason: format!(
                    "checksum build for {} hit the policy bounds ({} files / {} bytes per file); no manifest written",
                    root.display(),
                    self.policy.max_copy_files,
                    self.policy.max_copy_bytes
                ),
            });
        }
        let mut skipped_by_tag: Vec<(String, usize)> = build
            .skipped_by_tag()
            .into_iter()
            .map(|(tag, n)| (tag.to_string(), n))
            .collect();
        let mut entries = Vec::new();
        let mut denied_tags: Vec<&'static str> = Vec::new();
        for entry in build.entries {
            match self.checksum_entry_denial(root, &entry.path) {
                Some(tag) => denied_tags.push(tag),
                None => entries.push(entry),
            }
        }
        if entries.is_empty() {
            return Err(AgentError::InvalidInput {
                reason: format!("no eligible files to checksum under {}", root.display()),
            });
        }
        for tag in denied_tags {
            match skipped_by_tag.iter_mut().find(|(t, _)| t == tag) {
                Some((_, n)) => *n += 1,
                None => skipped_by_tag.push((tag.to_string(), 1)),
            }
        }
        skipped_by_tag.sort();
        let skipped = skipped_by_tag.iter().map(|(_, n)| *n).sum();
        let text = crate::checksum::format_manifest(&entries);
        // create_new: an existing manifest is a conflict,
        // never an overwrite, even if one appeared after
        // validation.
        let written = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(manifest)
            .and_then(|mut file| {
                use std::io::Write as _;
                file.write_all(text.as_bytes())?;
                file.sync_all()
            });
        match written {
            Ok(()) => Ok(AgentResponse::ChecksumCreated {
                root: root.to_path_buf(),
                manifest: manifest.to_path_buf(),
                algorithm,
                entries: entries.len(),
                skipped,
                skipped_by_tag,
            }),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(AgentError::Conflict {
                path: manifest.to_path_buf(),
            }),
            Err(e) => Err(AgentError::from(e)),
        }
    }

    fn run_checksum_verify(&self, root: PathBuf, manifest: PathBuf) -> AgentResult<AgentResponse> {
        // Bounded read (GUI parity): a manifest is a text
        // index, not a blob.
        const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
        let size = fs::metadata(&manifest)?.len();
        if size > MAX_MANIFEST_BYTES {
            return Err(AgentError::LimitExceeded {
                reason: format!(
                    "manifest {} exceeds {MAX_MANIFEST_BYTES} bytes",
                    manifest.display()
                ),
            });
        }
        let text = fs::read_to_string(&manifest).map_err(|e| AgentError::InvalidInput {
            reason: format!(
                "manifest {} is not readable UTF-8 text: {e}",
                manifest.display()
            ),
        })?;
        let parse = crate::checksum::parse_manifest_named(
            &text,
            manifest.file_name().and_then(|n| n.to_str()),
        );
        if parse.entries.len() > self.policy.max_search_visited {
            return Err(AgentError::LimitExceeded {
                reason: format!(
                    "manifest {} lists {} entries, over the {} policy bound",
                    manifest.display(),
                    parse.entries.len(),
                    self.policy.max_search_visited
                ),
            });
        }
        // Denied entries are counted as failures and never
        // hashed (see checksum_entry_denial).
        let mut allowed = Vec::new();
        let mut denied = 0usize;
        for entry in parse.entries {
            if self.checksum_entry_denial(&root, &entry.path).is_some() {
                denied += 1;
            } else {
                allowed.push(entry);
            }
        }
        let report = crate::checksum::verify_manifest(
            &root,
            &allowed,
            &crate::checksum::VerifyOptions {
                max_file_bytes: Some(self.policy.max_copy_bytes),
            },
            &AtomicBool::new(false),
        );
        let ok = report.ok_count();
        let failed = report.failed_count() + parse.errors.len() + denied;
        let mut failures = report.failure_examples(20);
        for error in &parse.errors {
            if failures.len() >= 20 {
                break;
            }
            failures.push(format!("line {}: {}", error.line, error.reason));
        }
        if denied > 0 && failures.len() < 20 {
            // Generic on purpose: the denied names themselves
            // are not disclosed.
            failures.push(format!(
                "{denied} entr{} denied by policy (sensitive/denied/unsafe name), not hashed",
                if denied == 1 { "y" } else { "ies" }
            ));
        }
        Ok(AgentResponse::ChecksumVerified {
            root,
            manifest,
            ok,
            failed,
            parse_errors: parse.errors.len(),
            clean: failed == 0 && ok > 0 && !report.cancelled,
            weak_ok: report.weak_ok_count(),
            failures,
        })
    }

    /// Bounded duplicate scan + plan preview. The finder walks the
    /// whole subtree, so policy filtering happens on its groups:
    /// any copy that list/search would hide (credential-named
    /// component, denied subtree, Windows-unsafe name, hidden
    /// unless asked) is excluded and counted, never named, and a
    /// group left with fewer than two visible copies is dropped —
    /// the response must not become a content/existence oracle for
    /// files the agent may not see.
    fn run_duplicates_find(
        &self,
        root: PathBuf,
        include_hidden: bool,
        rule: crate::dup_plan::KeepRule,
    ) -> AgentResponse {
        let report = crate::duplicates::find_duplicates_with(
            std::slice::from_ref(&root),
            &crate::duplicates::DuplicateOptions {
                include_empty: false,
                max_files: self.policy.max_search_visited,
            },
            &AtomicBool::new(false),
            &mut |_, _| {},
        );
        let visible = |path: &Path| -> bool {
            let Ok(relative) = path.strip_prefix(&root) else {
                return false;
            };
            for part in relative.components() {
                let name = part.as_os_str().to_string_lossy();
                if !include_hidden && name.starts_with('.') && name.len() > 1 {
                    return false;
                }
                if !self.policy.allow_sensitive_read
                    && crabby_agent_types::is_sensitive_file_name(&name)
                {
                    return false;
                }
                if crabby_agent_types::windows_unsafe_name_reason(&name).is_some() {
                    return false;
                }
            }
            self.access_for(path)
                .is_some_and(|a| a.allows(Access::ReadOnly))
        };
        let mut excluded_copies = 0usize;
        let mut groups = Vec::new();
        for group in report.groups {
            let total = group.paths.len();
            let paths: Vec<PathBuf> = group.paths.into_iter().filter(|p| visible(p)).collect();
            excluded_copies += total - paths.len();
            if paths.len() >= 2 {
                groups.push(crate::duplicates::DuplicateGroup { paths, ..group });
            }
        }
        let plan = crate::dup_plan::build_plan(
            &groups,
            &crate::dup_plan::PlanOptions {
                rule,
                ..Default::default()
            },
        );
        let reclaimable_bytes = plan.reclaimable_bytes();
        let plan_fingerprint = plan.fingerprint();
        let mut truncated = report.truncated;
        let mut groups: Vec<AgentDuplicateGroup> = plan
            .groups
            .into_iter()
            .map(|g| AgentDuplicateGroup {
                size: g.size,
                sha256_hex: g.sha256_hex,
                keep: g.keep,
                remove: g.remove,
            })
            .collect();
        if groups.len() > self.policy.max_entries {
            groups.truncate(self.policy.max_entries);
            truncated = true;
        }
        AgentResponse::DuplicatesFound {
            root,
            rule,
            groups,
            files_scanned: report.files_scanned,
            excluded_copies,
            reclaimable_bytes,
            truncated,
            plan_fingerprint,
        }
    }

    /// Bounded metadata-only walk feeding the Leap-12 detection
    /// planner. Policy filtering happens during the walk, before
    /// planning: denied subtrees are not descended,
    /// credential-named / Windows-unsafe / (unless asked) hidden
    /// entries are excluded and counted only, and a symlink is
    /// judged by its target (escaping, denied, or
    /// credential-named targets exclude the link entirely, so
    /// even its existence stays undisclosed). Visible symlinks
    /// reach the planner as symlink candidates so the plan can
    /// report them excluded; they are never followed or grouped.
    /// No file content is read.
    fn run_duplicates_detect_plan(
        &self,
        root: PathBuf,
        include_hidden: bool,
        keeper: crate::dup_detect::KeeperPolicy,
        limit: usize,
    ) -> AgentResponse {
        let mut candidates: Vec<crate::dup_detect::DetectCandidate> = Vec::new();
        let mut excluded_copies = 0usize;
        let mut visited = 0usize;
        let mut truncated = false;
        let mut stack: Vec<PathBuf> = vec![root.clone()];
        while let Some(dir) = stack.pop() {
            let read = match fs::read_dir(&dir) {
                Ok(read) => read,
                Err(_) => {
                    excluded_copies += 1;
                    continue;
                }
            };
            let mut entries: Vec<PathBuf> = read.flatten().map(|entry| entry.path()).collect();
            entries.sort();
            // Push subdirectories in reverse so traversal order is
            // deterministic; candidates are sorted by the planner
            // regardless.
            let mut subdirs: Vec<PathBuf> = Vec::new();
            for path in entries {
                if visited >= self.policy.max_search_visited {
                    truncated = true;
                    break;
                }
                visited += 1;
                let name = path
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let hidden = name.starts_with('.') && name.len() > 1;
                if (hidden && !include_hidden)
                    || !self
                        .access_for(&path)
                        .is_some_and(|a| a.allows(Access::ReadOnly))
                    || (!self.policy.allow_sensitive_read
                        && crabby_agent_types::is_sensitive_file_name(&name))
                    || crabby_agent_types::windows_unsafe_name_reason(&name).is_some()
                {
                    excluded_copies += 1;
                    continue;
                }
                let meta = match fs::symlink_metadata(&path) {
                    Ok(meta) => meta,
                    Err(_) => {
                        excluded_copies += 1;
                        continue;
                    }
                };
                if meta.file_type().is_symlink() {
                    let visible = fs::canonicalize(&path).is_ok_and(|target| {
                        self.access_for(&target)
                            .is_some_and(|a| a.allows(Access::ReadOnly))
                            && self.check_not_sensitive(&target).is_ok()
                    });
                    if !visible {
                        excluded_copies += 1;
                        continue;
                    }
                    let mut candidate = crate::dup_detect::DetectCandidate::new(path, meta.len());
                    candidate.kind = crate::dup_detect::CandidateKind::Symlink;
                    candidates.push(candidate);
                } else if meta.is_dir() {
                    subdirs.push(path);
                } else if meta.is_file() {
                    let mut candidate = crate::dup_detect::DetectCandidate::new(path, meta.len());
                    candidate.modified_unix = meta.modified().ok().and_then(|when| {
                        when.duration_since(std::time::UNIX_EPOCH)
                            .ok()
                            .and_then(|d| i64::try_from(d.as_secs()).ok())
                    });
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        candidate.hardlink_id = Some((meta.dev(), meta.ino()));
                        candidate.link_count = Some(meta.nlink());
                    }
                    candidates.push(candidate);
                } else {
                    let mut candidate = crate::dup_detect::DetectCandidate::new(path, meta.len());
                    candidate.kind = crate::dup_detect::CandidateKind::Other;
                    candidates.push(candidate);
                }
            }
            subdirs.reverse();
            stack.extend(subdirs);
            if truncated {
                break;
            }
        }
        let plan = crate::dup_detect::plan_duplicate_detection(
            &candidates,
            &crate::dup_detect::DetectOptions {
                keeper,
                preferred_roots: vec![root.clone()],
                max_candidates: self.policy.max_search_visited,
                max_groups: limit,
                max_members_per_group: self.policy.max_entries,
                ..crate::dup_detect::DetectOptions::default()
            },
        );
        let truncated = truncated || plan.summary.input_truncated || plan.summary.output_truncated;
        AgentResponse::DuplicatesDetectPlanned {
            root,
            plan,
            files_scanned: visited,
            excluded_copies,
            truncated,
        }
    }

    /// Bounded metadata-only walk feeding the Leap-13 organize
    /// planner. Policy filtering happens during the walk, before
    /// planning: denied subtrees are not descended,
    /// credential-named / Windows-unsafe / (unless asked) hidden
    /// entries are excluded and counted only (and withheld from
    /// the collision snapshot, so their existence is not probed;
    /// execution re-validates, as with any snapshot), and a
    /// symlink is judged by its target (escaping, denied, or
    /// credential-named targets exclude the link entirely).
    /// Visible symlinks reach the planner as symlink candidates
    /// so the plan reports them excluded; they are never
    /// followed or moved. Candidates are files only; folders
    /// enter the snapshot as existing directories. No file
    /// content is read and nothing is moved or created.
    fn run_organize_plan(
        &self,
        root: PathBuf,
        include_hidden: bool,
        rules: &[crate::organize_plan::OrganizeRuleSpec],
        collision: crate::organize_plan::OrganizeCollision,
        limit: usize,
    ) -> AgentResponse {
        let mut candidates: Vec<crate::organize_plan::OrganizeCandidate> = Vec::new();
        let mut existing_paths: Vec<PathBuf> = vec![root.clone()];
        let mut existing_dirs: Vec<PathBuf> = vec![root.clone()];
        let mut excluded_entries = 0usize;
        let mut visited = 0usize;
        let mut truncated = false;
        let mut stack: Vec<PathBuf> = vec![root.clone()];
        while let Some(dir) = stack.pop() {
            let read = match fs::read_dir(&dir) {
                Ok(read) => read,
                Err(_) => {
                    excluded_entries += 1;
                    continue;
                }
            };
            let mut entries: Vec<PathBuf> = read.flatten().map(|entry| entry.path()).collect();
            entries.sort();
            let mut subdirs: Vec<PathBuf> = Vec::new();
            for path in entries {
                if visited >= self.policy.max_search_visited {
                    truncated = true;
                    break;
                }
                visited += 1;
                let name = path
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let hidden = name.starts_with('.') && name.len() > 1;
                if (hidden && !include_hidden)
                    || !self
                        .access_for(&path)
                        .is_some_and(|a| a.allows(Access::ReadOnly))
                    || (!self.policy.allow_sensitive_read
                        && crabby_agent_types::is_sensitive_file_name(&name))
                    || crabby_agent_types::windows_unsafe_name_reason(&name).is_some()
                {
                    excluded_entries += 1;
                    continue;
                }
                let meta = match fs::symlink_metadata(&path) {
                    Ok(meta) => meta,
                    Err(_) => {
                        excluded_entries += 1;
                        continue;
                    }
                };
                if meta.file_type().is_symlink() {
                    let visible = fs::canonicalize(&path).is_ok_and(|target| {
                        self.access_for(&target)
                            .is_some_and(|a| a.allows(Access::ReadOnly))
                            && self.check_not_sensitive(&target).is_ok()
                    });
                    if !visible {
                        excluded_entries += 1;
                        continue;
                    }
                    existing_paths.push(path.clone());
                    candidates.push(
                        crate::organize_plan::OrganizeCandidate::new(path, meta.len())
                            .kind(crate::organize_plan::OrganizeKind::Symlink),
                    );
                } else if meta.is_dir() {
                    existing_paths.push(path.clone());
                    existing_dirs.push(path.clone());
                    subdirs.push(path);
                } else if meta.is_file() {
                    existing_paths.push(path.clone());
                    let mut candidate =
                        crate::organize_plan::OrganizeCandidate::new(path, meta.len());
                    candidate.modified_unix = meta.modified().ok().and_then(|when| {
                        when.duration_since(std::time::UNIX_EPOCH)
                            .ok()
                            .and_then(|d| i64::try_from(d.as_secs()).ok())
                    });
                    candidates.push(candidate);
                } else {
                    existing_paths.push(path.clone());
                    candidates.push(
                        crate::organize_plan::OrganizeCandidate::new(path, meta.len())
                            .kind(crate::organize_plan::OrganizeKind::Other),
                    );
                }
            }
            subdirs.reverse();
            stack.extend(subdirs);
            if truncated {
                break;
            }
        }
        let plan = crate::organize_plan::plan_organize_rules(
            &candidates,
            rules,
            &crate::organize_plan::OrganizeOptions {
                base: root.clone(),
                now_unix: now_unix(),
                include_hidden,
                collision,
                max_candidates: self.policy.max_search_visited,
                max_moves: limit,
                existing_paths,
                existing_dirs,
            },
        );
        let truncated = truncated || plan.summary.input_truncated || plan.summary.output_truncated;
        AgentResponse::OrganizePlanned {
            root,
            plan,
            files_scanned: visited,
            excluded_entries,
            truncated,
        }
    }

    /// Bounded metadata-only walks feeding the Leap-14 transfer
    /// planner: source candidates plus the destination snapshot.
    /// Policy filtering happens during both walks, before
    /// planning: denied subtrees are not descended,
    /// credential-named / Windows-unsafe / (unless asked) hidden
    /// entries are excluded and counted only on both sides (so a
    /// sensitive destination file cannot be probed through
    /// conflict results), and a symlink is judged by its target
    /// (escaping, denied, or credential-named targets exclude the
    /// link entirely). Visible symlinks reach the planner as
    /// symlink candidates/snapshot entries; they are never
    /// followed or copied. No file content is read and nothing is
    /// copied or created. Free space is not probed (the planner's
    /// gate stays unknown) and no resume state is supplied: both
    /// are host concerns beyond this read-only verb.
    #[allow(clippy::too_many_arguments)]
    fn run_transfer_plan(
        &self,
        root: PathBuf,
        dest: PathBuf,
        include_hidden: bool,
        conflict: crate::transfer_plan::TransferConflict,
        verify: crate::transfer_plan::VerifyMode,
        workers: usize,
        bandwidth_bps: Option<u64>,
        limit: usize,
    ) -> AgentResponse {
        let mut visited = 0usize;
        let mut excluded_entries = 0usize;
        let mut truncated = false;
        let walk = |base: &PathBuf,
                    visited: &mut usize,
                    excluded: &mut usize,
                    truncated: &mut bool|
         -> Vec<(
            PathBuf,
            PathBuf,
            u64,
            Option<i64>,
            crate::transfer_plan::TransferKind,
        )> {
            let mut out = Vec::new();
            let mut stack: Vec<PathBuf> = vec![base.clone()];
            while let Some(dir) = stack.pop() {
                let read = match fs::read_dir(&dir) {
                    Ok(read) => read,
                    Err(_) => {
                        *excluded += 1;
                        continue;
                    }
                };
                let mut entries: Vec<PathBuf> = read.flatten().map(|entry| entry.path()).collect();
                entries.sort();
                let mut subdirs: Vec<PathBuf> = Vec::new();
                for path in entries {
                    if *visited >= self.policy.max_search_visited {
                        *truncated = true;
                        break;
                    }
                    *visited += 1;
                    let name = path
                        .file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let hidden = name.starts_with('.') && name.len() > 1;
                    if (hidden && !include_hidden)
                        || !self
                            .access_for(&path)
                            .is_some_and(|a| a.allows(Access::ReadOnly))
                        || (!self.policy.allow_sensitive_read
                            && crabby_agent_types::is_sensitive_file_name(&name))
                        || crabby_agent_types::windows_unsafe_name_reason(&name).is_some()
                    {
                        *excluded += 1;
                        continue;
                    }
                    let meta = match fs::symlink_metadata(&path) {
                        Ok(meta) => meta,
                        Err(_) => {
                            *excluded += 1;
                            continue;
                        }
                    };
                    let rel = path
                        .strip_prefix(base)
                        .map(|rel| rel.to_path_buf())
                        .unwrap_or_else(|_| PathBuf::from(&name));
                    let modified = meta.modified().ok().and_then(|when| {
                        when.duration_since(std::time::UNIX_EPOCH)
                            .ok()
                            .and_then(|d| i64::try_from(d.as_secs()).ok())
                    });
                    if meta.file_type().is_symlink() {
                        let visible = fs::canonicalize(&path).is_ok_and(|target| {
                            self.access_for(&target)
                                .is_some_and(|a| a.allows(Access::ReadOnly))
                                && self.check_not_sensitive(&target).is_ok()
                        });
                        if !visible {
                            *excluded += 1;
                            continue;
                        }
                        out.push((
                            path,
                            rel,
                            meta.len(),
                            modified,
                            crate::transfer_plan::TransferKind::Symlink,
                        ));
                    } else if meta.is_dir() {
                        subdirs.push(path.clone());
                        out.push((
                            path,
                            rel,
                            0,
                            modified,
                            crate::transfer_plan::TransferKind::Dir,
                        ));
                    } else if meta.is_file() {
                        out.push((
                            path,
                            rel,
                            meta.len(),
                            modified,
                            crate::transfer_plan::TransferKind::File,
                        ));
                    } else {
                        out.push((
                            path,
                            rel,
                            meta.len(),
                            modified,
                            crate::transfer_plan::TransferKind::Other,
                        ));
                    }
                }
                subdirs.reverse();
                stack.extend(subdirs);
                if *truncated {
                    break;
                }
            }
            out
        };
        let source = walk(&root, &mut visited, &mut excluded_entries, &mut truncated);
        let destination = walk(&dest, &mut visited, &mut excluded_entries, &mut truncated);
        let candidates: Vec<crate::transfer_plan::TransferCandidate> = source
            .into_iter()
            .map(|(path, rel, size, modified, kind)| {
                let mut candidate = crate::transfer_plan::TransferCandidate::new(path, rel, size)
                    .kind(kind)
                    .modified_unix(modified);
                candidate.hidden = candidate
                    .rel
                    .file_name()
                    .map(|name| {
                        let name = name.to_string_lossy();
                        name.starts_with('.') && name.len() > 1
                    })
                    .unwrap_or(false);
                candidate
            })
            .collect();
        let existing: Vec<crate::transfer_plan::ExistingDest> = destination
            .into_iter()
            .map(|(_path, rel, size, modified, kind)| {
                crate::transfer_plan::ExistingDest::new(rel, size)
                    .kind(kind)
                    .modified_unix(modified)
            })
            .collect();
        let plan = crate::transfer_plan::plan_transfer(
            &candidates,
            &crate::transfer_plan::TransferOptions {
                dest_root: dest.clone(),
                conflict,
                verify,
                workers,
                bandwidth_bps,
                include_hidden,
                max_items: self.policy.max_search_visited,
                max_listed: limit,
                existing,
                ..crate::transfer_plan::TransferOptions::default()
            },
        );
        let truncated = truncated || plan.summary.input_truncated || plan.summary.output_truncated;
        AgentResponse::TransferPlanned {
            root,
            dest,
            plan,
            files_scanned: visited,
            excluded_entries,
            truncated,
        }
    }

    /// Bounded metadata-only cleanup scan feeding the
    /// read-only `CleanupPlan` preview (union of the chunk-1
    /// and chunk-5 implementations): policy filtering happens
    /// during the walk via `cleanup::scan_cleanup_filtered`
    /// with a kind-aware predicate — denied subtrees are not
    /// descended, credential-named / Windows-unsafe entries
    /// are excluded and counted only, and a symlink is judged
    /// by its target (escaping, denied, or credential-named
    /// targets exclude the link entirely; a broken link is
    /// visible only when its lexical target stays inside the
    /// grant under a real in-grant parent). `categories`
    /// optionally restricts returned candidates/totals (empty
    /// = all); `plan_fingerprint` binds the exact returned
    /// set. Entry errors are reduced to a count: their paths
    /// could name policy-excluded entries. No file content is
    /// read and nothing is trashed.
    fn run_cleanup_plan(
        &self,
        root: PathBuf,
        include_hidden: bool,
        categories: &[crate::cleanup::CleanupCategory],
        limit: usize,
    ) -> AgentResponse {
        let options = crate::cleanup::CleanupOptions {
            max_entries: self.policy.max_search_visited,
            max_per_category: limit,
            include_hidden,
            ..crate::cleanup::CleanupOptions::default()
        };
        let report = crate::cleanup::scan_cleanup_filtered(
            &root,
            &options,
            &AtomicBool::new(false),
            &mut |_| {},
            &mut |path, kind| {
                if !self
                    .access_for(path)
                    .is_some_and(|a| a.allows(Access::ReadOnly))
                {
                    return true;
                }
                if let Some(name) = path.file_name() {
                    let name = name.to_string_lossy();
                    if !self.policy.allow_sensitive_read
                        && crabby_agent_types::is_sensitive_file_name(&name)
                    {
                        return true;
                    }
                    if crabby_agent_types::windows_unsafe_name_reason(&name).is_some() {
                        return true;
                    }
                }
                if kind != crate::cleanup::CleanupEntryKind::Symlink {
                    return false;
                }
                match fs::canonicalize(path) {
                    Ok(target) => {
                        !(self
                            .access_for(&target)
                            .is_some_and(|a| a.allows(Access::ReadOnly))
                            && self.check_not_sensitive(&target).is_ok())
                    }
                    Err(_) => !self.broken_link_target_in_grant(path),
                }
            },
        );
        let mut report = match report {
            Ok(report) => report,
            // Root validated readable moments ago; a race
            // (removed/unreadable/protected mid-flight) reports
            // as an empty truncated plan, never an io reason
            // naming paths outside the grant.
            Err(_) => {
                return AgentResponse::CleanupPlanned {
                    root,
                    scanned_at_unix: now_unix(),
                    visited: 0,
                    files: 0,
                    dirs: 0,
                    symlinks: 0,
                    candidates: Vec::new(),
                    totals: Vec::new(),
                    reclaimable_bytes: 0,
                    preselected_bytes: 0,
                    excluded_entries: 0,
                    skipped_hidden: 0,
                    depth_limited_dirs: 0,
                    error_count: 1,
                    truncated: true,
                    plan_fingerprint: String::new(),
                };
            }
        };
        report.errors.clear();
        let wanted =
            |c: crate::cleanup::CleanupCategory| categories.is_empty() || categories.contains(&c);
        report.totals.retain(|t| wanted(t.category));
        report.candidates.retain(|c| wanted(c.category));
        let listed_truncated = report.candidates.len() > limit
            || report.totals.iter().any(|t| t.listed < t.items as usize);
        report.candidates.truncate(limit);
        let truncated = !report.is_complete() || listed_truncated;
        AgentResponse::CleanupPlanned {
            reclaimable_bytes: report.reclaimable_bytes(),
            preselected_bytes: report.preselected_bytes(),
            plan_fingerprint: report.fingerprint(),
            root,
            scanned_at_unix: report.scanned_at_unix,
            visited: report.visited,
            files: report.files,
            dirs: report.dirs,
            symlinks: report.symlinks,
            candidates: report.candidates,
            totals: report.totals,
            excluded_entries: report.excluded_entries,
            skipped_hidden: report.skipped_hidden,
            depth_limited_dirs: report.depth_limited_dirs,
            error_count: report.error_count,
            truncated,
        }
    }

    /// Whether a broken symlink's missing target stays inside
    /// the grant: lexical resolution against the link's real
    /// parent, target parent a real in-grant directory, final
    /// name neither credential-named nor Windows-unsafe.
    fn broken_link_target_in_grant(&self, link: &Path) -> bool {
        let (Ok(raw), Some(parent)) = (fs::read_link(link), link.parent()) else {
            return false;
        };
        let joined = if raw.is_absolute() {
            raw
        } else {
            parent.join(raw)
        };
        let mut normalized = PathBuf::new();
        for component in joined.components() {
            match component {
                std::path::Component::ParentDir => {
                    if !normalized.pop() {
                        return false;
                    }
                }
                std::path::Component::CurDir => {}
                other => normalized.push(other.as_os_str()),
            }
        }
        let Some(name) = normalized
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
        else {
            return false;
        };
        if !self.policy.allow_sensitive_read && crabby_agent_types::is_sensitive_file_name(&name) {
            return false;
        }
        if crabby_agent_types::windows_unsafe_name_reason(&name).is_some() {
            return false;
        }
        let Some(target_parent) = normalized.parent() else {
            return false;
        };
        // The target's parent must be a real directory (not a
        // symlink hop out of the grant) whose canonical form
        // is readable inside the grant and not sensitive.
        match fs::symlink_metadata(target_parent) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
            _ => return false,
        }
        match fs::canonicalize(target_parent) {
            Ok(canonical) => {
                self.access_for(&canonical)
                    .is_some_and(|a| a.allows(Access::ReadOnly))
                    && self.check_not_sensitive(&canonical).is_ok()
            }
            Err(_) => false,
        }
    }

    fn run_storage_analyze(
        &self,
        root: PathBuf,
        include_hidden: bool,
        stale_days: u32,
        limit: usize,
    ) -> AgentResponse {
        let now = now_unix();
        let options = crate::storage::StorageOptions {
            max_entries: self.policy.max_search_visited,
            include_hidden,
            max_largest: limit,
            max_stale: limit,
            stale_before_unix: Some(now.saturating_sub(stale_days as i64 * 24 * 60 * 60)),
            now_unix: Some(now),
            ..crate::storage::StorageOptions::default()
        };
        // Exclusion happens inside the walk, before counting:
        // denied subtrees are not descended, credential-named and
        // Windows-unsafe names never enter the numbers, and a
        // symlink is judged by its target (escaping, denied, or
        // credential-named targets exclude the link entirely, so
        // even its existence/size stays undisclosed).
        let report = crate::storage::scan_storage_with(
            &root,
            &options,
            &AtomicBool::new(false),
            &mut |_| {},
            &mut |path, kind| {
                if !self
                    .access_for(path)
                    .is_some_and(|a| a.allows(Access::ReadOnly))
                {
                    return true;
                }
                if let Some(name) = path.file_name() {
                    let name = name.to_string_lossy();
                    if !self.policy.allow_sensitive_read
                        && crabby_agent_types::is_sensitive_file_name(&name)
                    {
                        return true;
                    }
                    if crabby_agent_types::windows_unsafe_name_reason(&name).is_some() {
                        return true;
                    }
                }
                if kind == crate::storage::StorageEntryKind::Symlink {
                    match fs::canonicalize(path) {
                        Ok(target) => {
                            !(self
                                .access_for(&target)
                                .is_some_and(|a| a.allows(Access::ReadOnly))
                                && self.check_not_sensitive(&target).is_ok())
                        }
                        // Broken/escaping link: invisible, like
                        // list/search treat it. The target cannot
                        // be judged, so the link is not counted.
                        Err(_) => true,
                    }
                } else {
                    false
                }
            },
        );
        let report = match report {
            Ok(report) => report,
            // The root was validated readable moments ago; a race
            // (root removed/unreadable mid-flight) reports as an
            // empty truncated analysis rather than leaking an
            // io reason naming paths outside the grant.
            Err(_) => {
                return AgentResponse::StorageAnalyzed {
                    root,
                    files: 0,
                    dirs: 0,
                    symlinks: 0,
                    logical_bytes: 0,
                    unique_bytes: 0,
                    allocated_bytes: 0,
                    visited: 0,
                    skipped: 0,
                    truncated: true,
                    folders: Vec::new(),
                    categories: Vec::new(),
                    extensions: Vec::new(),
                    largest: Vec::new(),
                    stale: Vec::new(),
                    stale_count: 0,
                    stale_bytes: 0,
                };
            }
        };
        let mut truncated = !report.is_complete();
        let mut folders: Vec<AgentFolderUsage> = report
            .folders
            .iter()
            .map(|f| AgentFolderUsage {
                path: f.path.clone(),
                total_files: f.total_files,
                total_logical_bytes: f.total_logical_bytes,
                total_unique_bytes: f.total_unique_bytes,
            })
            .collect();
        if folders.len() > limit {
            folders.truncate(limit);
            truncated = true;
        }
        let mut extensions: Vec<(String, u64, u64)> = report
            .extensions
            .iter()
            .map(|e| (e.label().to_string(), e.files, e.unique_bytes))
            .collect();
        if extensions.len() > limit {
            extensions.truncate(limit);
            truncated = true;
        }
        let to_agent_file = |f: &crate::storage::StorageFile| AgentStorageFile {
            path: f.path.clone(),
            size: f.size,
            modified_unix: f.modified_unix,
            hardlink_duplicate: f.hardlink_duplicate,
        };
        AgentResponse::StorageAnalyzed {
            root,
            files: report.files,
            dirs: report.dirs,
            symlinks: report.symlinks,
            logical_bytes: report.logical_bytes,
            unique_bytes: report.unique_bytes,
            allocated_bytes: report.allocated_bytes,
            visited: report.visited,
            skipped: report.skipped_hidden + report.excluded_entries + report.error_count,
            truncated,
            folders,
            categories: report
                .categories
                .iter()
                .map(|c| (c.category.label().to_string(), c.files, c.unique_bytes))
                .collect(),
            extensions,
            largest: report.largest.iter().map(to_agent_file).collect(),
            stale: report.stale.iter().map(to_agent_file).collect(),
            stale_count: report.stale_count,
            stale_bytes: report.stale_bytes,
        }
    }

    fn run_usage(&self, root: PathBuf, include_hidden: bool) -> AgentResponse {
        let (mut files, mut dirs, mut symlinks, mut bytes, mut skipped) =
            (0u64, 0u64, 0u64, 0u64, 0u64);
        let mut visited = 0usize;
        let mut truncated = false;
        let mut stack = vec![root.clone()];
        while let Some(dir) = stack.pop() {
            let read = match fs::read_dir(&dir) {
                Ok(r) => r,
                Err(_) => {
                    skipped += 1;
                    continue;
                }
            };
            for item in read {
                if visited >= self.policy.max_search_visited {
                    truncated = true;
                    break;
                }
                visited += 1;
                let item = match item {
                    Ok(i) => i,
                    Err(_) => {
                        skipped += 1;
                        continue;
                    }
                };
                let path = item.path();
                let name = item.file_name().to_string_lossy().into_owned();
                let hidden = name.starts_with('.') && name.len() > 1;
                if (hidden && !include_hidden)
                    || self.access_for(&path) == Some(Access::Deny)
                    || (!self.policy.allow_sensitive_read
                        && crabby_agent_types::is_sensitive_file_name(&name))
                    || crabby_agent_types::windows_unsafe_name_reason(&name).is_some()
                {
                    skipped += 1;
                    continue;
                }
                let meta = match fs::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(_) => {
                        skipped += 1;
                        continue;
                    }
                };
                if meta.file_type().is_symlink() {
                    symlinks += 1;
                } else if meta.is_dir() {
                    dirs += 1;
                    stack.push(path);
                } else if meta.is_file() {
                    files += 1;
                    bytes = bytes.saturating_add(meta.len());
                } else {
                    skipped += 1;
                }
            }
            if truncated {
                break;
            }
        }
        AgentResponse::Usage {
            path: root,
            files,
            dirs,
            symlinks,
            bytes,
            visited,
            skipped,
            truncated,
        }
    }

    fn run_search(
        &self,
        root: PathBuf,
        query_text: &str,
        include_hidden: bool,
        limit: usize,
    ) -> AgentResult<AgentResponse> {
        let query = parse_query(query_text);
        let phrases = query.content_phrases();
        let negated_phrases = query.negated_content_phrases();
        let mut entries = Vec::new();
        let mut visited = 0usize;
        let mut truncated = false;
        let mut stack = vec![root.clone()];
        while let Some(dir) = stack.pop() {
            let read = match fs::read_dir(&dir) {
                Ok(r) => r,
                Err(_) => continue,
            };
            for item in read.flatten() {
                if visited >= self.policy.max_search_visited {
                    truncated = true;
                    break;
                }
                visited += 1;
                let meta = match item.metadata() {
                    Ok(m) => m,
                    Err(_) => continue,
                };
                let path = item.path();
                // A symlink whose target leaves the roots (or is
                // broken), or whose target is credential-named
                // however benign the link's own name, is
                // invisible to search: returning it would leak
                // the target's existence, and content-matching it
                // would read the target body as a match oracle
                // (a `notes.txt -> ../.env` link must not make
                // `content:` search probe the secret).
                if meta.file_type().is_symlink() {
                    match fs::canonicalize(&path) {
                        Ok(target)
                            if self
                                .access_for(&target)
                                .is_some_and(|a| a.allows(Access::ReadOnly))
                                && self.check_not_sensitive(&target).is_ok() => {}
                        _ => continue,
                    }
                }
                if self.access_for(&path) == Some(Access::Deny) {
                    continue;
                }
                {
                    let name = item.file_name().to_string_lossy().into_owned();
                    if (!self.policy.allow_sensitive_read
                        && crabby_agent_types::is_sensitive_file_name(&name))
                        || crabby_agent_types::windows_unsafe_name_reason(&name).is_some()
                    {
                        continue;
                    }
                }
                let name = item.file_name().to_string_lossy().into_owned();
                let hidden = name.starts_with('.') && name.len() > 1;
                // Never descend into symlinked dirs or (unless asked)
                // hidden dirs: the walk stays inside the granted tree.
                let is_real_dir = meta.is_dir() && !meta.file_type().is_symlink();
                if is_real_dir && (include_hidden || !hidden) {
                    stack.push(path.clone());
                }
                if hidden && !include_hidden {
                    continue;
                }
                let index_entry = IndexEntry {
                    name: name.clone(),
                    path: path.clone(),
                    is_dir: is_real_dir,
                    size: if is_real_dir { 0 } else { meta.len() },
                    modified_unix: meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0),
                    extension: path
                        .extension()
                        .map(|e| e.to_string_lossy().to_lowercase())
                        .unwrap_or_default(),
                };
                if !query.matches(&index_entry) {
                    continue;
                }
                if !phrases.is_empty() || !negated_phrases.is_empty() {
                    // Folders fail positive content, pass negated.
                    if is_real_dir {
                        if !phrases.is_empty() {
                            continue;
                        }
                    } else {
                        let text = read_text_file(&path, MAX_CONTENT_BYTES);
                        if !phrases.is_empty()
                            && !text
                                .as_deref()
                                .is_some_and(|t| text_matches_phrases(t, &phrases))
                        {
                            continue;
                        }
                        if let Some(t) = text.as_deref() {
                            if negated_phrases
                                .iter()
                                .any(|phrase| text_matches_phrases(t, &[phrase]))
                            {
                                continue;
                            }
                        }
                    }
                }
                if entries.len() >= limit {
                    truncated = true;
                    continue;
                }
                if let Ok(entry) = Entry::from_path(&path) {
                    entries.push(AgentEntry::from(&entry));
                }
            }
            if truncated && visited >= self.policy.max_search_visited {
                break;
            }
        }
        entries.sort_by(|a, b| crate::entry::natural_cmp(&a.name, &b.name));
        Ok(AgentResponse::SearchResults {
            root,
            entries,
            visited,
            truncated,
        })
    }

    fn push_record(&mut self, record: Record) {
        self.undo_stack.push(record);
        self.redo_stack.clear();
    }

    fn move_into_trash(&self, path: &Path) -> AgentResult<PathBuf> {
        // Re-walk at execution time (undo paths reach here without a
        // fresh validate): a tree that gained an escaping symlink must
        // not be copy+deleted into the trash across devices.
        self.preflight_tree(path, false, true)?;
        Ok(crate::ops::move_to_trash_in(path, &self.trash_dir)?)
    }

    /// Re-check that a recorded path is still inside a writable root
    /// before undo/redo touches it (policy is fixed per session, but
    /// the filesystem may have changed under us).
    fn recheck_writable(&self, path: &Path) -> AgentResult<()> {
        // Canonical-aware, not lexical: if a parent component has been
        // swapped for a symlink escaping the roots since the mutation,
        // the recorded path now points outside and must be refused.
        if fs::symlink_metadata(path).is_ok() {
            let canonical = self.resolve_existing(path, Access::ReadWrite)?;
            self.reject_root_itself(&canonical, "undo/redo")?;
            Ok(())
        } else {
            // Not-yet-existing destination (or a trash original whose
            // parent was deleted and will be recreated): resolve the
            // nearest existing ancestor canonically, so a swapped-in
            // symlink ancestor still escapes detection.
            let resolved = resolve_lexical(path)?;
            self.require(&resolved, Access::ReadWrite)
        }
    }

    fn apply_undo(&self, record: &Record) -> AgentResult<()> {
        let cancel = AtomicBool::new(false);
        match record {
            Record::Copy { dest, .. } => {
                self.recheck_writable(dest)?;
                // Trash the copy, never permanently delete it.
                self.move_into_trash(dest)?;
            }
            Record::Move { from, to } | Record::Rename { from, to } => {
                self.recheck_writable(from)?;
                self.recheck_writable(to)?;
                self.preflight_tree(to, false, false)?;
                move_path(to, from, ConflictPolicy::Fail, &cancel, &mut |_| {})?;
            }
            Record::CreateDir { path } => {
                self.recheck_writable(path)?;
                if fs::read_dir(path)
                    .map(|mut d| d.next().is_none())
                    .unwrap_or(false)
                {
                    fs::remove_dir(path)?;
                } else {
                    // Gained contents since creation: trash, don't delete.
                    self.move_into_trash(path)?;
                }
            }
            Record::ChecksumCreate { manifest, .. } => {
                self.recheck_writable(manifest)?;
                // Trash the manifest, never permanently delete it.
                self.move_into_trash(manifest)?;
            }
            Record::Trash { original, trashed } => {
                self.recheck_writable(original)?;
                if !trashed.starts_with(&self.trash_dir) {
                    return Err(AgentError::PermissionDenied {
                        reason: "trashed path is outside the agent trash".to_string(),
                    });
                }
                if let Some(parent) = original.parent() {
                    // Recreated parents must land inside a writable root,
                    // not through a swapped-in symlink ancestor.
                    let resolved_parent = resolve_lexical(parent)?;
                    self.require(&resolved_parent, Access::ReadWrite)?;
                    fs::create_dir_all(parent)?;
                }
                move_path(
                    trashed,
                    original,
                    ConflictPolicy::Fail,
                    &cancel,
                    &mut |_| {},
                )?;
            }
        }
        Ok(())
    }

    fn apply_redo(&self, record: &Record) -> AgentResult<()> {
        let cancel = AtomicBool::new(false);
        match record {
            Record::Copy { src, dest } => {
                // Source may have been replaced by an escaping symlink
                // since the undo; re-validate it like a fresh copy.
                let src = self.resolve_existing(src, Access::ReadOnly)?;
                self.preflight_tree(&src, true, false)?;
                self.recheck_writable(dest)?;
                copy_path(&src, dest, ConflictPolicy::Fail, &cancel, &mut |_| {})?;
            }
            Record::Move { from, to } | Record::Rename { from, to } => {
                self.recheck_writable(from)?;
                self.recheck_writable(to)?;
                self.preflight_tree(from, false, false)?;
                move_path(from, to, ConflictPolicy::Fail, &cancel, &mut |_| {})?;
            }
            Record::CreateDir { path } => {
                self.recheck_writable(path)?;
                fs::create_dir(path)?;
            }
            Record::ChecksumCreate {
                root,
                manifest,
                include_hidden,
                algorithm,
            } => {
                // Redo rebuilds the manifest from the current
                // tree; create_new still refuses to overwrite
                // anything that appeared since the undo.
                let root = self.resolve_existing(root, Access::ReadWrite)?;
                self.recheck_writable(manifest)?;
                self.run_checksum_create(&root, manifest, *include_hidden, *algorithm)?;
            }
            Record::Trash { original, trashed } => {
                self.recheck_writable(original)?;
                if !trashed.starts_with(&self.trash_dir) {
                    return Err(AgentError::PermissionDenied {
                        reason: "trashed path is outside the agent trash".to_string(),
                    });
                }
                self.preflight_tree(original, false, true)?;
                move_path(
                    original,
                    trashed,
                    ConflictPolicy::Fail,
                    &cancel,
                    &mut |_| {},
                )?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::testutil::TempDir;

    struct Fixture {
        dir: TempDir,
        root: PathBuf,
        outside: PathBuf,
        trash: PathBuf,
    }

    fn fixture(tag: &str) -> Fixture {
        let dir = TempDir::new(tag);
        let root = dir.mkdir("root");
        let outside = dir.mkdir("outside");
        let trash = dir.path().join("agent-trash");
        Fixture {
            dir,
            root: fs::canonicalize(root).unwrap(),
            outside: fs::canonicalize(outside).unwrap(),
            trash,
        }
    }

    fn rw_agent(f: &Fixture) -> Agent {
        Agent::new(
            "test-agent",
            AgentPolicy::read_write(&f.root).with_trash(true),
            &f.trash,
        )
        .unwrap()
    }

    fn list(path: &Path) -> AgentRequest {
        AgentRequest::List {
            path: path.to_path_buf(),
            include_hidden: false,
            limit: None,
        }
    }

    #[test]
    fn empty_policy_denies_everything() {
        let f = fixture("agent-empty");
        let mut agent = Agent::new("a", AgentPolicy::default(), &f.trash).unwrap();
        let err = agent.execute(list(&f.root)).unwrap_err();
        assert!(matches!(err, AgentError::OutsideRoot { .. }));
        assert_eq!(agent.audit_log()[0].outcome, AuditOutcome::Denied);
    }

    #[test]
    fn outside_root_is_denied_for_read_and_write() {
        let f = fixture("agent-outside");
        fs::write(f.outside.join("secret.txt"), b"s").unwrap();
        fs::write(f.root.join("ok.txt"), b"ok").unwrap();
        let mut agent = rw_agent(&f);
        assert!(matches!(
            agent.execute(list(&f.outside)),
            Err(AgentError::OutsideRoot { .. })
        ));
        // Traversal out of the root is resolved before the check.
        let sneaky = f.root.join("../outside/secret.txt");
        assert!(matches!(
            agent.execute(AgentRequest::ReadText {
                path: sneaky,
                max_bytes: None
            }),
            Err(AgentError::OutsideRoot { .. })
        ));
        // Copying out of the root is denied at the destination.
        assert!(matches!(
            agent.execute(AgentRequest::Copy {
                src: f.root.join("ok.txt"),
                dest: f.outside.join("stolen.txt"),
                conflict: AgentConflict::Fail,
            }),
            Err(AgentError::OutsideRoot { .. })
        ));
        assert!(!f.outside.join("stolen.txt").exists());
    }

    #[test]
    fn read_only_root_allows_reads_denies_mutations() {
        let f = fixture("agent-ro");
        fs::write(f.root.join("a.txt"), b"hello").unwrap();
        let mut agent = Agent::new(
            "reader",
            AgentPolicy::read_only(&f.root).with_trash(true),
            &f.trash,
        )
        .unwrap();
        assert!(matches!(
            agent.execute(list(&f.root)).unwrap(),
            AgentResponse::Listing { entries, .. } if entries.len() == 1
        ));
        for req in [
            AgentRequest::Copy {
                src: f.root.join("a.txt"),
                dest: f.root.join("b.txt"),
                conflict: AgentConflict::Fail,
            },
            AgentRequest::Move {
                src: f.root.join("a.txt"),
                dest: f.root.join("b.txt"),
                conflict: AgentConflict::Fail,
            },
            AgentRequest::Rename {
                path: f.root.join("a.txt"),
                new_name: "b.txt".into(),
            },
            AgentRequest::CreateDir {
                path: f.root.join("sub"),
            },
            AgentRequest::Trash {
                path: f.root.join("a.txt"),
            },
        ] {
            assert!(
                matches!(agent.execute(req), Err(AgentError::PermissionDenied { .. })),
                "mutation under read-only root must be denied"
            );
        }
        assert_eq!(fs::read(f.root.join("a.txt")).unwrap(), b"hello");
    }

    #[test]
    fn batch_rename_plan_is_read_only_preview() {
        let f = fixture("agent-batch-plan");
        fs::write(f.root.join("a.txt"), b"1").unwrap();
        fs::write(f.root.join("b.txt"), b"2").unwrap();
        // Read-only agent may preview a swap; nothing moves.
        let mut agent = Agent::new(
            "reader",
            AgentPolicy::read_only(&f.root).with_trash(true),
            &f.trash,
        )
        .unwrap();
        let response = agent
            .execute(AgentRequest::BatchRenamePlan {
                renames: vec![
                    (f.root.join("a.txt"), "b.txt".into()),
                    (f.root.join("b.txt"), "a.txt".into()),
                ],
            })
            .unwrap();
        match response {
            AgentResponse::BatchRenamePlanned { plan } => {
                assert!(plan.can_execute());
                assert_eq!(plan.summary.ready, 2);
                assert_eq!(plan.summary.staged, 1);
            }
            other => panic!("unexpected response: {other:?}"),
        }
        assert_eq!(fs::read(f.root.join("a.txt")).unwrap(), b"1");
        assert_eq!(fs::read(f.root.join("b.txt")).unwrap(), b"2");
        assert!(!agent.can_undo());
        // Bad names and empty batches are refused.
        assert!(agent
            .execute(AgentRequest::BatchRenamePlan { renames: vec![] })
            .is_err());
        assert!(agent
            .execute(AgentRequest::BatchRenamePlan {
                renames: vec![(f.root.join("a.txt"), "../evil".into())],
            })
            .is_err());
        // Outside-root sources stay denied.
        fs::write(f.outside.join("x.txt"), b"x").unwrap();
        assert!(matches!(
            agent.execute(AgentRequest::BatchRenamePlan {
                renames: vec![(f.outside.join("x.txt"), "y.txt".into())],
            }),
            Err(AgentError::OutsideRoot { .. })
        ));
    }

    #[test]
    fn nested_read_only_root_wins_over_read_write_parent() {
        let f = fixture("agent-nested");
        let vault = f.root.join("vault");
        fs::create_dir(&vault).unwrap();
        fs::write(vault.join("keep.txt"), b"k").unwrap();
        let policy = AgentPolicy::read_write(&f.root)
            .grant(&vault, Access::ReadOnly)
            .with_trash(true);
        let mut agent = Agent::new("a", policy, &f.trash).unwrap();
        assert!(matches!(
            agent.execute(AgentRequest::Trash {
                path: vault.join("keep.txt")
            }),
            Err(AgentError::PermissionDenied { .. })
        ));
        // The rest of the parent root stays writable.
        assert!(agent
            .execute(AgentRequest::CreateDir {
                path: f.root.join("work")
            })
            .is_ok());
    }

    #[test]
    fn list_stat_search_read_happy_path_with_caps() {
        let f = fixture("agent-reads");
        fs::write(f.root.join("report.pdf"), b"%PDF").unwrap();
        fs::write(f.root.join("notes.txt"), b"hello agent").unwrap();
        fs::write(f.root.join(".hidden"), b"h").unwrap();
        fs::create_dir(f.root.join("sub")).unwrap();
        fs::write(f.root.join("sub/report2.pdf"), b"%PDF2").unwrap();
        let mut agent = rw_agent(&f);

        let AgentResponse::Listing {
            entries, truncated, ..
        } = agent.execute(list(&f.root)).unwrap()
        else {
            panic!("expected listing");
        };
        assert_eq!(entries.len(), 3); // hidden excluded
        assert!(!truncated);

        let AgentResponse::Entry(entry) = agent
            .execute(AgentRequest::Stat {
                path: f.root.join("report.pdf"),
            })
            .unwrap()
        else {
            panic!("expected entry");
        };
        assert_eq!(entry.kind, "Document");
        assert_eq!(entry.size, 4);

        let AgentResponse::SearchResults { entries, .. } = agent
            .execute(AgentRequest::Search {
                root: f.root.clone(),
                query: "ext:pdf".into(),
                include_hidden: false,
                limit: None,
            })
            .unwrap()
        else {
            panic!("expected search results");
        };
        assert_eq!(entries.len(), 2);

        let AgentResponse::Text {
            text, truncated, ..
        } = agent
            .execute(AgentRequest::ReadText {
                path: f.root.join("notes.txt"),
                max_bytes: Some(5),
            })
            .unwrap()
        else {
            panic!("expected text");
        };
        assert_eq!(text, "hello");
        assert!(truncated);
    }

    #[test]
    fn copy_conflict_policies_never_overwrite() {
        let f = fixture("agent-copy");
        fs::write(f.root.join("a.txt"), b"new").unwrap();
        fs::write(f.root.join("b.txt"), b"old").unwrap();
        let mut agent = rw_agent(&f);
        let copy = |conflict| AgentRequest::Copy {
            src: f.root.join("a.txt"),
            dest: f.root.join("b.txt"),
            conflict,
        };
        assert!(matches!(
            agent.execute(copy(AgentConflict::Fail)),
            Err(AgentError::Conflict { .. })
        ));
        let AgentResponse::Copied { dest, .. } = agent.execute(copy(AgentConflict::Skip)).unwrap()
        else {
            panic!("expected copied");
        };
        assert_eq!(dest, None);
        assert_eq!(fs::read(f.root.join("b.txt")).unwrap(), b"old");
        let AgentResponse::Copied { dest, .. } =
            agent.execute(copy(AgentConflict::Rename)).unwrap()
        else {
            panic!("expected copied");
        };
        assert_eq!(dest.unwrap().file_name().unwrap(), "b (1).txt");
        assert_eq!(fs::read(f.root.join("b.txt")).unwrap(), b"old");
    }

    #[test]
    fn copy_undo_trashes_copy_and_redo_recopies() {
        let f = fixture("agent-copy-undo");
        fs::write(f.root.join("a.txt"), b"data").unwrap();
        let mut agent = rw_agent(&f);
        agent
            .execute(AgentRequest::Copy {
                src: f.root.join("a.txt"),
                dest: f.root.join("b.txt"),
                conflict: AgentConflict::Fail,
            })
            .unwrap();
        assert!(agent.can_undo());
        assert!(agent.peek_undo().unwrap().contains("Copy"));
        agent.execute(AgentRequest::Undo).unwrap();
        assert!(!f.root.join("b.txt").exists());
        // The copy went to trash, not oblivion.
        assert!(f.trash.join("b.txt").exists());
        agent.execute(AgentRequest::Redo).unwrap();
        assert_eq!(fs::read(f.root.join("b.txt")).unwrap(), b"data");
    }

    #[test]
    fn move_rename_create_dir_and_undo_chain() {
        let f = fixture("agent-mutations");
        fs::write(f.root.join("a.txt"), b"x").unwrap();
        let mut agent = rw_agent(&f);
        agent
            .execute(AgentRequest::CreateDir {
                path: f.root.join("docs"),
            })
            .unwrap();
        agent
            .execute(AgentRequest::Move {
                src: f.root.join("a.txt"),
                dest: f.root.join("docs/a.txt"),
                conflict: AgentConflict::Fail,
            })
            .unwrap();
        agent
            .execute(AgentRequest::Rename {
                path: f.root.join("docs/a.txt"),
                new_name: "final.txt".into(),
            })
            .unwrap();
        assert!(f.root.join("docs/final.txt").exists());
        // Undo rename, move, create-dir in reverse order.
        agent.execute(AgentRequest::Undo).unwrap();
        assert!(f.root.join("docs/a.txt").exists());
        agent.execute(AgentRequest::Undo).unwrap();
        assert!(f.root.join("a.txt").exists());
        agent.execute(AgentRequest::Undo).unwrap();
        assert!(!f.root.join("docs").exists());
        assert!(matches!(
            agent.execute(AgentRequest::Undo),
            Err(AgentError::NothingToUndo)
        ));
    }

    #[test]
    fn trash_needs_grant_and_undo_restores() {
        let f = fixture("agent-trash");
        fs::write(f.root.join("a.txt"), b"keep me").unwrap();
        let mut no_trash = Agent::new("a", AgentPolicy::read_write(&f.root), &f.trash).unwrap();
        assert!(matches!(
            no_trash.execute(AgentRequest::Trash {
                path: f.root.join("a.txt")
            }),
            Err(AgentError::PermissionDenied { .. })
        ));

        let mut agent = rw_agent(&f);
        let AgentResponse::Trashed { trashed, .. } = agent
            .execute(AgentRequest::Trash {
                path: f.root.join("a.txt"),
            })
            .unwrap()
        else {
            panic!("expected trashed");
        };
        assert!(!f.root.join("a.txt").exists() && trashed.exists());
        agent.execute(AgentRequest::Undo).unwrap();
        assert_eq!(fs::read(f.root.join("a.txt")).unwrap(), b"keep me");
        agent.execute(AgentRequest::Redo).unwrap();
        assert!(!f.root.join("a.txt").exists());
    }

    #[test]
    fn root_itself_and_into_itself_are_denied() {
        let f = fixture("agent-root-guard");
        fs::create_dir(f.root.join("sub")).unwrap();
        let mut agent = rw_agent(&f);
        for req in [
            AgentRequest::Trash {
                path: f.root.clone(),
            },
            AgentRequest::Move {
                src: f.root.clone(),
                dest: f.root.join("sub/root-copy"),
                conflict: AgentConflict::Fail,
            },
            AgentRequest::Copy {
                src: f.root.join("sub"),
                dest: f.root.join("sub/inner"),
                conflict: AgentConflict::Fail,
            },
            AgentRequest::Copy {
                src: f.root.join("sub"),
                dest: f.root.join("sub"),
                conflict: AgentConflict::Rename,
            },
        ] {
            assert!(agent.execute(req).is_err());
        }
        assert!(f.root.join("sub").exists());
    }

    #[test]
    fn plan_validates_without_mutating_and_audits() {
        let f = fixture("agent-plan");
        fs::write(f.root.join("a.txt"), b"x").unwrap();
        let mut agent = rw_agent(&f);
        let plan = agent
            .plan(&AgentRequest::Copy {
                src: f.root.join("a.txt"),
                dest: f.root.join("b.txt"),
                conflict: AgentConflict::Fail,
            })
            .unwrap();
        assert!(plan.mutates);
        assert!(plan.description.contains("Copy"));
        assert!(!f.root.join("b.txt").exists());
        // A denied plan is audited as denied, not dry-run.
        assert!(agent.plan(&list(&f.outside)).is_err());
        let outcomes: Vec<AuditOutcome> = agent.audit_log().iter().map(|e| e.outcome).collect();
        assert_eq!(outcomes, vec![AuditOutcome::DryRun, AuditOutcome::Denied]);
    }

    #[test]
    fn audit_log_and_jsonl_sink_cover_every_attempt() {
        let f = fixture("agent-audit");
        fs::write(f.root.join("a.txt"), b"x").unwrap();
        let audit_file = f.dir.path().join("audit.jsonl");
        let policy = AgentPolicy::read_write(&f.root)
            .with_trash(true)
            .with_audit_file(&audit_file);
        let mut agent = Agent::new("audited-agent", policy, &f.trash).unwrap();
        agent.execute(list(&f.root)).unwrap();
        let _ = agent.execute(list(&f.outside));
        agent
            .execute(AgentRequest::Trash {
                path: f.root.join("a.txt"),
            })
            .unwrap();
        let log = agent.audit_log();
        assert_eq!(log.len(), 3);
        assert_eq!(log[0].seq, 1);
        assert_eq!(log[2].action, "trash");
        assert_eq!(log[1].outcome, AuditOutcome::Denied);
        let jsonl = agent.audit_jsonl();
        assert_eq!(jsonl.lines().count(), 3);
        assert!(jsonl.contains("\"actor\":\"audited-agent\""));
        // On disk is the persistent hash-chained format (see
        // docs/AGENT_AUDIT_PERSISTENCE.md), not the in-memory
        // rendering; the hashes agree between the two.
        let on_disk = fs::read_to_string(&audit_file).unwrap();
        assert_eq!(on_disk.lines().count(), 3);
        assert!(on_disk.contains("\"prev\":\"0000"));
        for entry in log {
            let hash = entry.hash.as_ref().unwrap();
            assert!(on_disk.contains(hash), "hash {hash} not on disk");
            assert!(jsonl.contains(hash));
        }
        let report = foundation::audit::verify_file(
            &audit_file,
            Some(&foundation::audit::anchor_path_for(&audit_file)),
        )
        .unwrap();
        assert_eq!(report.head_seq, 3);
    }

    #[test]
    fn content_search_needs_its_own_grant() {
        let f = fixture("agent-content");
        fs::write(f.root.join("notes.txt"), b"the launch code is crab").unwrap();
        let search = || AgentRequest::Search {
            root: f.root.clone(),
            query: "content:crab".into(),
            include_hidden: false,
            limit: None,
        };
        let mut agent = rw_agent(&f);
        assert!(matches!(
            agent.execute(search()),
            Err(AgentError::PermissionDenied { .. })
        ));
        let policy = AgentPolicy::read_write(&f.root).with_content_search(true);
        let mut agent = Agent::new("a", policy, &f.trash).unwrap();
        let AgentResponse::SearchResults { entries, .. } = agent.execute(search()).unwrap() else {
            panic!("expected search results");
        };
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn copy_limits_are_checked_before_copying() {
        let f = fixture("agent-limits");
        fs::write(f.root.join("big.bin"), vec![0u8; 2048]).unwrap();
        let policy = AgentPolicy::read_write(&f.root).with_limits(10, 100, 1024, 10, 1024);
        let mut agent = Agent::new("a", policy, &f.trash).unwrap();
        assert!(matches!(
            agent.execute(AgentRequest::Copy {
                src: f.root.join("big.bin"),
                dest: f.root.join("copy.bin"),
                conflict: AgentConflict::Fail,
            }),
            Err(AgentError::LimitExceeded { .. })
        ));
        assert!(!f.root.join("copy.bin").exists());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escape_is_denied_everywhere() {
        use std::os::unix::fs::symlink;
        let f = fixture("agent-symlink");
        fs::write(f.outside.join("secret.txt"), b"s").unwrap();
        symlink(f.outside.join("secret.txt"), f.root.join("link.txt")).unwrap();
        symlink(&f.outside, f.root.join("linkdir")).unwrap();
        fs::create_dir(f.root.join("tree")).unwrap();
        fs::write(f.root.join("tree/ok.txt"), b"ok").unwrap();
        symlink(f.outside.join("secret.txt"), f.root.join("tree/escape.txt")).unwrap();
        let mut agent = rw_agent(&f);
        // Reading through an escaping link.
        assert!(matches!(
            agent.execute(AgentRequest::ReadText {
                path: f.root.join("link.txt"),
                max_bytes: None
            }),
            Err(AgentError::OutsideRoot { .. })
        ));
        // Writing through a symlinked parent directory.
        assert!(matches!(
            agent.execute(AgentRequest::Copy {
                src: f.root.join("tree/ok.txt"),
                dest: f.root.join("linkdir/stolen.txt"),
                conflict: AgentConflict::Fail,
            }),
            Err(AgentError::OutsideRoot { .. })
        ));
        // Copying a tree that contains an escaping link.
        assert!(matches!(
            agent.execute(AgentRequest::Copy {
                src: f.root.join("tree"),
                dest: f.root.join("tree-copy"),
                conflict: AgentConflict::Fail,
            }),
            Err(AgentError::OutsideRoot { .. })
        ));
        assert!(!f.root.join("tree-copy").exists());
        assert!(!f.outside.join("stolen.txt").exists());
    }

    #[test]
    fn trash_and_audit_inside_root_are_rejected_at_construction() {
        let f = fixture("agent-host-paths");
        // Trash inside the granted root: agent could reach its own trash.
        assert!(matches!(
            Agent::new("a", AgentPolicy::read_write(&f.root), f.root.join("trash")),
            Err(AgentError::InvalidInput { .. })
        ));
        // Audit file inside the root: agent could trash/move its trail.
        let policy = AgentPolicy::read_write(&f.root).with_audit_file(f.root.join("audit.jsonl"));
        assert!(matches!(
            Agent::new("a", policy, &f.trash),
            Err(AgentError::InvalidInput { .. })
        ));
        // Audit parent that does not exist fails fast at sink
        // open, not silently on append.
        let policy = AgentPolicy::read_write(&f.root)
            .with_audit_file(f.dir.path().join("missing/audit.jsonl"));
        assert!(matches!(
            Agent::new("a", policy, &f.trash),
            Err(AgentError::Io { .. })
        ));
        // Conflicting duplicate grants for one root are ambiguous.
        let policy = AgentPolicy::read_write(&f.root).grant(&f.root, Access::ReadOnly);
        assert!(matches!(
            Agent::new("a", policy, &f.trash),
            Err(AgentError::InvalidInput { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn search_never_returns_or_content_matches_escaping_symlink() {
        use std::os::unix::fs::symlink;
        let f = fixture("agent-search-symlink");
        fs::write(f.outside.join("secret.txt"), b"the launch code is crab").unwrap();
        symlink(f.outside.join("secret.txt"), f.root.join("secret-link.txt")).unwrap();
        let policy = AgentPolicy::read_write(&f.root).with_content_search(true);
        let mut agent = Agent::new("a", policy, &f.trash).unwrap();
        for query in ["content:crab", "secret-link"] {
            let AgentResponse::SearchResults { entries, .. } = agent
                .execute(AgentRequest::Search {
                    root: f.root.clone(),
                    query: query.into(),
                    include_hidden: false,
                    limit: None,
                })
                .unwrap()
            else {
                panic!("expected search results");
            };
            assert!(entries.is_empty(), "query {query} leaked escaping symlink");
        }
    }

    #[cfg(unix)]
    #[test]
    fn move_and_trash_of_tree_with_escaping_symlink_are_denied() {
        use std::os::unix::fs::symlink;
        let f = fixture("agent-move-symlink");
        fs::write(f.outside.join("secret.txt"), b"s").unwrap();
        fs::create_dir(f.root.join("tree")).unwrap();
        fs::write(f.root.join("tree/ok.txt"), b"ok").unwrap();
        symlink(f.outside.join("secret.txt"), f.root.join("tree/escape.txt")).unwrap();
        let mut agent = rw_agent(&f);
        assert!(matches!(
            agent.execute(AgentRequest::Move {
                src: f.root.join("tree"),
                dest: f.root.join("tree-moved"),
                conflict: AgentConflict::Fail,
            }),
            Err(AgentError::OutsideRoot { .. })
        ));
        assert!(matches!(
            agent.execute(AgentRequest::Trash {
                path: f.root.join("tree")
            }),
            Err(AgentError::OutsideRoot { .. })
        ));
        assert!(f.root.join("tree/ok.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn undo_and_redo_refuse_swapped_symlink_paths() {
        use std::os::unix::fs::symlink;
        let f = fixture("agent-undo-swap");
        fs::create_dir(f.root.join("sub")).unwrap();
        fs::write(f.root.join("a.txt"), b"data").unwrap();
        fs::write(f.outside.join("b.txt"), b"sentinel").unwrap();
        let mut agent = rw_agent(&f);
        agent
            .execute(AgentRequest::Copy {
                src: f.root.join("a.txt"),
                dest: f.root.join("sub/b.txt"),
                conflict: AgentConflict::Fail,
            })
            .unwrap();
        // Swap the copy's parent for a symlink escaping the root; undo
        // must not trash the outside file now at that path.
        fs::rename(f.root.join("sub"), f.root.join("sub-real")).unwrap();
        symlink(&f.outside, f.root.join("sub")).unwrap();
        assert!(agent.execute(AgentRequest::Undo).is_err());
        assert_eq!(fs::read(f.outside.join("b.txt")).unwrap(), b"sentinel");
        assert!(agent.can_undo(), "failed undo keeps its record");

        // Redo must re-validate the copy source, not copy through a
        // symlink swapped in after the undo.
        let f2 = fixture("agent-redo-swap");
        fs::write(f2.root.join("a.txt"), b"data").unwrap();
        fs::write(f2.outside.join("secret.txt"), b"s").unwrap();
        let mut agent = rw_agent(&f2);
        agent
            .execute(AgentRequest::Copy {
                src: f2.root.join("a.txt"),
                dest: f2.root.join("b.txt"),
                conflict: AgentConflict::Fail,
            })
            .unwrap();
        agent.execute(AgentRequest::Undo).unwrap();
        fs::remove_file(f2.root.join("a.txt")).unwrap();
        symlink(f2.outside.join("secret.txt"), f2.root.join("a.txt")).unwrap();
        assert!(matches!(
            agent.execute(AgentRequest::Redo),
            Err(AgentError::OutsideRoot { .. })
        ));
        assert!(!f2.root.join("b.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn rename_conflict_never_writes_through_broken_symlink() {
        use std::os::unix::fs::symlink;
        let f = fixture("agent-broken-link");
        fs::write(f.root.join("a.txt"), b"new").unwrap();
        fs::write(f.root.join("b.txt"), b"old").unwrap();
        // "b (1).txt" is a broken symlink pointing outside the root.
        symlink(f.outside.join("evil.txt"), f.root.join("b (1).txt")).unwrap();
        let mut agent = rw_agent(&f);
        let AgentResponse::Copied { dest, .. } = agent
            .execute(AgentRequest::Copy {
                src: f.root.join("a.txt"),
                dest: f.root.join("b.txt"),
                conflict: AgentConflict::Rename,
            })
            .unwrap()
        else {
            panic!("expected copied");
        };
        assert_eq!(dest.unwrap().file_name().unwrap(), "b (2).txt");
        assert!(!f.outside.join("evil.txt").exists());
    }

    #[test]
    fn read_text_cap_is_enforced_on_large_file() {
        let f = fixture("agent-read-cap");
        fs::write(f.root.join("big.txt"), vec![b'x'; 1 << 20]).unwrap();
        let policy = AgentPolicy::read_only(&f.root).with_limits(10, 100, 1024, 10, 16);
        let mut agent = Agent::new("a", policy, &f.trash).unwrap();
        let AgentResponse::Text {
            text, truncated, ..
        } = agent
            .execute(AgentRequest::ReadText {
                path: f.root.join("big.txt"),
                max_bytes: None,
            })
            .unwrap()
        else {
            panic!("expected text");
        };
        assert_eq!(text.len(), 16);
        assert!(truncated);
    }

    #[test]
    fn destination_parent_must_exist() {
        let f = fixture("agent-dest-parent");
        fs::write(f.root.join("a.txt"), b"x").unwrap();
        let mut agent = rw_agent(&f);
        assert!(matches!(
            agent.execute(AgentRequest::Copy {
                src: f.root.join("a.txt"),
                dest: f.root.join("missing/b.txt"),
                conflict: AgentConflict::Fail,
            }),
            Err(AgentError::NotFound { .. })
        ));
    }

    // -- adversarial suite (agent-types unification) -------------------

    #[test]
    fn ancestor_of_nested_root_cannot_be_moved_renamed_or_trashed() {
        let f = fixture("agent-ancestor");
        let vault = f.root.join("sub/vault");
        fs::create_dir_all(&vault).unwrap();
        fs::write(vault.join("keep.txt"), b"k").unwrap();
        let policy = AgentPolicy::read_write(&f.root)
            .grant(&vault, Access::ReadOnly)
            .with_trash(true);
        let mut agent = Agent::new("a", policy, &f.trash).unwrap();
        for req in [
            AgentRequest::Move {
                src: f.root.join("sub"),
                dest: f.root.join("sub2"),
                conflict: AgentConflict::Fail,
            },
            AgentRequest::Rename {
                path: f.root.join("sub"),
                new_name: "sub2".into(),
            },
            AgentRequest::Trash {
                path: f.root.join("sub"),
            },
        ] {
            assert!(
                matches!(agent.execute(req), Err(AgentError::PermissionDenied { .. })),
                "ancestor mutation must be denied"
            );
        }
        assert!(vault.join("keep.txt").exists(), "vault must not relocate");
    }

    #[test]
    fn deny_root_carves_out_subtree_from_broader_grant() {
        let f = fixture("agent-deny");
        let secret = f.root.join("secret");
        fs::create_dir_all(&secret).unwrap();
        fs::write(secret.join("s.txt"), b"s").unwrap();
        fs::write(f.root.join("ok.txt"), b"ok").unwrap();
        let policy = AgentPolicy::read_write(&f.root)
            .grant(&secret, Access::Deny)
            .with_trash(true);
        let mut agent = Agent::new("a", policy, &f.trash).unwrap();
        // Direct read/stat/list of the denied subtree.
        assert!(matches!(
            agent.execute(AgentRequest::ReadText {
                path: secret.join("s.txt"),
                max_bytes: None
            }),
            Err(AgentError::PermissionDenied { .. })
        ));
        assert!(agent.execute(list(&secret)).is_err());
        // Invisible in the parent listing and in search.
        let AgentResponse::Listing { entries, .. } = agent.execute(list(&f.root)).unwrap() else {
            panic!("listing")
        };
        assert!(entries.iter().all(|e| e.name != "secret"));
        let AgentResponse::SearchResults { entries, .. } = agent
            .execute(AgentRequest::Search {
                root: f.root.clone(),
                query: "s.txt".into(),
                include_hidden: true,
                limit: None,
            })
            .unwrap()
        else {
            panic!("search")
        };
        assert!(entries.is_empty(), "denied subtree leaked into search");
        // Copying the ancestor would materialize the denied subtree.
        assert!(agent
            .execute(AgentRequest::Copy {
                src: f.root.clone(),
                dest: f.root.join("clone"),
                conflict: AgentConflict::Fail,
            })
            .is_err());
        // Trashing the ancestor relocates it: denied too.
        assert!(agent
            .execute(AgentRequest::Trash {
                path: f.root.clone()
            })
            .is_err());
    }

    #[test]
    fn sensitive_names_denied_by_default_host_can_override() {
        let f = fixture("agent-sensitive");
        for name in [".env", "server.pem", "id_rsa", "credentials.json"] {
            fs::write(f.root.join(name), b"SECRET").unwrap();
        }
        fs::write(f.root.join("id_rsa.pub"), b"public").unwrap();
        fs::write(f.root.join("ok.txt"), b"ok").unwrap();
        let mut agent = rw_agent(&f);
        for name in [".env", "server.pem", "id_rsa", "credentials.json"] {
            assert!(
                matches!(
                    agent.execute(AgentRequest::ReadText {
                        path: f.root.join(name),
                        max_bytes: None
                    }),
                    Err(AgentError::PermissionDenied { .. })
                ),
                "{name} readable under plain grant"
            );
            // Copy/rename laundering to a benign name is denied too.
            assert!(agent
                .execute(AgentRequest::Copy {
                    src: f.root.join(name),
                    dest: f.root.join("laundered.txt"),
                    conflict: AgentConflict::Fail,
                })
                .is_err());
            assert!(agent
                .execute(AgentRequest::Rename {
                    path: f.root.join(name),
                    new_name: "laundered.txt".into(),
                })
                .is_err());
        }
        // Public half and ordinary files still read; sensitive names
        // are invisible in listings even with hidden files shown.
        assert!(agent
            .execute(AgentRequest::ReadText {
                path: f.root.join("id_rsa.pub"),
                max_bytes: None
            })
            .is_ok());
        let AgentResponse::Listing { entries, .. } = agent
            .execute(AgentRequest::List {
                path: f.root.clone(),
                include_hidden: true,
                limit: None,
            })
            .unwrap()
        else {
            panic!("listing")
        };
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(
            !names.contains(&".env") && !names.contains(&"id_rsa"),
            "{names:?}"
        );
        // Content search must not act as an oracle over secrets.
        let policy = AgentPolicy::read_write(&f.root).with_content_search(true);
        let mut agent = Agent::new("a", policy, &f.trash).unwrap();
        let AgentResponse::SearchResults { entries, .. } = agent
            .execute(AgentRequest::Search {
                root: f.root.clone(),
                query: "content:SECRET".into(),
                include_hidden: true,
                limit: None,
            })
            .unwrap()
        else {
            panic!("search")
        };
        assert!(entries.is_empty(), "content search leaked secret file");
        // Host override re-enables.
        let policy = AgentPolicy::read_only(&f.root).with_sensitive_read(true);
        let mut agent = Agent::new("a", policy, &f.trash).unwrap();
        assert!(agent
            .execute(AgentRequest::ReadText {
                path: f.root.join(".env"),
                max_bytes: None
            })
            .is_ok());
    }

    #[test]
    fn windows_unsafe_names_rejected_on_all_platforms() {
        let f = fixture("agent-win-names");
        fs::write(f.root.join("ok.txt"), b"ok").unwrap();
        // Names that can exist on Linux but are ADS/device aliases on
        // Windows must be refused for read and creation alike.
        #[cfg(unix)]
        {
            fs::write(f.root.join("file.txt:stream"), b"x").unwrap();
            fs::write(f.root.join("CON"), b"x").unwrap();
            let mut agent = rw_agent(&f);
            for name in ["file.txt:stream", "CON"] {
                assert!(
                    matches!(
                        agent.execute(AgentRequest::ReadText {
                            path: f.root.join(name),
                            max_bytes: None
                        }),
                        Err(AgentError::InvalidInput { .. })
                    ),
                    "{name} readable"
                );
            }
        }
        let mut agent = rw_agent(&f);
        for bad in [
            "dest.txt:stream",
            "NUL",
            "com1.txt",
            "trailing.",
            "trailing ",
        ] {
            assert!(
                agent
                    .execute(AgentRequest::Copy {
                        src: f.root.join("ok.txt"),
                        dest: f.root.join(bad),
                        conflict: AgentConflict::Fail,
                    })
                    .is_err(),
                "copy to {bad:?} allowed"
            );
            assert!(
                agent
                    .execute(AgentRequest::Rename {
                        path: f.root.join("ok.txt"),
                        new_name: bad.into(),
                    })
                    .is_err(),
                "rename to {bad:?} allowed"
            );
            assert!(
                agent
                    .execute(AgentRequest::CreateDir {
                        path: f.root.join(bad),
                    })
                    .is_err(),
                "mkdir {bad:?} allowed"
            );
        }
    }

    #[test]
    fn session_quota_expiry_and_audit_retention_caps() {
        let f = fixture("agent-quota");
        fs::write(f.root.join("a.txt"), b"a").unwrap();
        let quota = SessionQuota {
            max_requests: 3,
            max_mutations: 1,
            expires_at_unix: None,
        };
        let mut policy = AgentPolicy::read_write(&f.root).with_quota(quota);
        policy.max_audit_entries = 2;
        let mut agent = Agent::new("a", policy, &f.trash).unwrap();
        assert!(agent.execute(list(&f.root)).is_ok());
        assert!(agent
            .execute(AgentRequest::CreateDir {
                path: f.root.join("d1")
            })
            .is_ok());
        // Second mutation exceeds the mutation cap.
        assert!(matches!(
            agent.execute(AgentRequest::CreateDir {
                path: f.root.join("d2")
            }),
            Err(AgentError::QuotaExceeded { .. })
        ));
        // Fourth request exceeds the request cap (plans count too).
        assert!(matches!(
            agent.plan(&list(&f.root)),
            Err(AgentError::QuotaExceeded { .. })
        ));
        // Audit retention is bounded; seq keeps increasing.
        assert_eq!(agent.audit_log().len(), 2);
        assert_eq!(agent.audit_log().last().unwrap().seq, 4);
        // Expired grant refuses everything.
        let policy = AgentPolicy::read_only(&f.root).with_expiry(1);
        let mut agent = Agent::new("a", policy, &f.trash).unwrap();
        assert!(matches!(
            agent.execute(list(&f.root)),
            Err(AgentError::Expired)
        ));
    }

    #[test]
    fn persistent_audit_seq_continues_and_tamper_refused() {
        let f = fixture("agent-audit-persist");
        fs::write(f.root.join("a.txt"), b"x").unwrap();
        let audit_file = f.outside.join("audit.jsonl");
        let policy = || {
            AgentPolicy::read_write(&f.root)
                .with_trash(true)
                .with_audit_file(&audit_file)
        };
        {
            let mut agent = Agent::new("test-agent", policy(), &f.trash).unwrap();
            agent.execute(list(&f.root)).unwrap();
            // Denied attempts are persisted too.
            let _ = agent.execute(list(&f.outside));
            assert_eq!(agent.audit_log().len(), 2);
            assert!(agent.audit_log().iter().all(|e| e.hash.is_some()));
            assert_eq!(agent.audit_head().unwrap().seq, 2);
            assert!(agent.audit_sink_error().is_none());
        }
        {
            // New session: sequence continues, does not reset.
            let mut agent = Agent::new("test-agent", policy(), &f.trash).unwrap();
            agent.execute(list(&f.root)).unwrap();
            assert_eq!(agent.audit_log()[0].seq, 3);
            assert_eq!(agent.audit_head().unwrap().seq, 3);
        }
        // Truncating the tail is caught by the anchor at open.
        let text = fs::read_to_string(&audit_file).unwrap();
        let first_line = text.lines().next().unwrap().to_string();
        fs::write(&audit_file, format!("{first_line}\n")).unwrap();
        assert!(matches!(
            Agent::new("test-agent", policy(), &f.trash),
            Err(AgentError::Io { .. })
        ));
    }

    #[test]
    fn audit_trail_does_not_leak_search_query_text() {
        let f = fixture("agent-audit-redact");
        fs::write(f.root.join("a.txt"), b"hunter2").unwrap();
        let policy = AgentPolicy::read_only(&f.root).with_content_search(true);
        let mut agent = Agent::new("a", policy, &f.trash).unwrap();
        let req = AgentRequest::Search {
            root: f.root.clone(),
            query: "content:hunter2".into(),
            include_hidden: false,
            limit: None,
        };
        let plan = agent.plan(&req).unwrap();
        assert!(plan.description.contains("hunter2"), "approver sees query");
        agent.execute(req).unwrap();
        for entry in agent.audit_log() {
            assert!(
                !entry.detail.contains("hunter2"),
                "query leaked into audit detail: {}",
                entry.detail
            );
            assert!(!entry.to_json().contains("hunter2"));
        }
    }

    #[test]
    fn persistent_audit_search_query_not_recorded() {
        let f = fixture("agent-audit-privacy");
        fs::write(f.root.join("needle.txt"), b"x").unwrap();
        let audit_file = f.outside.join("audit.jsonl");
        let mut agent = Agent::new(
            "test-agent",
            AgentPolicy::read_only(&f.root).with_audit_file(&audit_file),
            &f.trash,
        )
        .unwrap();
        let request = AgentRequest::Search {
            root: f.root.clone(),
            query: "needle-secret-query".into(),
            include_hidden: false,
            limit: None,
        };
        agent.plan(&request).unwrap();
        agent.execute(request).unwrap();
        drop(agent);
        let persisted = fs::read_to_string(&audit_file).unwrap();
        assert!(
            !persisted.contains("needle-secret-query"),
            "query text leaked into audit log: {persisted}"
        );
        assert!(persisted.contains("query 19 chars"), "{persisted}");
    }

    #[cfg(unix)]
    #[test]
    fn sensitive_symlink_cannot_be_laundered_through_tree_copy() {
        // Regression: preflight checked only that a descendant
        // symlink's target stayed inside the roots. Copying a
        // folder holding `notes.txt -> ../.env` materialized
        // the secret under the benign link name, readable at
        // leisure. Same for a credential-named descendant and
        // for content search through the link.
        use std::os::unix::fs::symlink;
        let f = fixture("agent-sensitive-symlink");
        fs::write(f.root.join(".env"), b"SECRET").unwrap();
        let bundle = f.root.join("bundle");
        fs::create_dir(&bundle).unwrap();
        fs::write(bundle.join("ok.txt"), b"ok").unwrap();
        symlink("../.env", bundle.join("notes.txt")).unwrap();
        let policy = AgentPolicy::read_write(&f.root)
            .with_trash(true)
            .with_content_search(true);
        let mut agent = Agent::new("a", policy, &f.trash).unwrap();

        for req in [
            AgentRequest::Copy {
                src: bundle.clone(),
                dest: f.root.join("clone"),
                conflict: AgentConflict::Fail,
            },
            AgentRequest::Move {
                src: bundle.clone(),
                dest: f.root.join("moved"),
                conflict: AgentConflict::Fail,
            },
        ] {
            assert!(
                matches!(agent.execute(req), Err(AgentError::PermissionDenied { .. })),
                "tree containing a symlink to .env must not copy/move"
            );
        }
        assert!(!f.root.join("clone/notes.txt").exists());
        assert!(bundle.join("notes.txt").exists(), "source tree untouched");

        // The link is invisible in listings and search, and
        // content search cannot probe the secret through it.
        let AgentResponse::Listing { entries, .. } = agent
            .execute(AgentRequest::List {
                path: bundle.clone(),
                include_hidden: true,
                limit: None,
            })
            .unwrap()
        else {
            panic!("listing");
        };
        assert!(
            entries.iter().all(|e| e.name != "notes.txt"),
            "symlink to .env listed: {entries:?}"
        );
        let AgentResponse::SearchResults { entries, .. } = agent
            .execute(AgentRequest::Search {
                root: f.root.clone(),
                query: "content:SECRET".into(),
                include_hidden: true,
                limit: None,
            })
            .unwrap()
        else {
            panic!("search");
        };
        assert!(entries.is_empty(), "content search probed .env via symlink");

        // Trash stays exempt: the bundle (link included) can be
        // trashed and restored; nothing is exposed either way.
        agent
            .execute(AgentRequest::Trash {
                path: bundle.clone(),
            })
            .unwrap();
        agent.execute(AgentRequest::Undo).unwrap();
        assert!(bundle.join("ok.txt").exists());

        // A credential-named descendant blocks copy/move too,
        // even though the destination would keep the name.
        let proj = f.root.join("proj");
        fs::create_dir(&proj).unwrap();
        fs::write(proj.join(".env"), b"SECRET").unwrap();
        fs::write(proj.join("main.txt"), b"m").unwrap();
        assert!(matches!(
            agent.execute(AgentRequest::Copy {
                src: proj.clone(),
                dest: f.root.join("proj-clone"),
                conflict: AgentConflict::Fail,
            }),
            Err(AgentError::PermissionDenied { .. })
        ));
        // Host sensitive-read override lifts all of the above.
        let policy = AgentPolicy::read_write(&f.root).with_sensitive_read(true);
        let mut agent = Agent::new("a", policy, &f.trash).unwrap();
        assert!(agent
            .execute(AgentRequest::Copy {
                src: bundle,
                dest: f.root.join("clone"),
                conflict: AgentConflict::Fail,
            })
            .is_ok());
    }

    #[test]
    fn audit_sidecar_paths_must_also_clear_roots() {
        // A granted root that is the anchor path itself (a
        // directory named `audit.jsonl.head`) collides with the
        // sidecar even though the audit file is outside it.
        let f = fixture("agent-audit-sidecar");
        let audit_file = f.outside.join("audit.jsonl");
        let anchor_dir = f.outside.join("audit.jsonl.head");
        fs::create_dir(&anchor_dir).unwrap();
        assert!(matches!(
            Agent::new(
                "test-agent",
                AgentPolicy::read_write(&anchor_dir).with_audit_file(&audit_file),
                &f.trash,
            ),
            Err(AgentError::InvalidInput { .. })
        ));
        // The shared validator, as hosts outside the core use it.
        assert!(validate_audit_file_outside_roots(
            &f.root.join("audit.jsonl"),
            std::slice::from_ref(&f.root)
        )
        .is_err());
        let clean = f.outside.join("clean.jsonl");
        assert!(validate_audit_file_outside_roots(&clean, std::slice::from_ref(&f.root)).is_ok());
        // Rotation archives are sidecars too: a root that is an
        // archive path beside the log collides with rotation.
        for name in ["audit.jsonl.5.archive", "audit.jsonl.5.archive.1"] {
            let archive_dir = f.outside.join(name);
            fs::create_dir(&archive_dir).unwrap();
            assert!(
                validate_audit_file_outside_roots(&audit_file, std::slice::from_ref(&archive_dir))
                    .is_err(),
                "{name} root must be refused"
            );
        }
        let unrelated = f.outside.join("audit.jsonl.bak");
        fs::create_dir(&unrelated).unwrap();
        assert!(
            validate_audit_file_outside_roots(&audit_file, std::slice::from_ref(&unrelated))
                .is_ok()
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_into_credential_dir_cannot_be_laundered() {
        // The leaf name is benign (`config`); the credential
        // directory component is what makes it sensitive.
        use std::os::unix::fs::symlink;
        let f = fixture("agent-sensitive-dir");
        let ssh = f.root.join(".ssh");
        fs::create_dir(&ssh).unwrap();
        fs::write(ssh.join("config"), b"Host secret").unwrap();
        let bundle = f.root.join("bundle");
        fs::create_dir(&bundle).unwrap();
        symlink("../.ssh/config", bundle.join("notes.txt")).unwrap();
        let policy = AgentPolicy::read_write(&f.root).with_content_search(true);
        let mut agent = Agent::new("a", policy, &f.trash).unwrap();
        assert!(matches!(
            agent.execute(AgentRequest::Copy {
                src: bundle.clone(),
                dest: f.root.join("clone"),
                conflict: AgentConflict::Fail,
            }),
            Err(AgentError::PermissionDenied { .. })
        ));
        assert!(matches!(
            agent.execute(AgentRequest::ReadText {
                path: ssh.join("config"),
                max_bytes: None,
            }),
            Err(AgentError::PermissionDenied { .. })
        ));
        let AgentResponse::SearchResults { entries, .. } = agent
            .execute(AgentRequest::Search {
                root: f.root.clone(),
                query: "content:secret".into(),
                include_hidden: true,
                limit: None,
            })
            .unwrap()
        else {
            panic!("search");
        };
        assert!(entries.is_empty(), "content search probed .ssh/config");
    }

    #[test]
    fn audit_file_inside_root_still_refused() {
        let f = fixture("agent-audit-inside-root");
        let inside = f.root.join("audit.jsonl");
        assert!(matches!(
            Agent::new(
                "test-agent",
                AgentPolicy::read_write(&f.root).with_audit_file(&inside),
                &f.trash,
            ),
            Err(AgentError::InvalidInput { .. })
        ));
    }

    #[test]
    fn hash_and_usage_are_read_only_and_gated() {
        let f = fixture("agent-hash-usage");
        let mut agent = Agent::new("a", AgentPolicy::read_only(&f.root), &f.trash).unwrap();
        let file = f.root.join("a.txt");
        std::fs::write(&file, b"hello").unwrap();
        std::fs::create_dir_all(f.root.join("sub")).unwrap();
        std::fs::write(f.root.join("sub/b.bin"), [0u8; 10]).unwrap();
        std::fs::write(f.root.join(".hidden"), b"h").unwrap();
        std::fs::write(f.root.join(".env"), b"SECRET=1").unwrap();
        match agent.execute(AgentRequest::Hash { path: file }).unwrap() {
            AgentResponse::Hashed {
                sha256_hex, size, ..
            } => {
                assert_eq!(size, 5);
                assert_eq!(
                    sha256_hex,
                    "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
                );
            }
            other => panic!("{other:?}"),
        }
        assert!(agent
            .execute(AgentRequest::Hash {
                path: f.root.join(".env")
            })
            .is_err());
        assert!(agent
            .execute(AgentRequest::Hash {
                path: f.root.clone()
            })
            .is_err());
        match agent
            .execute(AgentRequest::Usage {
                path: f.root.clone(),
                include_hidden: false,
            })
            .unwrap()
        {
            AgentResponse::Usage {
                files,
                dirs,
                bytes,
                skipped,
                truncated,
                ..
            } => {
                assert_eq!((files, dirs, bytes), (2, 1, 15));
                assert_eq!(skipped, 2, "hidden + sensitive skipped");
                assert!(!truncated);
            }
            other => panic!("{other:?}"),
        }
        assert!(agent
            .execute(AgentRequest::Usage {
                path: f.outside.clone(),
                include_hidden: true,
            })
            .is_err());
        assert!(!AgentRequest::Hash {
            path: f.root.clone()
        }
        .is_mutation());
    }

    #[test]
    fn health_is_path_free_and_tracks_state() {
        let f = fixture("agent-health");
        fs::write(f.root.join("a.txt"), b"hi").unwrap();
        let mut agent = rw_agent(&f);
        let health = agent.health();
        assert_eq!(health.read_write_roots, 1);
        assert_eq!(health.read_only_roots, 0);
        assert!(health.allow_trash);
        assert!(!health.allow_sensitive_read);
        assert_eq!(health.undo_depth, 0);
        assert!(!health.audit_persistent);
        assert!(!health.audit_sink_failed);
        agent.execute(list(&f.root)).unwrap();
        agent
            .execute(AgentRequest::Rename {
                path: f.root.join("a.txt"),
                new_name: "b.txt".into(),
            })
            .unwrap();
        let health = agent.health();
        assert_eq!(health.requests_done, 2);
        assert_eq!(health.mutations_done, 1);
        assert_eq!(health.undo_depth, 1);
        assert_eq!(health.redo_depth, 0);
        assert!(agent.peek_redo().is_none());
        agent.execute(AgentRequest::Undo).unwrap();
        assert_eq!(agent.health().redo_depth, 1);
        assert!(agent.peek_redo().is_some());
    }

    #[test]
    fn duplicates_find_is_read_only_plan_preview() {
        let f = fixture("agent-duplicates");
        fs::write(f.root.join("a.txt"), b"same content here").unwrap();
        fs::create_dir(f.root.join("sub")).unwrap();
        fs::write(f.root.join("sub/b.txt"), b"same content here").unwrap();
        fs::write(f.root.join("unique.txt"), b"different content!").unwrap();
        // A credential-named copy must never be disclosed, and
        // must not keep the group alive on its own.
        fs::write(f.root.join(".env"), b"same content here").unwrap();
        let mut agent =
            Agent::new("test-agent", AgentPolicy::read_only(&f.root), &f.trash).unwrap();
        let request = AgentRequest::DuplicatesFind {
            path: f.root.clone(),
            include_hidden: true,
            rule: crate::dup_plan::KeepRule::FirstPath,
        };
        assert!(!request.is_mutation());
        assert_eq!(request.kind(), "duplicates_find");
        let plan = agent.plan(&request).unwrap();
        assert!(!plan.mutates && !plan.requires_confirmation);
        match agent.execute(request).unwrap() {
            AgentResponse::DuplicatesFound {
                groups,
                excluded_copies,
                reclaimable_bytes,
                truncated,
                plan_fingerprint,
                ..
            } => {
                assert_eq!(groups.len(), 1);
                assert_eq!(groups[0].keep, f.root.join("a.txt"));
                assert_eq!(groups[0].remove, vec![f.root.join("sub/b.txt")]);
                assert_eq!(excluded_copies, 1, ".env copy excluded, unnamed");
                assert_eq!(reclaimable_bytes, 17);
                assert!(!truncated);
                assert_eq!(plan_fingerprint.len(), 64);
            }
            other => panic!("{other:?}"),
        }
        // Read-only preview removed nothing.
        assert!(f.root.join("sub/b.txt").exists());
        // Outside the grant is denied; a file is not a folder.
        assert!(agent
            .execute(AgentRequest::DuplicatesFind {
                path: f.outside.clone(),
                include_hidden: false,
                rule: crate::dup_plan::KeepRule::Newest,
            })
            .is_err());
        assert!(agent
            .execute(AgentRequest::DuplicatesFind {
                path: f.root.join("a.txt"),
                include_hidden: false,
                rule: crate::dup_plan::KeepRule::Newest,
            })
            .is_err());
    }

    #[test]
    fn duplicates_detect_plan_is_read_only_metadata_only() {
        let f = fixture("agent-dup-detect");
        fs::write(f.root.join("report.txt"), vec![1u8; 300]).unwrap();
        fs::create_dir(f.root.join("sub")).unwrap();
        fs::write(f.root.join("sub/report (1).txt"), vec![2u8; 300]).unwrap();
        fs::write(f.root.join("unique.bin"), vec![3u8; 999]).unwrap();
        // Credential-named same-size copy: excluded, never named,
        // and cannot keep a group alive.
        fs::write(f.root.join(".env"), vec![4u8; 300]).unwrap();
        #[cfg(unix)]
        {
            // Escaping link excluded entirely; visible link is
            // reported excluded by the planner, never grouped.
            std::os::unix::fs::symlink(f.outside.join("x"), f.root.join("escape-link")).unwrap();
            std::os::unix::fs::symlink(f.root.join("report.txt"), f.root.join("ok-link")).unwrap();
        }
        let mut agent =
            Agent::new("test-agent", AgentPolicy::read_only(&f.root), &f.trash).unwrap();
        let request = AgentRequest::DuplicatesDetectPlan {
            path: f.root.clone(),
            include_hidden: true,
            keeper: crate::dup_detect::KeeperPolicy::ShortestPath,
            limit: None,
        };
        assert!(!request.is_mutation());
        assert_eq!(request.kind(), "duplicates_detect_plan");
        let plan = agent.plan(&request).unwrap();
        assert!(!plan.mutates && !plan.requires_confirmation);
        match agent.execute(request).unwrap() {
            AgentResponse::DuplicatesDetectPlanned {
                plan,
                excluded_copies,
                truncated,
                ..
            } => {
                assert_eq!(plan.groups.len(), 1);
                let group = &plan.groups[0];
                assert_eq!(group.stage, crate::dup_detect::GroupStage::NeedsHash);
                assert!(group.name_match);
                assert_eq!(
                    group.keeper.as_deref(),
                    Some(f.root.join("report.txt").as_path())
                );
                assert_eq!(
                    plan.summary.reclaimable_bytes, 0,
                    "unhashed: nothing confirmed"
                );
                assert_eq!(plan.summary.potential_reclaimable_bytes, 300);
                assert_eq!(plan.summary.delete_candidates, 0);
                assert_eq!(group.escalation.len(), 2);
                assert!(excluded_copies >= 1, ".env excluded, unnamed");
                assert!(!truncated);
                let rendered = format!("{plan:?}");
                assert!(!rendered.contains(".env"), "{rendered}");
                assert!(!rendered.contains("escape-link"), "{rendered}");
            }
            other => panic!("{other:?}"),
        }
        // Read-only: nothing removed, audit names the verb only.
        assert!(f.root.join("sub/report (1).txt").exists());
        assert!(agent.audit_jsonl().contains("duplicates_detect_plan"));
        // Outside the grant denied; a file is not a folder; zero
        // limit rejected.
        assert!(agent
            .execute(AgentRequest::DuplicatesDetectPlan {
                path: f.outside.clone(),
                include_hidden: false,
                keeper: crate::dup_detect::KeeperPolicy::Newest,
                limit: None,
            })
            .is_err());
        assert!(agent
            .execute(AgentRequest::DuplicatesDetectPlan {
                path: f.root.join("report.txt"),
                include_hidden: false,
                keeper: crate::dup_detect::KeeperPolicy::Newest,
                limit: None,
            })
            .is_err());
        assert!(agent
            .execute(AgentRequest::DuplicatesDetectPlan {
                path: f.root.clone(),
                include_hidden: false,
                keeper: crate::dup_detect::KeeperPolicy::Newest,
                limit: Some(0),
            })
            .is_err());
    }

    #[test]
    fn organize_plan_is_read_only_dry_run() {
        let f = fixture("agent-organize");
        fs::write(f.root.join("cat.jpg"), vec![1u8; 10]).unwrap();
        fs::write(f.root.join("report.pdf"), vec![2u8; 20]).unwrap();
        fs::create_dir(f.root.join("Documents")).unwrap();
        fs::write(f.root.join("Documents/report.pdf"), vec![3u8; 20]).unwrap();
        // Credential-named file: excluded, never named in the plan.
        fs::write(f.root.join(".env"), vec![4u8; 5]).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(f.outside.join("x"), f.root.join("escape-link")).unwrap();
            std::os::unix::fs::symlink(f.root.join("cat.jpg"), f.root.join("ok-link")).unwrap();
        }
        let mut agent =
            Agent::new("test-agent", AgentPolicy::read_only(&f.root), &f.trash).unwrap();
        let rules = vec![
            crate::organize_plan::OrganizeRuleSpec::new("images", "Images")
                .with_extensions(&["jpg"]),
            crate::organize_plan::OrganizeRuleSpec::new("docs", "Documents")
                .with_extensions(&["pdf"]),
        ];
        let request = AgentRequest::OrganizePlan {
            path: f.root.clone(),
            include_hidden: true,
            rules: rules.clone(),
            collision: crate::organize_plan::OrganizeCollision::Block,
            limit: None,
        };
        assert!(!request.is_mutation());
        assert_eq!(request.kind(), "organize_plan");
        let plan = agent.plan(&request).unwrap();
        assert!(!plan.mutates && !plan.requires_confirmation);
        match agent.execute(request).unwrap() {
            AgentResponse::OrganizePlanned {
                plan,
                excluded_entries,
                truncated,
                ..
            } => {
                // cat.jpg ready; report.pdf blocked by the existing
                // Documents/report.pdf; the existing copy itself is
                // unchanged; visible link excluded by the planner.
                assert_eq!(plan.summary.ready, 1);
                assert_eq!(plan.summary.blocked, 1);
                assert_eq!(plan.summary.unchanged, 1);
                assert!(excluded_entries >= 1, ".env excluded, unnamed");
                assert!(!truncated);
                assert_eq!(plan.dirs_to_create, [f.root.join("Images")]);
                let rendered = format!("{plan:?}");
                assert!(!rendered.contains(".env"), "{rendered}");
                assert!(!rendered.contains("escape-link"), "{rendered}");
                let token = plan.confirmation_token();
                assert_eq!(
                    plan.confirmed_moves(&token).unwrap(),
                    [(f.root.join("cat.jpg"), f.root.join("Images/cat.jpg"))]
                );
            }
            other => panic!("{other:?}"),
        }
        // Read-only: nothing moved or created, audit names the verb.
        assert!(f.root.join("cat.jpg").exists());
        assert!(!f.root.join("Images").exists());
        assert!(agent.audit_jsonl().contains("organize_plan"));
        // Outside the grant denied; empty rules and zero limit refused.
        assert!(agent
            .execute(AgentRequest::OrganizePlan {
                path: f.outside.clone(),
                include_hidden: false,
                rules: rules.clone(),
                collision: crate::organize_plan::OrganizeCollision::Block,
                limit: None,
            })
            .is_err());
        assert!(agent
            .execute(AgentRequest::OrganizePlan {
                path: f.root.clone(),
                include_hidden: false,
                rules: vec![],
                collision: crate::organize_plan::OrganizeCollision::Block,
                limit: None,
            })
            .is_err());
        assert!(agent
            .execute(AgentRequest::OrganizePlan {
                path: f.root.clone(),
                include_hidden: false,
                rules,
                collision: crate::organize_plan::OrganizeCollision::Block,
                limit: Some(0),
            })
            .is_err());
    }

    #[test]
    fn transfer_plan_is_read_only_dry_run() {
        let f = fixture("agent-transfer");
        let src = f.root.join("src");
        let dst = f.root.join("dst");
        fs::create_dir(&src).unwrap();
        fs::create_dir(&dst).unwrap();
        fs::write(src.join("new.txt"), vec![1u8; 30]).unwrap();
        fs::write(src.join("same.txt"), vec![2u8; 10]).unwrap();
        fs::write(dst.join("same.txt"), vec![2u8; 10]).unwrap();
        crate::dup_plan::set_modified_unix(&src.join("same.txt"), 1_000_000).unwrap();
        crate::dup_plan::set_modified_unix(&dst.join("same.txt"), 1_000_000).unwrap();
        fs::write(src.join("clash.txt"), vec![3u8; 20]).unwrap();
        fs::write(dst.join("clash.txt"), vec![4u8; 5]).unwrap();
        // Credential-named on both sides: excluded, never named,
        // and the destination copy cannot be probed via conflicts.
        fs::write(src.join(".env"), vec![5u8; 7]).unwrap();
        fs::write(dst.join(".env"), vec![6u8; 7]).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(f.outside.join("x"), src.join("escape-link")).unwrap();
        let mut agent =
            Agent::new("test-agent", AgentPolicy::read_only(&f.root), &f.trash).unwrap();
        let request = AgentRequest::TransferPlan {
            path: src.clone(),
            dest: dst.clone(),
            include_hidden: true,
            conflict: crate::transfer_plan::TransferConflict::RenameSuffix,
            verify: crate::transfer_plan::VerifyMode::SampledHash,
            workers: Some(2),
            bandwidth_bps: Some(1_000_000),
            limit: None,
        };
        assert!(!request.is_mutation());
        assert_eq!(request.kind(), "transfer_plan");
        let plan = agent.plan(&request).unwrap();
        assert!(!plan.mutates && !plan.requires_confirmation);
        match agent.execute(request).unwrap() {
            AgentResponse::TransferPlanned {
                plan,
                excluded_entries,
                truncated,
                ..
            } => {
                assert_eq!(plan.summary.copy, 1, "{plan:?}");
                assert_eq!(plan.summary.rename_to, 1);
                assert_eq!(plan.summary.skip_identical, 1);
                assert_eq!(plan.summary.bytes_to_write, 50);
                assert!(plan.summary.eta_millis.is_some());
                assert!(excluded_entries >= 2, ".env both sides excluded");
                assert!(!truncated);
                let rendered = format!("{plan:?}");
                assert!(!rendered.contains(".env"), "{rendered}");
                assert!(!rendered.contains("escape-link"), "{rendered}");
                let token = plan.confirmation_token();
                let confirmed = plan.confirmed_entries(&token).unwrap();
                assert_eq!(confirmed.len(), 2);
                assert!(confirmed
                    .iter()
                    .any(|e| e.dest == dst.join("clash (1).txt")));
            }
            other => panic!("{other:?}"),
        }
        // Read-only: nothing copied, audit names the verb.
        assert!(!dst.join("new.txt").exists());
        assert!(agent.audit_jsonl().contains("transfer_plan"));
        // Containment, outside-grant, and bad bounds refused.
        let base = |path: PathBuf, dest: PathBuf| AgentRequest::TransferPlan {
            path,
            dest,
            include_hidden: false,
            conflict: crate::transfer_plan::TransferConflict::Block,
            verify: crate::transfer_plan::VerifyMode::None,
            workers: None,
            bandwidth_bps: None,
            limit: None,
        };
        assert!(agent.execute(base(src.clone(), src.clone())).is_err());
        assert!(agent.execute(base(f.root.clone(), dst.clone())).is_err());
        assert!(agent.execute(base(src.clone(), f.outside.clone())).is_err());
        let mut bad = base(src.clone(), dst.clone());
        if let AgentRequest::TransferPlan { workers, .. } = &mut bad {
            *workers = Some(0);
        }
        assert!(agent.execute(bad).is_err());
        let mut bad = base(src.clone(), dst.clone());
        if let AgentRequest::TransferPlan { bandwidth_bps, .. } = &mut bad {
            *bandwidth_bps = Some(0);
        }
        assert!(agent.execute(bad).is_err());
        let mut bad = base(src, dst);
        if let AgentRequest::TransferPlan { limit, .. } = &mut bad {
            *limit = Some(0);
        }
        assert!(agent.execute(bad).is_err());
    }

    #[test]
    fn storage_analyze_is_read_only_and_policy_filtered() {
        let f = fixture("agent-storage");
        fs::create_dir(f.root.join("photos")).unwrap();
        fs::write(f.root.join("photos/a.png"), vec![1u8; 400]).unwrap();
        fs::write(f.root.join("notes.txt"), vec![2u8; 100]).unwrap();
        // Credential-named, hidden, and denied-subtree bytes must
        // never enter the numbers or the lists.
        fs::write(f.root.join(".env"), vec![3u8; 10_000]).unwrap();
        fs::write(f.root.join(".hidden.bin"), vec![4u8; 5_000]).unwrap();
        fs::create_dir(f.root.join("vault")).unwrap();
        fs::write(f.root.join("vault/big.bin"), vec![5u8; 20_000]).unwrap();
        // An old visible file is stale under the default horizon.
        let old = f.root.join("old.bin");
        fs::write(&old, vec![6u8; 50]).unwrap();
        crate::dup_plan::set_modified_unix(&old, 1_000_000).unwrap();
        #[cfg(unix)]
        {
            // A benign-named link escaping the grant is excluded
            // entirely; a link to a visible file counts as a link.
            std::os::unix::fs::symlink(f.outside.join("x"), f.root.join("escape-link")).unwrap();
            std::os::unix::fs::symlink(f.root.join("notes.txt"), f.root.join("ok-link")).unwrap();
        }
        let policy = AgentPolicy::read_only(&f.root).grant(f.root.join("vault"), Access::Deny);
        let mut agent = Agent::new("test-agent", policy, &f.trash).unwrap();
        let request = AgentRequest::StorageAnalyze {
            path: f.root.clone(),
            include_hidden: false,
            stale_days: None,
            limit: None,
        };
        assert!(!request.is_mutation());
        assert_eq!(request.kind(), "storage_analyze");
        let plan = agent.plan(&request).unwrap();
        assert!(!plan.mutates && !plan.requires_confirmation);
        match agent.execute(request).unwrap() {
            AgentResponse::StorageAnalyzed {
                files,
                unique_bytes,
                skipped,
                truncated,
                folders,
                categories,
                largest,
                stale,
                stale_count,
                ..
            } => {
                assert_eq!(files, 3, "only visible files counted");
                assert_eq!(unique_bytes, 550);
                assert!(skipped >= 3, "excluded counted, unnamed: {skipped}");
                assert!(!truncated);
                assert!(folders.iter().all(|d| !d.path.ends_with("vault")));
                assert_eq!(folders[0].total_unique_bytes, 550);
                assert!(categories
                    .iter()
                    .any(|(label, n, bytes)| label == "Images" && *n == 1 && *bytes == 400));
                assert_eq!(largest[0].size, 400);
                assert!(largest.iter().all(|file| file.size <= 400));
                assert_eq!(stale_count, 1);
                assert_eq!(stale.len(), 1);
                assert!(stale[0].path.ends_with("old.bin"));
            }
            other => panic!("{other:?}"),
        }
        // Audit detail is counts-only: no excluded names anywhere.
        let audit = agent.audit_jsonl();
        assert!(audit.contains("storage_analyze"), "{audit}");
        assert!(!audit.contains(".env"), "{audit}");
        assert!(!audit.contains("vault"), "{audit}");
        // Hidden included still excludes credential names.
        match agent
            .execute(AgentRequest::StorageAnalyze {
                path: f.root.clone(),
                include_hidden: true,
                stale_days: Some(0),
                limit: Some(1),
            })
            .unwrap()
        {
            AgentResponse::StorageAnalyzed {
                files,
                unique_bytes,
                largest,
                truncated,
                ..
            } => {
                assert_eq!(files, 4);
                assert_eq!(unique_bytes, 5_550);
                assert_eq!(largest.len(), 1);
                assert!(truncated, "limit caps the folder list");
            }
            other => panic!("{other:?}"),
        }
        // Outside the grant, a file root, and bad knobs are denied.
        for bad in [
            AgentRequest::StorageAnalyze {
                path: f.outside.clone(),
                include_hidden: false,
                stale_days: None,
                limit: None,
            },
            AgentRequest::StorageAnalyze {
                path: f.root.join("notes.txt"),
                include_hidden: false,
                stale_days: None,
                limit: None,
            },
            AgentRequest::StorageAnalyze {
                path: f.root.clone(),
                include_hidden: false,
                stale_days: Some(99_999),
                limit: None,
            },
            AgentRequest::StorageAnalyze {
                path: f.root.clone(),
                include_hidden: false,
                stale_days: None,
                limit: Some(0),
            },
        ] {
            assert!(agent.execute(bad).is_err());
        }
        // Read-only analysis wrote nothing.
        assert!(f.root.join("vault/big.bin").exists());
    }

    #[test]
    fn chief0511_folder_customization_is_read_only() {
        let f = fixture("agent-folder-custom");
        fs::write(
            f.root.join("desktop.ini"),
            "[.ShellClassInfo]\nLocalizedResourceName=Family\nIconResource=icons\\family.ico,0\n",
        )
        .unwrap();
        let policy = AgentPolicy::read_only(&f.root);
        let mut agent = Agent::new("test-agent", policy, &f.trash).unwrap();
        let request = AgentRequest::FolderCustomization {
            path: f.root.clone(),
        };
        assert!(!request.is_mutation());
        assert_eq!(request.kind(), "folder_customization");
        match agent.execute(request).unwrap() {
            AgentResponse::FolderCustomization { customization, .. } => {
                assert_eq!(
                    customization.display_name.as_ref().unwrap().plain(),
                    Some("Family")
                );
                assert_eq!(
                    customization.icon.as_ref().unwrap().kind,
                    crate::folder_custom::IconKind::RelativeFile
                );
            }
            other => panic!("{other:?}"),
        }
        // Outside the grant and non-directories are refused.
        assert!(agent
            .execute(AgentRequest::FolderCustomization {
                path: f.outside.clone(),
            })
            .is_err());
        fs::write(f.root.join("plain.txt"), b"x").unwrap();
        assert!(agent
            .execute(AgentRequest::FolderCustomization {
                path: f.root.join("plain.txt"),
            })
            .is_err());
    }

    #[test]
    fn cleanup_plan_is_read_only_and_policy_filtered() {
        use crate::cleanup::CleanupCategory;
        let f = fixture("agent-cleanup");
        fs::write(f.root.join("a.tmp"), vec![1u8; 100]).unwrap();
        fs::create_dir(f.root.join("Downloads")).unwrap();
        fs::write(f.root.join("Downloads/setup.msi"), vec![2u8; 200]).unwrap();
        fs::create_dir(f.root.join("hollow")).unwrap();
        // Credential-named, denied-subtree, and escaping-link
        // candidates must never be named or counted in totals.
        fs::write(f.root.join(".env.tmp"), vec![3u8; 10_000]).unwrap();
        fs::create_dir(f.root.join("vault")).unwrap();
        fs::write(f.root.join("vault/inner.tmp"), vec![4u8; 20_000]).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(f.outside.join("gone"), f.root.join("escape-link")).unwrap();
            std::os::unix::fs::symlink(f.root.join("gone-inside"), f.root.join("broken-link"))
                .unwrap();
        }
        let policy = AgentPolicy::read_only(&f.root).grant(f.root.join("vault"), Access::Deny);
        let mut agent = Agent::new("test-agent", policy, &f.trash).unwrap();
        let request = AgentRequest::CleanupPlan {
            path: f.root.clone(),
            include_hidden: true,
            categories: Vec::new(),
            limit: None,
        };
        assert!(!request.is_mutation());
        assert_eq!(request.kind(), "cleanup_plan");
        let plan = agent.plan(&request).unwrap();
        assert!(!plan.mutates && !plan.requires_confirmation);
        match agent.execute(request).unwrap() {
            AgentResponse::CleanupPlanned {
                candidates,
                totals,
                reclaimable_bytes,
                preselected_bytes,
                excluded_entries,
                truncated,
                plan_fingerprint,
                ..
            } => {
                let names: Vec<String> = candidates
                    .iter()
                    .map(|c| c.path.to_string_lossy().into_owned())
                    .collect();
                assert!(names.iter().any(|n| n.ends_with("a.tmp")), "{names:?}");
                assert!(names.iter().any(|n| n.ends_with("setup.msi")), "{names:?}");
                assert!(names.iter().any(|n| n.ends_with("hollow")), "{names:?}");
                #[cfg(unix)]
                assert!(
                    names.iter().any(|n| n.ends_with("broken-link")),
                    "{names:?}"
                );
                assert!(
                    names.iter().all(|n| !n.contains("vault")
                        && !n.contains(".env")
                        && !n.contains("escape-link")),
                    "{names:?}"
                );
                let total = |cat: CleanupCategory| {
                    totals.iter().find(|t| t.category == cat).copied().unwrap()
                };
                assert_eq!(total(CleanupCategory::Temporary).items, 1);
                assert_eq!(total(CleanupCategory::Installers).items, 1);
                // Installers never preselect.
                assert_eq!(preselected_bytes, reclaimable_bytes - 200);
                assert!(excluded_entries >= 2, "{excluded_entries}");
                assert!(!truncated);
                assert_eq!(plan_fingerprint.len(), 64);
            }
            other => panic!("{other:?}"),
        }
        // Category restriction narrows candidates and totals.
        match agent
            .execute(AgentRequest::CleanupPlan {
                path: f.root.clone(),
                include_hidden: true,
                categories: vec![CleanupCategory::Temporary],
                limit: Some(1),
            })
            .unwrap()
        {
            AgentResponse::CleanupPlanned {
                candidates,
                totals,
                reclaimable_bytes,
                ..
            } => {
                assert_eq!(totals.len(), 1);
                assert_eq!(candidates.len(), 1);
                assert_eq!(reclaimable_bytes, 100);
            }
            other => panic!("{other:?}"),
        }
        // Audit detail carries no excluded names.
        let audit = agent.audit_jsonl();
        assert!(audit.contains("cleanup_plan"), "{audit}");
        assert!(!audit.contains(".env"), "{audit}");
        assert!(!audit.contains("vault"), "{audit}");
        // Bad roots/knobs are refused; nothing was trashed.
        for bad in [
            AgentRequest::CleanupPlan {
                path: f.outside.clone(),
                include_hidden: false,
                categories: Vec::new(),
                limit: None,
            },
            AgentRequest::CleanupPlan {
                path: f.root.join("a.tmp"),
                include_hidden: false,
                categories: Vec::new(),
                limit: None,
            },
            AgentRequest::CleanupPlan {
                path: f.root.clone(),
                include_hidden: false,
                categories: Vec::new(),
                limit: Some(0),
            },
        ] {
            assert!(agent.execute(bad).is_err());
        }
        assert!(f.root.join("a.tmp").exists());
        assert!(f.root.join("vault/inner.tmp").exists());
    }

    #[test]
    fn checksum_create_verify_roundtrip_and_undo_redo() {
        let f = fixture("agent-checksum");
        fs::write(f.root.join("a.txt"), b"alpha").unwrap();
        fs::create_dir(f.root.join("sub")).unwrap();
        fs::write(f.root.join("sub/b.txt"), b"beta").unwrap();
        fs::write(f.root.join(".hidden"), b"h").unwrap();
        let mut agent = rw_agent(&f);
        assert!(AgentRequest::ChecksumCreate {
            path: f.root.clone(),
            include_hidden: false,
            algorithm: crate::checksum::ChecksumAlg::Sha256,
        }
        .is_mutation());
        assert!(!AgentRequest::ChecksumVerify {
            path: f.root.clone()
        }
        .is_mutation());
        // Plan names the manifest and requires confirmation.
        let plan = agent
            .plan(&AgentRequest::ChecksumCreate {
                path: f.root.clone(),
                include_hidden: false,
                algorithm: crate::checksum::ChecksumAlg::Sha256,
            })
            .unwrap();
        assert!(plan.mutates && plan.requires_confirmation);
        assert!(
            plan.description.contains("SHA256SUMS"),
            "{}",
            plan.description
        );
        match agent
            .execute(AgentRequest::ChecksumCreate {
                path: f.root.clone(),
                include_hidden: false,
                algorithm: crate::checksum::ChecksumAlg::Sha256,
            })
            .unwrap()
        {
            AgentResponse::ChecksumCreated {
                manifest,
                entries,
                skipped,
                ..
            } => {
                assert_eq!(manifest, f.root.join("SHA256SUMS"));
                assert_eq!(entries, 2);
                assert_eq!(skipped, 1); // .hidden
            }
            other => panic!("expected ChecksumCreated, got {other:?}"),
        }
        let text = fs::read_to_string(f.root.join("SHA256SUMS")).unwrap();
        assert!(
            text.contains("*a.txt") && text.contains("*sub/b.txt"),
            "{text}"
        );
        assert!(!text.contains(".hidden"), "{text}");
        // Never overwrites: second create conflicts.
        assert!(matches!(
            agent.execute(AgentRequest::ChecksumCreate {
                path: f.root.clone(),
                include_hidden: false,
                algorithm: crate::checksum::ChecksumAlg::Sha256,
            }),
            Err(AgentError::Conflict { .. })
        ));
        // Verify by folder and by manifest path both clean.
        for path in [f.root.clone(), f.root.join("SHA256SUMS")] {
            match agent
                .execute(AgentRequest::ChecksumVerify { path })
                .unwrap()
            {
                AgentResponse::ChecksumVerified {
                    ok, failed, clean, ..
                } => {
                    assert_eq!((ok, failed, clean), (2, 0, true));
                }
                other => panic!("expected ChecksumVerified, got {other:?}"),
            }
        }
        // Corruption is a failed verify, not an error.
        fs::write(f.root.join("a.txt"), b"tampered").unwrap();
        match agent
            .execute(AgentRequest::ChecksumVerify {
                path: f.root.clone(),
            })
            .unwrap()
        {
            AgentResponse::ChecksumVerified {
                ok,
                failed,
                clean,
                failures,
                ..
            } => {
                assert_eq!((ok, failed, clean), (1, 1, false));
                assert!(failures[0].starts_with("a.txt:"), "{failures:?}");
            }
            other => panic!("expected ChecksumVerified, got {other:?}"),
        }
        fs::write(f.root.join("a.txt"), b"alpha").unwrap();
        // Undo trashes the manifest; redo rebuilds it.
        agent.execute(AgentRequest::Undo).unwrap();
        assert!(!f.root.join("SHA256SUMS").exists());
        agent.execute(AgentRequest::Redo).unwrap();
        assert!(f.root.join("SHA256SUMS").exists());
    }

    #[test]
    fn chief1111_checksum_create_algorithm_choice() {
        use crate::checksum::ChecksumAlg;
        let f = fixture("agent-checksum-alg");
        fs::write(f.root.join("a.txt"), b"alpha").unwrap();
        let mut agent = rw_agent(&f);
        // BLAKE2s-256: plan names B2SSUMS, create writes it,
        // folder verify discovers and verifies it (64-hex lines
        // read as BLAKE2s by manifest name, not SHA-256).
        let plan = agent
            .plan(&AgentRequest::ChecksumCreate {
                path: f.root.clone(),
                include_hidden: false,
                algorithm: ChecksumAlg::Blake2s256,
            })
            .unwrap();
        assert!(plan.description.contains("B2SSUMS"), "{}", plan.description);
        assert!(
            plan.description.contains("BLAKE2s-256"),
            "{}",
            plan.description
        );
        match agent
            .execute(AgentRequest::ChecksumCreate {
                path: f.root.clone(),
                include_hidden: false,
                algorithm: ChecksumAlg::Blake2s256,
            })
            .unwrap()
        {
            AgentResponse::ChecksumCreated {
                manifest,
                algorithm,
                entries,
                ..
            } => {
                assert_eq!(manifest, f.root.join("B2SSUMS"));
                assert_eq!(algorithm, ChecksumAlg::Blake2s256);
                assert_eq!(entries, 1);
            }
            other => panic!("expected ChecksumCreated, got {other:?}"),
        }
        match agent
            .execute(AgentRequest::ChecksumVerify {
                path: f.root.clone(),
            })
            .unwrap()
        {
            AgentResponse::ChecksumVerified {
                manifest,
                ok,
                clean,
                weak_ok,
                ..
            } => {
                assert_eq!(manifest, f.root.join("B2SSUMS"));
                assert_eq!((ok, clean, weak_ok), (1, true, 0));
            }
            other => panic!("expected ChecksumVerified, got {other:?}"),
        }
        // Undo trashes B2SSUMS; redo rebuilds the same algorithm
        // under the same name (not a SHA256SUMS).
        agent.execute(AgentRequest::Undo).unwrap();
        assert!(!f.root.join("B2SSUMS").exists());
        agent.execute(AgentRequest::Redo).unwrap();
        assert!(f.root.join("B2SSUMS").exists());
        assert!(!f.root.join("SHA256SUMS").exists());
        // A different algorithm's manifest does not conflict
        // with the existing B2SSUMS; the same one does.
        let plan = agent
            .plan(&AgentRequest::ChecksumCreate {
                path: f.root.clone(),
                include_hidden: false,
                algorithm: ChecksumAlg::Md5,
            })
            .unwrap();
        assert!(plan.description.contains("MD5SUMS"), "{}", plan.description);
        assert!(
            plan.description.contains("weak"),
            "weak create must be labelled: {}",
            plan.description
        );
        match agent
            .execute(AgentRequest::ChecksumCreate {
                path: f.root.clone(),
                include_hidden: false,
                algorithm: ChecksumAlg::Md5,
            })
            .unwrap()
        {
            AgentResponse::ChecksumCreated {
                manifest,
                algorithm,
                ..
            } => {
                assert_eq!(manifest, f.root.join("MD5SUMS"));
                assert_eq!(algorithm, ChecksumAlg::Md5);
                assert!(algorithm.is_weak());
            }
            other => panic!("expected ChecksumCreated, got {other:?}"),
        }
        assert!(matches!(
            agent.execute(AgentRequest::ChecksumCreate {
                path: f.root.clone(),
                include_hidden: false,
                algorithm: ChecksumAlg::Md5,
            }),
            Err(AgentError::Conflict { .. })
        ));
    }

    #[test]
    fn checksum_verify_legacy_manifest_reports_weak_ok() {
        let f = fixture("agent-checksum-legacy");
        fs::write(f.root.join("a.txt"), b"abc").unwrap();
        // MD5SUMS in the folder: folder verify finds it (no
        // SHA256SUMS present) and reports the clean as weak.
        fs::write(
            f.root.join("MD5SUMS"),
            "900150983cd24fb0d6963f7d28e17f72 *a.txt\n",
        )
        .unwrap();
        let mut agent = rw_agent(&f);
        match agent
            .execute(AgentRequest::ChecksumVerify {
                path: f.root.clone(),
            })
            .unwrap()
        {
            AgentResponse::ChecksumVerified {
                ok,
                failed,
                clean,
                weak_ok,
                ..
            } => assert_eq!((ok, failed, clean, weak_ok), (1, 0, true, 1)),
            other => panic!("expected ChecksumVerified, got {other:?}"),
        }
        // Bare-digest sidecar by manifest path.
        fs::write(
            f.root.join("a.txt.md5"),
            "900150983cd24fb0d6963f7d28e17f72\n",
        )
        .unwrap();
        match agent
            .execute(AgentRequest::ChecksumVerify {
                path: f.root.join("a.txt.md5"),
            })
            .unwrap()
        {
            AgentResponse::ChecksumVerified {
                ok, clean, weak_ok, ..
            } => assert_eq!((ok, clean, weak_ok), (1, true, 1)),
            other => panic!("expected ChecksumVerified, got {other:?}"),
        }
    }

    #[test]
    fn checksum_policy_gates() {
        let f = fixture("agent-checksum-policy");
        fs::write(f.root.join("a.txt"), b"alpha").unwrap();
        fs::write(f.root.join(".env"), b"SECRET=1").unwrap();
        // Read-only root: create denied, verify allowed once a
        // manifest exists (written here directly).
        let mut ro = Agent::new("reader", AgentPolicy::read_only(&f.root), &f.trash).unwrap();
        assert!(matches!(
            ro.execute(AgentRequest::ChecksumCreate {
                path: f.root.clone(),
                include_hidden: true,
                algorithm: crate::checksum::ChecksumAlg::Sha256,
            }),
            Err(AgentError::PermissionDenied { .. })
        ));
        assert!(matches!(
            ro.execute(AgentRequest::ChecksumVerify {
                path: f.root.clone()
            }),
            Err(AgentError::NotFound { .. })
        ));
        // include_hidden must not hash credential-named files
        // into the manifest or disclose them as skipped names.
        let mut agent = rw_agent(&f);
        match agent
            .execute(AgentRequest::ChecksumCreate {
                path: f.root.clone(),
                include_hidden: true,
                algorithm: crate::checksum::ChecksumAlg::Sha256,
            })
            .unwrap()
        {
            AgentResponse::ChecksumCreated {
                entries,
                skipped_by_tag,
                ..
            } => {
                assert_eq!(entries, 1);
                assert!(
                    skipped_by_tag.contains(&("sensitive".to_string(), 1)),
                    "{skipped_by_tag:?}"
                );
            }
            other => panic!("expected ChecksumCreated, got {other:?}"),
        }
        let text = fs::read_to_string(f.root.join("SHA256SUMS")).unwrap();
        assert!(!text.contains(".env"), "{text}");
        // A planted manifest naming .env: verify counts it as
        // a denied failure and never hashes/discloses it.
        fs::write(
            f.root.join("planted.sha256"),
            format!(
                "{} *.env\n{} *a.txt\nnot a manifest line\n",
                "0".repeat(64),
                crate::sha256::sha256_hex(b"alpha")
            ),
        )
        .unwrap();
        match agent
            .execute(AgentRequest::ChecksumVerify {
                path: f.root.join("planted.sha256"),
            })
            .unwrap()
        {
            AgentResponse::ChecksumVerified {
                ok,
                failed,
                parse_errors,
                clean,
                failures,
                ..
            } => {
                assert_eq!(ok, 1);
                assert_eq!(failed, 2); // denied .env + malformed line
                assert_eq!(parse_errors, 1);
                assert!(!clean);
                assert!(
                    failures.iter().all(|line| !line.contains(".env")),
                    "{failures:?}"
                );
            }
            other => panic!("expected ChecksumVerified, got {other:?}"),
        }
        // Outside-root folder is denied for both verbs.
        assert!(matches!(
            agent.execute(AgentRequest::ChecksumCreate {
                path: f.outside.clone(),
                include_hidden: false,
                algorithm: crate::checksum::ChecksumAlg::Sha256,
            }),
            Err(AgentError::OutsideRoot { .. })
        ));
        assert!(matches!(
            agent.execute(AgentRequest::ChecksumVerify {
                path: f.outside.clone()
            }),
            Err(AgentError::OutsideRoot { .. })
        ));
    }

    #[test]
    fn index_status_and_saved_searches_are_read_only_counts() {
        let f = fixture("agent-index-status");
        fs::write(f.root.join("report.pdf"), b"%PDF").unwrap();
        let (index, _) = crate::index::FileIndex::build(std::slice::from_ref(&f.root));
        let index_file = f.root.join("index.bin");
        index.save(&index_file).unwrap();
        let mut store = crate::library::LibraryStore::new();
        store.upsert_collection(crate::library::Collection::new(
            "Reports",
            "ext:pdf",
            vec![f.root.clone()],
        ));
        let library_file = f.root.join("library.toml");
        store.save(&library_file).unwrap();
        let mut agent = Agent::new("a", AgentPolicy::read_only(&f.root), &f.trash).unwrap();
        match agent
            .execute(AgentRequest::IndexStatus { path: index_file })
            .unwrap()
        {
            AgentResponse::IndexStatus {
                file_bytes, status, ..
            } => {
                assert!(file_bytes > 0);
                assert_eq!(status.root_count(), 1);
                assert!(status.roots.is_empty(), "root paths never disclosed");
                assert!(status.entries >= 2);
            }
            other => panic!("unexpected {other:?}"),
        }
        match agent
            .execute(AgentRequest::SavedSearches { path: library_file })
            .unwrap()
        {
            AgentResponse::SavedSearches { collections, .. } => {
                assert_eq!(collections.len(), 1);
                assert_eq!(collections[0].name, "Reports");
                assert_eq!(collections[0].query, "ext:pdf");
                assert_eq!(collections[0].root_count, 1);
            }
            other => panic!("unexpected {other:?}"),
        }
        // Outside the grant refuses; a non-index file refuses.
        assert!(agent
            .execute(AgentRequest::IndexStatus {
                path: f.outside.join("index.bin"),
            })
            .is_err());
        assert!(matches!(
            agent.execute(AgentRequest::IndexStatus {
                path: f.root.join("report.pdf"),
            }),
            Err(AgentError::InvalidInput { .. })
        ));
        assert!(!AgentRequest::IndexStatus {
            path: PathBuf::from("x"),
        }
        .is_mutation());
    }

    #[test]
    fn compare_sync_plan_name_audit_are_read_only_and_exclude_sensitive() {
        let f = fixture("agent-compare");
        let left = f.root.join("left");
        let right = f.root.join("right");
        fs::create_dir_all(&left).unwrap();
        fs::create_dir_all(&right).unwrap();
        fs::write(left.join("same.txt"), b"same").unwrap();
        fs::write(right.join("same.txt"), b"same").unwrap();
        fs::write(left.join("new.txt"), b"new").unwrap();
        fs::write(right.join("extra.txt"), b"extra").unwrap();
        fs::write(left.join(".env"), b"SECRET=<redacted>").unwrap();
        fs::write(left.join("CON.txt"), b"x").unwrap();
        let mut agent = Agent::new("a", AgentPolicy::read_only(&f.root), &f.trash).unwrap();
        for request in [
            AgentRequest::CompareFolders {
                left: left.clone(),
                right: right.clone(),
                hash: crate::folder_compare::FolderHashMode::WhenSizeMatches,
                include_hidden: true,
                limit: None,
            },
            AgentRequest::SyncPlan {
                left: left.clone(),
                right: right.clone(),
                mode: crate::folder_compare::FolderSyncMode::MirrorLeftToRight,
                hash: crate::folder_compare::FolderHashMode::Never,
                include_hidden: true,
                limit: None,
            },
            AgentRequest::NameAudit {
                path: left.clone(),
                limit: None,
            },
        ] {
            assert!(!request.is_mutation(), "{}", request.kind());
            let plan = agent.plan(&request).unwrap();
            assert!(!plan.mutates && !plan.requires_confirmation);
        }
        match agent
            .execute(AgentRequest::CompareFolders {
                left: left.clone(),
                right: right.clone(),
                hash: crate::folder_compare::FolderHashMode::WhenSizeMatches,
                include_hidden: true,
                limit: None,
            })
            .unwrap()
        {
            AgentResponse::CompareFolders {
                entries,
                excluded_entries,
                ..
            } => {
                assert_eq!(excluded_entries, 1, ".env counted, never named");
                assert!(entries.iter().all(|e| !e.rel.contains(".env")));
                assert!(entries.iter().any(|e| e.rel == "new.txt"));
            }
            other => panic!("unexpected {other:?}"),
        }
        match agent
            .execute(AgentRequest::SyncPlan {
                left: left.clone(),
                right: right.clone(),
                mode: crate::folder_compare::FolderSyncMode::MirrorLeftToRight,
                hash: crate::folder_compare::FolderHashMode::Never,
                include_hidden: true,
                limit: None,
            })
            .unwrap()
        {
            AgentResponse::SyncPlan {
                summary,
                actions,
                excluded_entries,
                ..
            } => {
                assert_eq!(excluded_entries, 1);
                assert_eq!(summary.deletes, 1, "extra.txt only; .env not probed");
                assert!(actions.iter().all(|a| !a.rel.contains(".env")));
            }
            other => panic!("unexpected {other:?}"),
        }
        // Dry plan changed nothing.
        assert!(right.join("extra.txt").exists());
        assert!(!right.join("new.txt").exists());
        match agent
            .execute(AgentRequest::NameAudit {
                path: left.clone(),
                limit: None,
            })
            .unwrap()
        {
            AgentResponse::NameAudit {
                issues,
                excluded_entries,
                counts_by_tag,
                ..
            } => {
                assert_eq!(excluded_entries, 1, ".env issue excluded, never named");
                assert!(issues.iter().all(|i| i.name != ".env"));
                assert!(issues.iter().any(|i| i.name == "CON.txt"
                    && i.kind.tag() == "reserved-device"
                    && i.suggestion.is_some()));
                assert!(counts_by_tag
                    .iter()
                    .any(|(tag, count)| *tag == "reserved-device" && *count == 1));
            }
            other => panic!("unexpected {other:?}"),
        }
        // Nested roots refuse.
        assert!(agent
            .execute(AgentRequest::CompareFolders {
                left: f.root.clone(),
                right: left.clone(),
                hash: crate::folder_compare::FolderHashMode::Never,
                include_hidden: true,
                limit: None,
            })
            .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn link_scan_is_read_only_and_excludes_sensitive() {
        let f = fixture("agent-link-scan");
        fs::write(f.root.join("real.txt"), b"x").unwrap();
        std::os::unix::fs::symlink(f.root.join("real.txt"), f.root.join("good.txt")).unwrap();
        std::os::unix::fs::symlink(f.root.join("missing.txt"), f.root.join("broken.txt")).unwrap();
        std::os::unix::fs::symlink(f.root.join("loop-b"), f.root.join("loop-a")).unwrap();
        std::os::unix::fs::symlink(f.root.join("loop-a"), f.root.join("loop-b")).unwrap();
        // Benign name, credential-named target: must be excluded.
        std::os::unix::fs::symlink(f.root.join(".env"), f.root.join("innocent.txt")).unwrap();
        let mut agent = Agent::new("a", AgentPolicy::read_only(&f.root), &f.trash).unwrap();
        let request = AgentRequest::LinkScan {
            path: f.root.clone(),
            limit: None,
        };
        assert!(!request.is_mutation());
        let plan = agent.plan(&request).unwrap();
        assert!(!plan.mutates && !plan.requires_confirmation);
        match agent.execute(request).unwrap() {
            AgentResponse::LinkScan {
                ok_links,
                problems,
                total_problems,
                excluded_entries,
                ..
            } => {
                assert_eq!(ok_links, 1);
                assert_eq!(excluded_entries, 1, ".env target counted, never named");
                assert_eq!(total_problems, 3, "broken + two looping");
                assert!(problems.iter().all(|info| {
                    !info.path.to_string_lossy().contains(".env")
                        && info
                            .final_target
                            .as_ref()
                            .is_none_or(|t| !t.to_string_lossy().contains(".env"))
                }));
                assert!(problems
                    .iter()
                    .any(|info| info.path.ends_with("broken.txt")));
            }
            other => panic!("unexpected {other:?}"),
        }
        // Nothing was repointed or removed.
        assert!(f.root.join("broken.txt").symlink_metadata().is_ok());
    }

    #[test]
    fn journal_status_is_read_only_and_excludes_sensitive() {
        let f = fixture("agent-journal-status");
        let journal_file = f.root.join("operation-journal.txt");
        let mut journal = crate::opjournal::Journal::new();
        journal
            .record_committed_renames(
                "Rename /secret/label/path.txt",
                &[(f.root.join("a.txt"), f.root.join("b.txt"))],
                10,
            )
            .unwrap();
        journal
            .record_committed_renames(
                "sensitive",
                &[(f.root.join(".env"), f.root.join("env.bak"))],
                11,
            )
            .unwrap();
        let pending = journal
            .begin(
                "interrupted",
                vec![crate::opjournal::JournalStep::new(
                    crate::opjournal::JournalStepKind::Move {
                        from: f.root.join("c.txt"),
                        to: f.root.join("d.txt"),
                    },
                )],
                12,
            )
            .unwrap();
        journal
            .transition(pending, crate::opjournal::TransactionState::InProgress)
            .unwrap();
        crate::opjournal::JournalStore::new(journal_file.clone())
            .save(&journal)
            .unwrap();
        let before = fs::read(&journal_file).unwrap();
        let mut agent = Agent::new("a", AgentPolicy::read_only(&f.root), &f.trash).unwrap();
        let request = AgentRequest::JournalStatus {
            path: journal_file.clone(),
            limit: Some(1),
        };
        assert!(!request.is_mutation());
        let plan = agent.plan(&request).unwrap();
        assert!(!plan.mutates && !plan.requires_confirmation);
        match agent.execute(request).unwrap() {
            AgentResponse::JournalStatus {
                dropped_lines,
                summary,
                recent,
                excluded_transactions,
                truncated,
                ..
            } => {
                assert_eq!(dropped_lines, 0);
                assert_eq!(summary.transactions, 3);
                assert_eq!(summary.committed, 2);
                assert_eq!(summary.needs_recovery, 1);
                assert_eq!(excluded_transactions, 1, ".env txn counted, never listed");
                assert_eq!(recent.len(), 1, "limit caps the list");
                assert_eq!(recent[0].id, pending, "newest first");
                assert_eq!(recent[0].kinds, vec![("move", 1)]);
                assert!(truncated);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(fs::read(&journal_file).unwrap(), before, "read-only");
        // A non-journal file refuses instead of guessing.
        let bogus = f.root.join("bogus.txt");
        fs::write(&bogus, "hello\n").unwrap();
        assert!(agent
            .execute(AgentRequest::JournalStatus {
                path: bogus,
                limit: None,
            })
            .is_err());
    }

    #[test]
    fn properties_preview_trash_status_drop_plan_are_read_only() {
        let f = fixture("agent-depth");
        let note = f.root.join("note.txt");
        fs::write(&note, "hello preview\nsecond\n").unwrap();
        fs::create_dir(f.root.join("dest")).unwrap();
        let trash_root = f.root.join("Trash");
        let victim = f.root.join("victim.txt");
        fs::write(&victim, "bye").unwrap();
        crate::trash::Trash::at(&trash_root).trash(&victim).unwrap();
        let mut agent = Agent::new("a", AgentPolicy::read_only(&f.root), &f.trash).unwrap();
        for request in [
            AgentRequest::Properties { path: note.clone() },
            AgentRequest::Preview {
                path: note.clone(),
                max_lines: Some(1),
            },
            AgentRequest::TrashStatus {
                path: trash_root.clone(),
                max_age_days: None,
            },
            AgentRequest::DropPlan {
                sources: vec![note.clone()],
                dest: f.root.join("dest"),
                effect: crate::drag_drop::DropEffect::Copy,
            },
        ] {
            assert!(!request.is_mutation(), "{}", request.kind());
            let plan = agent.plan(&request).unwrap();
            assert!(!plan.mutates && !plan.requires_confirmation);
        }
        match agent
            .execute(AgentRequest::Properties { path: note.clone() })
            .unwrap()
        {
            AgentResponse::Properties { properties, .. } => {
                assert_eq!(properties.name, "note.txt");
                assert!(!properties.is_dir);
            }
            other => panic!("unexpected {other:?}"),
        }
        match agent
            .execute(AgentRequest::Preview {
                path: note.clone(),
                max_lines: Some(1),
            })
            .unwrap()
        {
            AgentResponse::Preview { handler, lines, .. } => {
                assert_eq!(handler, "text");
                assert_eq!(lines.len(), 1);
            }
            other => panic!("unexpected {other:?}"),
        }
        match agent
            .execute(AgentRequest::TrashStatus {
                path: trash_root,
                max_age_days: None,
            })
            .unwrap()
        {
            AgentResponse::TrashStatus {
                stats,
                healthy_items,
                ..
            } => {
                assert_eq!(stats.items, 1);
                assert_eq!(healthy_items, 1);
            }
            other => panic!("unexpected {other:?}"),
        }
        match agent
            .execute(AgentRequest::DropPlan {
                sources: vec![note.clone()],
                dest: f.root.clone(),
                effect: crate::drag_drop::DropEffect::Move,
            })
            .unwrap()
        {
            AgentResponse::DropPlan {
                legal, rejected, ..
            } => {
                assert!(!legal);
                assert_eq!(rejected.len(), 1);
            }
            other => panic!("unexpected {other:?}"),
        }
        // Credential-named and outside paths refuse.
        fs::write(f.root.join(".env"), "SECRET=1").unwrap();
        assert!(agent
            .execute(AgentRequest::Preview {
                path: f.root.join(".env"),
                max_lines: None,
            })
            .is_err());
        assert!(agent
            .execute(AgentRequest::Properties {
                path: f.outside.join("x.txt"),
            })
            .is_err());
        assert!(note.exists(), "read-only verbs changed nothing");
    }
}
