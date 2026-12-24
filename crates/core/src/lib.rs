//! crabby-core: the file engine for CrabbyFiles.
//!
//! Pure Rust, own engine; audited pure-Rust crypto via foundation
//! (ADR 0002), no C, no frameworks. Plain synchronous functions plus a
//! channel-based loader thread for async-friendly use from a UI thread.
//!
//! Modules:
//! - [`agent`]: safe typed semantic API for agents (policy roots,
//!   permissions, audit log, undo; no delete/overwrite verbs)
//! - [`entry`]: directory enumeration, metadata, sorting, places, folder size
//! - [`grouping`]: Explorer group-by buckets (name/type/size/date/extension),
//!   collapsed-group state, multi-key sort specs, structured filter queries,
//!   selection summaries
//! - [`folder_custom`]: folder customization interop (Windows
//!   `desktop.ini` + KDE `.directory` parse/merge/write, icon
//!   reference classification, symlink refusal)
//! - [`folder_icon`]: folder custom-icon loading (relative-inside
//!   trust rule, ICO/CUR entry selection, BMP/DIB decode with AND
//!   mask, encoded PNG/GIF/JPEG/WebP/SVG passthrough)
//! - [`checksum`]: checksum manifest create/verify (SHA-256
//!   default; SHA-512/384 and legacy SHA-1/MD5/SFV CRC-32
//!   verify), GNU/BSD/SFV/sidecar interop, weak-algorithm
//!   accounting, traversal/symlink-safe verification
//! - [`namecheck`]: filename portability audit (Windows reserved
//!   names, invalid chars, trailing dots/spaces, case and
//!   canonical-normalization sibling collisions, component/path
//!   length) with safe-rename suggestions
//! - [`ops`]: copy/move/delete with progress, cancellation, conflicts, undo
//! - [`permissions`]: Unix mode (chmod) read/write with validation + readback
//! - [`ntfs_acl`]: Windows NTFS DACL model (allow/deny, inheritance,
//!   validation, SDDL) with a cfg(windows) read/apply path
//! - [`rename`]: batch rename with pattern placeholders and find/replace
//! - [`transfer_plan`]: transfer-queue/copy-engine dry-run planner
//!   (batch conflict pre-resolution, validated resume checkpoints,
//!   worker-lane IO scheduling with bandwidth ETAs, verification
//!   plan, free-space gate, confirmation token; pure metadata)
//! - [`organize_plan`]: organize-by-rules dry-run planner
//!   (validated rules, collision policies, chain/cycle ordering,
//!   dry-run diff, undo plan, confirmation token; pure metadata)
//! - [`opjournal`]: explicit-mapping batch rename planner (chains,
//!   cycles, collision policies, rollback) + persistent operation
//!   journal with crash-recovery and undo/redo planning
//! - [`sha256`]: SHA-256 file hashing (delegates to foundation crypto)
//! - [`duplicates`]: duplicate finder (size grouping, then hashing)
//! - [`storage`]: storage analytics (per-folder rollup, extension/
//!   category breakdown, largest/stale files, age buckets, growth
//!   snapshot diff; hardlink/symlink-honest, bounded scans)
//! - [`dup_plan`]: duplicate cleanup plans (keep rules, confirmation-
//!   fingerprint + re-validated trash-only execution)
//! - [`dup_detect`]: duplicate-detection grouping planner (size+name
//!   pre-grouping, hash-tier escalation, keeper policies, reclaimable
//!   accounting, delete-safety gates; pure metadata, no file reads)
//! - [`search`]: in-memory instant name index with query operators
//! - [`index`]: persistent search index (own binary format,
//!   incremental mtime-pruned updates, folder sizes)
//! - [`archive`]: ZIP read/write, own CRC-32 + inflate/deflate, zip-slip safe
//!   extract, plus magic-based dispatch across ZIP/TAR/gzip/xz/bzip2/zstd/7z/RAR
//!   with `*_with_password` variants for encrypted entries/headers
//! - [`zipcrypto`]: ZipCrypto + WinZip AES ZIP entry decryption (no writer)
//! - [`path_input`]: address-bar path resolution (`~`, env vars,
//!   `file://`, quotes, relative/UNC/drive forms, validation
//!   issues, breadcrumbs, Tab completion + cycle, existence probe
//!   with near-miss suggestions, frecency address history)
//! - [`password_prompt`]: masked one-shot password prompt state machine
//!   (scrubbed, never retained) shared by Explorer and the Archive app
//! - [`tar`]: TAR (ustar/pax/GNU, sparse) read/write + gzip
//! - [`lzma`]: LZMA1 decoder + encoder, LZMA2 decoder (range coder, rep matches, resets)
//! - [`xz`]: xz container reader (blocks, index, CRC32/64/SHA-256 checks)
//! - [`bzip2`]: bzip2 decoder (Huffman, inverse BWT, RLE stages, CRC)
//! - [`zstd`]: zstd decoder (frames, Huffman literals, FSE sequences)
//! - [`lz4`]: LZ4 frame decoder (standard/legacy/skippable frames,
//!   xxHash-32 header/block/content checksums, linked blocks)
//! - [`cab`]: Microsoft Cabinet reader (stored/MSZIP folders,
//!   Quantum/LZX and multi-cabinet files list and refuse by name)
//! - [`rpm`]: RPM package reader (lead/signature/main headers,
//!   header SHA-256/SHA-1 verified, cpio payload in any codec
//!   this crate decodes; OpenPGP blobs reported, not verified)
//! - [`deb`]: Debian package reader (ar members, deb822 control
//!   metadata, md5sums verification, tar payload in any codec
//!   this crate decodes; maintainer scripts listed, never run,
//!   `_gpg*` signatures reported, not verified)
//! - [`sevenzip`]: 7z reader (copy/LZMA/LZMA2/deflate/bzip2/delta coders) + writer (solid Copy/Deflate/LZMA)
//! - [`rar`]: RAR5 + RAR4 reader (RAR5 stored + compressed and
//!   RAR4 stored + unpack-version-29 compressed entries
//!   readable, incl. split volume sets and AES encrypted
//!   stored/compressed entries with a password; solid/PPMd/
//!   VM-filter are honest `Unsupported`)
//! - [`nearby`]: nearby sharing (identity, mDNS, SPAKE2-style PAKE
//!   + Noise-style XXpsk0 encrypted TCP transfer, trusted-device
//!   TOFU store, pause/resume/cancel transfer control)
//! - [`qr`]: QR Code generation from scratch (byte mode, ECC M, v1-10)
//! - [`loader`]: background directory loading over a channel
//! - [`preview`]: preview-handler dispatch (image/PDF/audio/video/
//!   archive/Office/table/structured/text/binary), EXIF/ID3/FLAC/PDF
//!   metadata, text + hex preview
//! - [`properties`]: Explorer Properties service (general-tab
//!   snapshots + selection aggregates, attributes editor with undo,
//!   embedded-metadata editors ID3v2/FLAC/PNG/JPEG + privacy strip)
//! - [`watch`]: native filesystem watcher per platform (inotify
//!   on Linux, ReadDirectoryChangesW on Windows, FSEvents on
//!   macOS; direct OS FFI, recursive index-root watching), with
//!   the honest per-platform backend gate (`native_backend`)
//! - [`watch_coalesce`]: debounced watch-event coalescing into
//!   semantic changes, Explorer/index refresh planning, and the
//!   polling snapshot differ for platforms without a native watcher
//! - [`watch_snapshot`]: bounded snapshot collection for the
//!   polling fallback (background worker thread off the UI
//!   tick), with the per-OS stable file-id source
//! - [`watch_session`]: per-window watch session wiring watcher
//!   or polling + coalescer into UI-tick change batches,
//!   including recursive index-root watching
//! - [`trash`]: freedesktop trash spec (files/ + info/.trashinfo)
//! - [`trash_service`]: Trash browser service (enriched entries,
//!   sizes/ages, restore policies, batch reports, retention prune
//!   plans with confirmation fingerprints, orphan health,
//!   directorysizes cache, per-volume rules, Windows $I metadata
//!   and macOS .Trash read-only scans)
//! - [`net`]: HTTP/1.1 + HTTPS (own TLS 1.3) + WebDAV + FTP clients
//! - [`links`]: Explorer link services (create/inspect symlink +
//!   hard links, broken/loop scan, repair candidates + repoint,
//!   batch link plans, `.desktop`/`.url`/`.lnk` shortcut files)
//! - [`library`]: tags/ratings/comments, collections, session, recents/
//!   favorites, folder compare/sync, auto-organize rules
//! - [`smb`]: SMB2/3 client + NTLMSSP/NTLMv2, message signing
//!   (HMAC-SHA256 / AES-CMAC / AES-GMAC, 3.1.1 preauth integrity)
//!   and SMB 3.x encryption (AES-128-CCM/GCM transform header)
//! - [`viewport`]: O(1) virtualized list/grid window math for
//!   100k-item folders (paint bound independent of folder size)
//! - [`thumb_cache`]: byte-bounded LRU thumbnail cache, keyed by
//!   path+size+mtime+target box (no stale thumbnails, no clear-all)
//! - [`update`]: signed release manifest (Ed25519), verified download,
//!   staged replace-on-restart; no server/key configured yet
//! - [`clipboard_formats`]: file-clipboard wire formats (marker text,
//!   text/uri-list, GNOME copied-files, CF_HDROP + Preferred
//!   DropEffect, macOS filenames plist) parse/encode
//! - [`drag_drop`]: internal drag-and-drop effect rules, drop
//!   validation/planning, edge auto-scroll, spring-loaded hover
//! - [`shell_extensions`]: honest shell-extension support matrix
//!   (outbound registration vs never-loaded native handlers)
//! - [`open_with`]: file-type identification (registry + magic
//!   sniffing + masquerade/double-extension warnings), handler
//!   discovery (.desktop + mimeapps.list), user association
//!   overrides/always-ask/recents sidecar, handler ranking,
//!   Exec field-code launch plans (argv only), open decision
//! - [`xattr`]: native extended attributes (Linux/macOS FFI,
//!   Finder tags/labels/where-froms/quarantine, freedesktop tags,
//!   Samba DOSATTRIB, checksum stamps; bplist00 reader/writer)
//! - [`file_tools`]: split/join with hash-verified manifest and
//!   secure erase (pass presets, hardlink/symlink/system refusals,
//!   SSD/CoW honesty caveat)
//! - [`volumes`]: Volumes / This PC service (mountinfo/mounts +
//!   fstab + blkid parsers, kind/fs classification, statvfs
//!   capacity + free-space health, This PC grouping, drive-letter
//!   and mapped-drive models, label rules, eject/unmount/relabel/
//!   format argv plans with system-volume refusals)
//! - [`saved_search`]: Windows `.search-ms` / `.library-ms` and
//!   macOS `.savedSearch` interop (AQS + Spotlight predicate
//!   translation with named unsupported clauses)

pub mod agent;
pub mod archive;
pub mod archive_browse;
pub mod bzip2;
pub mod cab;
pub mod checksum;
pub mod cleanup;
pub mod clipboard_formats;
pub mod containers;
pub mod deb;
pub mod detail_columns;
pub mod drag_drop;
pub mod dup_detect;
pub mod dup_plan;
pub mod duplicates;
pub mod entry;
pub mod file_tools;
pub mod folder_compare;
pub mod folder_custom;
pub mod folder_icon;
pub mod grouping;
pub mod index;
pub mod library;
pub mod links;
pub mod loader;
pub mod lz4;
pub mod lzma;
pub mod namecheck;
pub mod nearby;
pub mod net;
pub mod ntfs_acl;
pub mod open_with;
pub mod opjournal;
pub mod opqueue;
pub mod ops;
pub mod organize_plan;
pub mod password_prompt;
pub mod path_input;
pub mod permissions;
pub mod preview;
pub mod properties;
pub mod qr;
pub mod rar;
pub mod rename;
pub mod rpm;
pub mod saved_search;
pub mod search;
pub mod sevenzip;
pub mod sftp;
pub mod sha256;
pub mod shell_extensions;
pub mod smb;
pub mod speedtest;
pub mod storage;
pub mod tar;
pub mod thumb_cache;
pub mod transfer_plan;
pub mod trash;
pub mod trash_service;
pub mod unicode_norm;
pub mod update;
pub mod viewport;
pub mod volumes;
pub mod watch;
pub mod watch_coalesce;
pub mod watch_session;
pub mod watch_snapshot;
pub mod xattr;
pub mod xz;
pub mod zipcrypto;
pub mod zstd;

pub use agent::{
    validate_audit_file_outside_roots, Access, Agent, AgentConflict, AgentDuplicateGroup,
    AgentEntry, AgentError, AgentFolderUsage, AgentHealth, AgentJournalTransaction, AgentPlan,
    AgentPolicy, AgentRequest, AgentResponse, AgentResult, AgentSavedSearch, AgentStorageFile,
    AuditEntry, AuditOutcome, RootGrant,
};
pub use archive::{
    contained_join, crc32, create_contained_dir, deflate, detect_format, extract_archive,
    extract_archive_with_report, extract_zip, extract_zip_with_report, inflate, inflate_capped,
    inflate_consumed, inflate_consumed_capped, list_archive, list_zip, mtime_warning_summary,
    open_contained_file, prepare_dest, read_archive_entry, read_zip_entry, safe_join,
    write_contained_file, write_zip_file, ArchiveEntry, ArchiveError, ArchiveFormat,
    ExtractionBudget, ExtractionLimits, ExtractionReport, MtimeRestorer, MtimeWarning, ZipEntry,
    ZipWriter,
};
pub use bzip2::{decode_bzip2, is_bzip2};
pub use cab::{is_cab, list_cab, read_cab_entry, CabCompression, CabEntry};
pub use checksum::{
    build_manifest, create_manifest, find_manifest, format_manifest, is_manifest_name,
    is_root_manifest_name, parse_manifest, parse_manifest_named, verify_manifest, ChecksumAlg,
    ManifestBuild, ManifestCreate, ManifestCreateError, ManifestEntry, ManifestError,
    ManifestOptions, ManifestParse, SkipReason, SkippedEntry, VerifyEntry, VerifyOptions,
    VerifyReport, VerifyStatus, MANIFEST_CANDIDATES, MANIFEST_NAME,
};
pub use cleanup::{
    classify_file as cleanup_classify_file, execute_cleanup, execute_cleanup_per_volume,
    execute_cleanup_routed, format_cleanup_report, is_protected_path as cleanup_is_protected_path,
    scan_cleanup, scan_cleanup_filtered, scan_cleanup_with, CategoryTotal as CleanupCategoryTotal,
    CleanupCandidate, CleanupCategory, CleanupEntryError, CleanupEntryKind, CleanupError,
    CleanupExecution, CleanupOptions, CleanupOutcome, CleanupPlan, CleanupReport,
    DEFAULT_LARGE_BYTES as CLEANUP_DEFAULT_LARGE_BYTES,
    DEFAULT_LOG_AFTER_SECS as CLEANUP_DEFAULT_LOG_AFTER_SECS,
    DEFAULT_MAX_DEPTH as CLEANUP_DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_ENTRIES as CLEANUP_DEFAULT_MAX_ENTRIES,
    DEFAULT_MAX_PER_CATEGORY as CLEANUP_DEFAULT_MAX_PER_CATEGORY,
    DEFAULT_STALE_AFTER_SECS as CLEANUP_DEFAULT_STALE_AFTER_SECS,
};
pub use dup_detect::{
    format_detect_plan_text, has_hostile_chars, is_system_path, normalize_name,
    plan_duplicate_detection, sanitize_display_name, CandidateKind, DetectCandidate, DetectGroup,
    DetectMember, DetectOptions, DetectSummary, Disposition, DuplicateDetectPlan, ExcludeReason,
    ExcludedCandidate, GateError, GroupStage, HashStep, HashTier, KeeperPolicy, NameGrouping,
    SafetyGate, MAX_DETECT_CANDIDATES, MAX_DETECT_EXCLUDED_LISTED, MAX_DETECT_GROUPS,
    MAX_DETECT_MEMBERS_PER_GROUP, MAX_DETECT_NAME_BYTES, MAX_DETECT_PATH_BYTES, MAX_DETECT_ROOTS,
    PARTIAL_HASH_COVER_BYTES, PARTIAL_HASH_EDGE_BYTES,
};
pub use dup_plan::{
    build_plan, execute_plan, execute_plan_per_volume, execute_plan_routed, format_plan_text,
    reclaimable_report, set_modified_unix, validate_plan, DuplicatePlan, ExecutionReport, KeepRule,
    PlanGroup, PlanOptions, PlanProblem, ReclaimableReport, RemovalOutcome,
};
pub use duplicates::{
    find_duplicates, find_duplicates_with, DuplicateGroup, DuplicateOptions, DuplicateReport,
};
pub use entry::{
    folder_size, format_size, home_dir, list_directory, places, sort_entries, usage_report, Entry,
    Kind, Listing, Place, SortKey, UsageReport,
};
pub use folder_compare::{
    apply_folder_sync_plan, compare_folders, compare_rel_has_non_utf8, decode_compare_rel,
    encode_compare_name, format_folder_compare_report, plan_folder_sync, sync_folders,
    FolderCompareEntry, FolderCompareFailure, FolderCompareKind, FolderCompareOptions,
    FolderCompareReport, FolderCompareStatus, FolderCompareSummary, FolderHashMode,
    FolderNameCollision, FolderNameCollisionKind, FolderRenameCandidate, FolderSideInfo,
    FolderSyncAction, FolderSyncActionKind, FolderSyncApplyOptions, FolderSyncApplyReport,
    FolderSyncMode, FolderSyncPlan, FolderSyncSummary, DEFAULT_COMPARE_MAX_DEPTH,
    DEFAULT_COMPARE_MAX_ENTRIES, MAX_COMPARE_FAILURES,
};
pub use grouping::{
    civil_from_days, date_bucket, days_from_civil, group_entries, grouped_content_height,
    grouped_grid_cell_top, grouped_grid_cell_top_with_tops, grouped_grid_col,
    grouped_grid_content_height, grouped_grid_header_top, grouped_grid_header_tops,
    grouped_grid_hit, grouped_header_top, grouped_hit, grouped_row_top, grouped_visible_order,
    is_structured_filter_query, local_day, local_utc_offset_minutes, name_bucket, parse_date,
    parse_filter_query, parse_size, posix_tz_utc_offset_minutes, size_bucket, sort_entries_spec,
    summarize_selection, tzif_utc_offset_minutes, weekday_mon0, wildcard_match, CollapsedGroups,
    EntryFilter, EntryGroup, FilterParseError, FolderPlacement, GroupHeader, GroupKey, GroupedHit,
    GroupedVisible, SelectionSummary, SortLevel, SortSpec,
};
pub use index::{
    CrawlStats, FileIndex, IndexError, IndexOptions, IndexedEntry, RankedHit, SearchHit,
    UpdateStats, DEFAULT_MAX_CONTENT_DOCS, DEFAULT_MAX_CONTENT_EXCERPT_BYTES, DEFAULT_MAX_ENTRIES,
    INDEX_MEMORY_BUDGET_BYTES,
};
pub use loader::{spawn_loader, LoadEvent, LoadRequest, LoadResult, Loader, LOAD_BATCH_SIZE};
pub use lz4::{decode_lz4, decode_lz4_capped, is_lz4};
pub use lzma::{
    decode_lzma, decode_lzma2, decode_lzma_alone, decode_lzma_consumed, encode_lzma,
    encode_lzma_alone, lzma2_dict_size, LzmaProps,
};
pub use namecheck::{
    audit_name, audit_names, audit_tree, decode_os_name, names_collide,
    normalization_equivalence_key, suggest_safe_name, windows_equivalence_key, NameAudit,
    NameAuditOptions, NameIssue, NameIssueKind, MAX_COMPONENT, MAX_PATH_CHARS,
};
pub use nearby::{
    decode_header, decode_packet, derive_pin, encode_announcement, encode_discovery_query,
    encode_header, generate_pairing_token, generate_pin, initiator_handshake, pairing_payload,
    parse_pairing_payload, receive_files, receive_once, receive_once_with_control,
    responder_handshake, responder_handshake_guarded, responder_handshake_with_secrets,
    secret_kind, send_files, send_files_with_control, verify_pin, DeviceIdentity, DnsPacket,
    FileMeta, LocalIdentity, NearbyError, PairingInfo, PakeInitiator, PakeResponder, PinAttempt,
    PinGuard, SecureChannel, StaticKeypair, TransferControl, TransferHeader, TransferProgress,
    TransferState, TrustAssessment, TrustStore, TrustedDevice, HANDSHAKE_TIMEOUT, PIN_LOCKOUT_SECS,
    PIN_MAX_ATTEMPTS, PIN_TTL_SECS, PROTOCOL_VERSION, SERVICE_TYPE,
};
pub use ntfs_acl::{
    acl_supported, apply_dacl, expand_generic, generic_mapping, read_dacl, resolve_principal,
    toggle_specific_right, write_set, AceEntry, AceKind, AclError, AclIssue, AclResult, Dacl,
    GenericMapping, IssueSeverity, RightsPreset, Sid, SpecificRight, SPECIFIC_RIGHTS,
};
pub use opjournal::{
    assess_step, decode_journal, decode_journal_recover, encode_journal, execute_batch_rename_plan,
    execute_recovery, execute_recovery_actions, execute_recovery_actions_routed,
    execute_recovery_routed, execute_redo, execute_redo_routed, execute_undo, execute_undo_routed,
    plan_batch_renames, plan_batch_renames_fs, plan_recovery, plan_redo, plan_undo,
    probe_existence, requests_from_spec, BatchExecutionReport, BatchRenameOptions, BatchRenamePlan,
    BatchRenameSummary, CaseMode, CollisionPolicy, ExecutionStep, Existence, Journal, JournalError,
    JournalStep, JournalStepKind, JournalStore, JournalSummary, JournalTransaction, PlanError,
    PlannedRename, RecoveryAction, RecoveryDirection, RecoveryPlan, RecoveryReport, RenameIssue,
    RenameRequest, StepAssessment, StepKind, StepState, StepVerdict, TransactionState, UndoPlan,
    MAX_BATCH_RENAMES, MAX_JOURNAL_BYTES, MAX_JOURNAL_STEPS, MAX_JOURNAL_TRANSACTIONS,
};
pub use opqueue::{
    default_copy_workers, ConflictAnswer, ConflictChoice, JobControl, JobKind, JobOutcome, OpEvent,
    OpJob, OpQueue, SMALL_FILE_THRESHOLD,
};
pub use ops::{
    copy_path, copy_path_report, delete_path, delete_path_report, delete_path_report_progress,
    move_path, ConflictPolicy, CopyReport, DeleteReport, OpError, OpFailure, OpProgress, OpResult,
    UndoAction, UndoStack, MAX_RECORDED_FAILURES, MAX_TREE_DEPTH, MAX_UNDO_ACTIONS,
};
pub use organize_plan::{
    format_organize_plan_text, organize_category_for_extension, organize_extension_of,
    plan_organize_rules, validate_organize_rules, OrganizeBlockReason, OrganizeCandidate,
    OrganizeCollision, OrganizeExcludeReason, OrganizeExcluded, OrganizeFolderSummary,
    OrganizeKind, OrganizeMoveStatus, OrganizeOptions, OrganizePlanReport, OrganizeRuleIssue,
    OrganizeRuleIssueKind, OrganizeRuleReport, OrganizeRuleSpec, OrganizeSummary,
    PlannedOrganizeMove, MAX_ORGANIZE_CANDIDATES, MAX_ORGANIZE_DEST_DEPTH, MAX_ORGANIZE_EXISTING,
    MAX_ORGANIZE_EXTENSIONS, MAX_ORGANIZE_LISTED, MAX_ORGANIZE_MOVES, MAX_ORGANIZE_PATH_BYTES,
    MAX_ORGANIZE_RULES, MAX_ORGANIZE_TEMPLATE_BYTES,
};
pub use permissions::{
    aggregate_modes, apply_bit_masks, apply_mode_batch, apply_uniform_mode, parse_octal_mode,
    set_unix_mode, symbolic_mode, unix_mode, validate_mode, BatchChmodItem, BatchChmodReport,
    BitState, ChmodChange, ModeAggregate, PermissionsError, PermissionsResult, MODE_MASK,
};
pub use properties::{
    apply_attribute_edits, batch_edit_tags, edit_tags, format_properties_text,
    format_selection_text, properties_for, properties_for_with_options, read_tags,
    read_tags_from_bytes, selection_properties, strip_metadata, undo_attribute_edits,
    validate_tag_value, AttributeEdit, AttributeItemReport, AttributeReport, AttributeUndo,
    BatchTagReport, FileProperties, FolderTotals, PropertiesError, PropertiesOptions,
    PropertiesResult, SelectionProperties, StripOptions, StripReport, TagEdit, TagEditOptions,
    TagEditReport, TagField, TagFormat, TagSet, DEFAULT_FOLDER_SCAN_LIMIT, MAX_TAG_EDIT_BYTES,
    MAX_TAG_VALUE_CHARS,
};
pub use qr::{encode as qr_encode, encode_text as qr_encode_text, QrCode, QrError};
pub use rar::{
    extract_rar, extract_rar_volumes, extract_rar_volumes_with_password,
    extract_rar_volumes_with_report, extract_rar_with_password, extract_rar_with_report, is_rar4,
    is_rar5, list_rar, list_rar_volumes, list_rar_volumes_with_password, list_rar_with_password,
    load_rar_volume_set, load_rar_volume_set_with_limit,
    load_rar_volume_set_with_limit_and_password, load_rar_volume_set_with_password,
    next_rar_volume_name, rar_first_volume_name, rar_volume_name_for, read_rar_entry,
    read_rar_entry_index_with_password, read_rar_entry_volumes,
    read_rar_entry_volumes_with_password, read_rar_entry_with_password, RarEntry, RarVolumeSet,
    MAX_RAR_VOLUMES, MAX_RAR_VOLUME_SET_BYTES,
};
pub use rename::{
    analyze_batch_rename, batch_rename, plan_batch_rename, validate_new_name, RenameCase,
    RenamePlan, RenamePreview, RenameSpec, RenameStatus, RenameSummary,
};
pub use search::{
    make_snippet, parse_query, KindFilter, ModifiedBucket, Query, RefreshStats, SearchFilters,
    SearchIndex, SizeBucket, Snippet, TypeFilter, MAX_CONTENT_BYTES, MAX_CONTENT_PHRASE_TOKENS,
    MAX_QUERY_TERMS, MAX_QUERY_TERM_CHARS,
};
pub use sevenzip::{
    extract_7z, extract_7z_with_password, extract_7z_with_password_with_report,
    extract_7z_with_report, is_7z, list_7z, list_7z_with_password, read_7z_entry,
    read_7z_entry_index_with_password, read_7z_entry_with_password, SevenZipCoder, SevenZipEntry,
    SevenZipWriter,
};
pub use sha256::{sha256_hex, Sha256};
pub use speedtest::{
    fmt_bytes as speed_fmt_bytes, fmt_count as speed_fmt_count, fmt_duration as speed_fmt_duration,
    run_speed_test, SpeedConfig, SpeedProgress, SpeedReport,
};
pub use storage::{
    decode_snapshot, diff_snapshots, encode_snapshot, format_storage_report, scan_storage,
    scan_storage_with, storage_category_for_extension, storage_extension, AgeBucket,
    BreakdownChange, CategoryStat, ExtensionStat, FolderChange, FolderChangeKind, FolderRollup,
    FolderSnapshot, SnapshotDiff, StorageCategory, StorageEntryError, StorageEntryKind,
    StorageError, StorageFile, StorageOptions, StorageReport, StorageSnapshot,
    DEFAULT_MAX_DEPTH as STORAGE_DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_ENTRIES as STORAGE_DEFAULT_MAX_ENTRIES,
    DEFAULT_MAX_LARGEST as STORAGE_DEFAULT_MAX_LARGEST,
    DEFAULT_MAX_STALE as STORAGE_DEFAULT_MAX_STALE,
    DEFAULT_STALE_AFTER_SECS as STORAGE_DEFAULT_STALE_AFTER_SECS,
    MAX_RECORDED_ERRORS as STORAGE_MAX_RECORDED_ERRORS,
};
pub use tar::{
    extract_tar, extract_tar_gz, extract_tar_gz_with_report, extract_tar_with_report, gunzip, gzip,
    gzip_filename, gzip_mtime, is_gzip, list_tar, list_tar_gz, looks_like_tar, read_tar_entry,
    write_tar_file, write_tar_gz_file, TarEntry, TarKind, TarWriter,
};
pub use xz::{decode_xz, encode_xz, is_xz};
pub use zstd::{decode_zstd, is_zstd};

pub use preview::{
    detect_encoding, image_metadata, metadata_for, metadata_from_bytes, mp4_metadata, parse_exif,
    parse_flac, parse_id3v2, parse_pdf, preview_document, preview_document_file,
    preview_handler_for, preview_hex, preview_text, preview_text_file, wav_metadata, Metadata,
    PreviewDocument, PreviewHandlerKind, TextEncoding, TextPreview,
};
pub use transfer_plan::{
    format_transfer_plan_text, plan_transfer, resume_offset, sampled_ranges, ExistingDest,
    PlannedTransfer, ResumeRejectReason, ResumeState, TransferAction, TransferBlockReason,
    TransferCandidate, TransferConflict, TransferExcludeReason, TransferKind, TransferOptions,
    TransferOrder, TransferPlanReport, TransferSummary, VerifyMode, VerifyStep, WorkerLane,
    DEFAULT_TRANSFER_CHECKPOINT_BYTES, DEFAULT_TRANSFER_CHUNK_BYTES, MAX_TRANSFER_CHECKPOINTS,
    MAX_TRANSFER_CHUNK_BYTES, MAX_TRANSFER_DEPTH, MAX_TRANSFER_EXISTING, MAX_TRANSFER_ITEMS,
    MAX_TRANSFER_LISTED, MAX_TRANSFER_PATH_BYTES, MAX_TRANSFER_RENAME_SUFFIX, MAX_TRANSFER_WORKERS,
    MIN_TRANSFER_CHUNK_BYTES, TRANSFER_SAMPLE_RANGE_BYTES,
};
pub use trash::{format_local_datetime, Trash, TrashItem};
pub use trash_service::{
    choose_trash_root, current_uid, decide_volume_trash_root, directorysizes_stamp,
    discover_trash_roots, encode_recycle_info_v2, filetime_to_unix, format_directorysizes,
    mount_point_for_path, parse_deletion_date, parse_deletion_date_at, parse_directorysizes,
    parse_proc_status_uid, parse_recycle_info, probe_volume_trash, scan_macos_trash,
    scan_recycle_bin, stats_of as trash_stats_of, stats_of_rooted as trash_stats_of_rooted,
    trash_age_days, trash_payload_size, volume_trash_candidates, DirectorySize, MacTrashEntry,
    MultiTrash, MultiTrashHealth, MultiTrashListing, OrphanPurge, PruneCandidate, PrunePlan,
    PruneReason, RecycleBinEntry, RecycleInfo, RestorePolicy, RetentionPolicy, RootedTrashEntry,
    TrashBatchReport, TrashEntry, TrashEntryKey, TrashHealth, TrashRootProblem, TrashRootRef,
    TrashRouter, TrashSize, TrashSort, TrashStats, VolumeTrashProbe, TRASH_MAX_ROOTS,
    TRASH_ROUTER_CACHE_CAP, TRASH_SIZE_MAX_ENTRIES,
};
pub use watch::{
    native_backend, RecursiveWatch, WatchBackend, WatchError, WatchEvent, WatchKind, Watcher,
    MAX_RECURSIVE_WATCH_DIRS,
};
pub use watch_coalesce::{
    diff_snapshots as watch_diff_snapshots, plan_refresh, Change, CoalesceStats, Coalescer,
    RawEvent, RawKind, RefreshPlan, SnapshotDiff as WatchSnapshotDiff, SnapshotEntry,
};
pub use watch_session::{
    merge_changes, WatchMode, WatchSession, WatchSessionOptions, WatchSessionStats,
    DEFAULT_INDEX_POLL_INTERVAL_MS, DEFAULT_INDEX_TRUNCATION_RESCAN_COOLDOWN_MS,
    DEFAULT_INDEX_WATCH_DEPTH, DEFAULT_MAX_INDEX_ROOTS, DEFAULT_POLL_INTERVAL_MS,
    DEFAULT_TRUNCATION_RESCAN_COOLDOWN_MS,
};
pub use watch_snapshot::{
    collect_snapshot, file_id_for_metadata, file_id_for_path, mix_file_id, snapshot_entry,
    CollectedSnapshot, SnapshotEntryError, SnapshotJob, SnapshotOptions, SnapshotResult,
    SnapshotWorker, SnapshotWorkerStats,
};

pub use net::{
    base64_encode, build_http_request, decode_chunked, format_mlsd_time, parse_epsv_response,
    parse_feat_reply, parse_list_line, parse_mlsd_line, parse_mlsd_time, parse_multistatus,
    parse_pasv_response, percent_decode, percent_encode, xml_escape, DavCapabilities, DavClient,
    DavEntry, DavHead, DavLock, DavRange, FtpClient, FtpEntry, HttpClient, HttpResponse, NetError,
    Url,
};

pub use library::{
    compare_trees, history_navigate, history_step, parse_sections, plan_organize, plan_sync, quote,
    unique_path, unquote, unquote_array, Collection, CompareOptions, DiffEntry, DiffKind,
    Favorites, FolderViewState, FolderViewStore, ItemMeta, LibraryStore, OrganizeMove,
    OrganizePlan, OrganizeRule, PaneState, Recents, Section, Session, SyncAction, SyncActionKind,
    SyncDirection, SyncPlan, TabState, TabViewState, ViewMode, FOLDER_VIEW_CAP, SESSION_CLOSED_CAP,
    SESSION_FORMAT_VERSION, SESSION_HISTORY_CAP, SESSION_MAX_TABS, SESSION_PATH_MAX_BYTES,
    SESSION_TAB_SELECTION_CAP,
};

pub use sftp::{
    assess_known_host, base64_decode, ed25519_key_blob, format_known_host_line,
    host_key_fingerprint, parse_ed25519_private_key, parse_known_hosts, HostKeyAssessment,
    HostKeyInfo, KnownHost, SftpAttrs, SftpAuth, SftpClient, SftpEntry, SftpError, SftpOptions,
};
pub use smb::{
    Cipher as SmbCipher, DirEntry as SmbDirEntry, FileBasicInfo as SmbFileBasicInfo,
    FileStandardInfo as SmbFileStandardInfo, FileStat as SmbFileStat, NtlmCredentials,
    ServerInfo as SmbServerInfo, SigningAlgorithm as SmbSigningAlgorithm, SmbClient, SmbError,
    SmbOptions,
};
pub use update::{
    apply_staged_update, build_signed_manifest, check_for_update, cleanup_old_exe,
    current_platform_id, discard_staged, download_and_stage, parse_signed_manifest, pending_staged,
    Artifact, Manifest, StagedUpdate, UpdateCheck, UpdateError, Version, UPDATE_MANIFEST_URL,
    UPDATE_PUBLIC_KEY,
};

pub use clipboard_formats::{
    decode_cf_hdrop, decode_mac_filenames_plist, encode_cf_hdrop, encode_crabby_marker,
    encode_gnome_copied_files, encode_mac_filenames_plist, encode_uri_list, file_uri_for_path,
    parse_clipboard_text, path_from_file_uri, ClipboardEffect, ClipboardFormat, FileClipboard,
    CRABBY_CLIP_MARKER, MAX_CLIPBOARD_PATHS,
};
pub use drag_drop::{
    drag_autoscroll_velocity, marquee_rows, plan_drop, resolve_drop_effect, same_volume,
    volume_key, DragModifiers, DropEffect, DropPlan, DropReject, SpringLoad,
};
pub use shell_extensions::{
    format_shell_extension_matrix, shell_extension_matrix, shell_extension_summary,
    ShellExtensionKind, ShellExtensionRow, ShellExtensionSupport, ShellOs,
};
pub use thumb_cache::{
    PendingThumbs, ThumbCache, ThumbCacheStats, ThumbKey, DEFAULT_THUMB_BUDGET_BYTES,
    DEFAULT_THUMB_MAX_ENTRIES, DEFAULT_THUMB_MAX_PENDING, NEGATIVE_ENTRY_BYTES,
};
pub use viewport::{Viewport, VisibleWindow};

pub use links::{
    build_lnk_shortcut, create_link, execute_link_batch, file_url_for_path, find_repair_candidates,
    format_link_info, inspect_link, lexical_absolute, parse_desktop_link, parse_lnk_shortcut,
    parse_url_shortcut, path_from_file_url, plan_link_batch, read_shortcut_file, relative_target,
    render_desktop_link, render_url_shortcut, repoint_link, scan_links, shortcut_format_for,
    suggested_link_name, unique_link_destination, write_shortcut_file, BatchItemStatus,
    BatchLinkItem, BatchLinkPlan, BatchLinkReport, CreateLinkOptions, LinkConflict, LinkError,
    LinkInfo, LinkKind, LinkOutcome, LinkResult, LinkScanReport, LinkState, RepairCandidate,
    ScanOptions, ShortcutFile, ShortcutFormat, TargetStyle, DEFAULT_SCAN_MAX_DEPTH,
    DEFAULT_SCAN_MAX_ENTRIES, MAX_BATCH_LINKS, MAX_LINK_CHAIN, MAX_LISTED_PROBLEM_LINKS,
    MAX_REPAIR_CANDIDATES, MAX_SHORTCUT_BYTES, MAX_SHORTCUT_FIELD_CHARS,
};

pub use open_with::{
    build_launch_plan, category_for_mime, desktop_handler_dirs, discover_handlers,
    extensions_for_mime, file_url, identify, identify_name, identify_path, is_dangerous_extension,
    is_executable_mime, is_macro_extension, load_mimeapps, mime_for_extension, mimeapps_dirs,
    normalize_handler_id, parse_desktop_handler, parse_desktop_handler_localized, parse_mimeapps,
    plan_open, rank_handlers, read_head, scan_desktop_handlers, sniff_bytes, sniff_zip_family,
    type_info_for_extension, AskReason, AssociationOverride, AssociationStore, FileIdentification,
    HandlerApp, HandlerRankReason, HandlerSource, IdentificationVerdict, LaunchError, LaunchPlan,
    MimeApps, NameIdentification, OpenDecision, OpenWarning, RankedHandler, RecentHandler,
    SniffedType, TypeCategory, TypeInfo, MAX_ASSOCIATIONS, MAX_HANDLERS, MAX_RECENT_PER_TYPE,
    MAX_SNIFF_BYTES,
};

pub use path_input::{
    complete_from_names, complete_path_input, format_resolved_path, levenshtein_capped,
    natural_cmp, probe_resolved, resolve_path_input, AddressHistory, Breadcrumb,
    CompletionCandidate, CompletionCycle, CompletionOptions, CompletionResult, ExistingProbe,
    HistoryEntry, InputKind, PathFlavor, PathInputError, PathIssue, PathIssueKind, ResolveOptions,
    ResolvedPath, RootKind, TargetKind, UnknownEnvPolicy, DEFAULT_HISTORY_CAP,
    DEFAULT_MAX_COMPLETIONS, MAX_COMPONENT_CHARS, MAX_PATH_INPUT_CHARS, MAX_SUGGESTIONS,
    WINDOWS_MAX_PATH_CHARS,
};

pub use volumes::{
    audit_fstab, classify_fs, eject_plan, enrich_with_blkid, enumerate_volumes, fill_capacity,
    format_plan, format_volumes_text, free_letters, is_pseudo_fs, letters_in_mask,
    next_free_letter, parse_blkid_export, parse_drive_letter, parse_fstab, parse_mount_flags,
    parse_mountinfo, parse_net_use, parse_proc_mounts, relabel_plan, space_state, this_pc_group,
    this_pc_volumes, unescape_octal, unmount_plan, validate_label, volume_kind_for,
    windows_drive_kind, BlkidInfo, FsClass, FstabEntry, FstabIssue, LabelIssue, MappedDrive,
    MountEntry, MountFlags, PlanRefusal, SpaceState, ThisPcGroup, ThisPcOptions, Volume,
    VolumeKind, VolumePlan,
};
