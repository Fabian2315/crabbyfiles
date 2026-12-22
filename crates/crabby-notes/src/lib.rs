//! Crabby Notes core: note model, notebooks/tags/pin/archive/trash,
//! a markdown-subset parser producing structured blocks (incl. GFM
//! tables, images, autolinks), checklist state, attachment
//! integrity/housekeeping (`attachments`), revision history
//! (auto-snapshot per edit session, labelled/pinned revisions,
//! restore, restore-as-new-note, line diff), full-text search (terms,
//! #tag filters, "quoted phrases", -exclusions),
//! local persistence,
//! markdown import/export, rename/restore-rewrite of inbound
//! wiki links (`links::rename_note`,
//! `links::restore_revision_rewriting_links`), cursor editing with undo/redo
//! (`editing`), and a semantic agent facade (`agent`:
//! permissions, confirmation, audit; bodies behind their own grant,
//! including revision history list/read/diff/snapshot/restore).
//!
//! Pure Rust, no new dependencies. The GUI binary (`main.rs`) is a
//! three-pane notes window on the shared Crabby UI engine
//! (foundation/platform/render/text/ui path crates).

pub mod agent;
pub mod attachments;
pub mod date_picker;
pub mod dedup;
pub mod editing;
pub mod enex;
pub mod i18n;
pub mod leap34;
pub use leap34::{
    apply_tag_merge, checklist_rollup, hub_notes, note_health, tag_counts, tag_merge_suggestions,
    ChecklistRollup, HealthRow, HubNote, NoteHealth, TagMergeSuggestion,
};
pub mod links;
pub mod markdown;
pub mod model;
pub mod persist;
pub mod prefs;
pub mod reminder_daemon;
pub mod transport;
pub use crabby_suite_ui::png;
pub mod search;
pub mod sync;

pub use agent::{
    ActionInfo as AgentActionInfo, AgentApi, AgentPermissions, AuditEntry as AgentAuditEntry,
    NoteSummary, ReminderSummary, RevisionSummary, SearchHit as AgentSearchHit,
};
pub use attachments::{
    audit as audit_attachments, embed_markdown, referenced_paths, safe_file_name, sha256_hex,
    verify as verify_attachment, AttachmentReport, Integrity,
};
pub use date_picker::{DatePicker, PickerDay, MONTH_NAMES, WEEKDAY_HEADERS};
pub use dedup::{
    apply_merge as apply_dedup_merge, find_duplicates, normalize_tokens,
    plan_merge as plan_dedup_merge, DedupReport, MergePlan, MergeReport, NearPair,
    DEFAULT_THRESHOLD_MILLI as DEDUP_DEFAULT_THRESHOLD_MILLI,
};
pub use editing::EditorBuffer;
pub use enex::{
    export_enex, import_enex_to_dir, md5_hex, parse_enex, EnexError, EnexImport, EnexImportReport,
    EnexNote, EnexResource, MAX_ENEX_BYTES, MAX_ENEX_NOTES, MAX_ENEX_RESOURCES_PER_NOTE,
    MAX_ENEX_RESOURCE_BYTES, MAX_ENEX_TOTAL_RESOURCE_BYTES, MAX_ENML_BYTES,
};
pub use i18n::{tr as tr_chrome, Key as ChromeKey, Locale};
pub use links::{
    backlinks, broken_links, cooccurring_tags, link_summary, orphan_notes, outgoing_links,
    parse_wiki_links, related_notes, rename_note, resolve_title, restore_revision_rewriting_links,
    rewrite_inbound_links, rewrite_link_target, Backlink, RelatedNote, RenameReport, RenameSkip,
    Resolution, ResolvedLink, RestoreReport, WikiLink,
};
pub use markdown::{
    blocks_to_markdown, is_safe_link_target, parse_inline, parse_markdown, Align, Block, Span,
};
pub use model::{
    demo_store, diff_bodies, valid_reminder_at, Attachment, Id, LibraryStats, Note, NoteRevision,
    NoteTemplate, Notebook, Reminder, ReminderFreq, ReminderRepeat, ReminderState, RevisionDiff,
    SortOrder, Store, TagChangeReport, View, MAX_REMINDER_AT, MAX_REVISIONS_PER_NOTE,
    REVISION_COALESCE_SECONDS,
};
pub use persist::{
    deserialize_store, export_all_markdown, export_all_markdown_with_attachments,
    export_live_markdown, export_note_markdown, export_note_markdown_to_new_file,
    export_notebook_markdown, export_notebook_markdown_with_attachments, import_into,
    import_markdown_dir, import_markdown_dir_with_attachments, load_or_create_store, load_store,
    parse_imported_markdown, save_store, serialize_store, slugify, ExportReport, ImportReport,
    ImportedAttachment, ImportedNote, StoreError,
};
pub use png::encode_png_argb;
pub use prefs::{
    load_prefs, prefs_path_for, save_prefs, NotesPrefs, PanelPref, ThemePref, WindowSize,
    MAX_LIST_SCROLL, MAX_PREFS_BYTES, MAX_WINDOW_DIMENSION, MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH,
};
pub use reminder_daemon::{
    default_notify_store, ledger_path_for as reminder_ledger_path, load_ledger,
    lock_path_for as reminder_lock_path, notification_text, overdue_label, plan_tick,
    run_daemon as run_reminder_daemon, run_tick as run_reminder_tick, save_ledger, DaemonLock,
    DeliveryKind, DueReminder, FireRecord, LedgerEntry, LedgerOutcome, NotificationsStoreSink,
    ReminderDaemonConfig, ReminderLedger, ReminderSink, TickPlan, TickReport,
    DEFAULT_CATCH_UP_SECS, DEFAULT_MAX_PER_TICK, MAX_CATCH_UP_SECS, MAX_INTERVAL_SECS,
    MAX_LEDGER_BYTES, MAX_LEDGER_ENTRIES, MAX_PER_TICK, MIN_INTERVAL_SECS,
};
pub use search::{
    normalize_notebook_name, parse_query, phrase_occurrences, FieldFilter, FilterContext, Hit,
    ParsedQuery, SearchIndex, WordCmp,
};
pub use sync::{
    apply_merge_plan, build_manifest, parse_manifest, plan_merge, serialize_manifest, ApplyReport,
    MergeAction, SyncManifest, SyncRecord,
};
pub use transport::{
    load_state as load_sync_state, publish_folder, save_state as save_sync_state,
    state_path_for as sync_state_path, sync_with_folder, FolderSyncReport, SyncState,
};

/// Wall-clock Unix seconds for the GUI (core APIs take `now`).
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Short relative date label for note cards: `Today`, `Yesterday`,
/// `3d ago`, or `2026-12-15` for older notes. `now`/`then` are
/// Unix seconds; day boundaries use UTC (display nicety only).
pub fn relative_date(now: i64, then: i64) -> String {
    let days = (now.div_euclid(86_400)) - (then.div_euclid(86_400));
    match days {
        i64::MIN..=-1 => civil_date(then),
        0 => "Today".into(),
        1 => "Yesterday".into(),
        2..=30 => format!("{days}d ago"),
        _ => civil_date(then),
    }
}

/// `YYYY-MM-DD` (UTC) from Unix seconds, via the civil-from-days
/// algorithm (Howard Hinnant), no date crate needed.
pub fn civil_date(unix: i64) -> String {
    let z = unix.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        // 2026-12-15 12:00 UTC
        let t = 1_767_744_000 + 4_320_000; // sanity via civil_date below
        assert_eq!(civil_date(0), "1970-01-01");
        assert_eq!(civil_date(1_700_000_000), "2023-11-14");
        assert_eq!(relative_date(t, t), "Today");
        assert_eq!(relative_date(t, t - 86_400), "Yesterday");
        assert_eq!(relative_date(t, t - 3 * 86_400), "3d ago");
        assert_eq!(relative_date(t, 0), "1970-01-01");
    }
}
